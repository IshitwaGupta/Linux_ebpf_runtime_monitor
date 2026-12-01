#!/usr/bin/env python3
"""Localhost dashboard for the eBPF monitor and optional academic review channel."""
import argparse, base64, collections, fcntl, hmac, ipaddress, json, os, re, select, socket, sys, threading, time
from http.server import ThreadingHTTPServer, BaseHTTPRequestHandler
from urllib.parse import urlparse, parse_qs

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
LOCK = threading.Lock()
SEV_RANK = {"CRITICAL": 4, "HIGH": 3, "MEDIUM": 2, "LOW": 1}
CUSTODY = ("unmanaged", "stop_pending", "stop_requested", "release_pending", "released",
           "terminate_pending", "terminate_requested")
CONTAINMENT_TRANSITIONS = {"quarantine": (1, 2), "release": (3, 4), "terminate": (5, 6), "keep": (2, 2)}
REVIEW_ID = re.compile(r"[0-9a-f]{16}:[1-9][0-9]{0,19}\Z")


class Tail:
    def __init__(s, path, maxlen, fd=None):
        s.path, s.fd, s.recs = path, fd, collections.deque(maxlen=maxlen)
        s.pos, s.ino, s.buf, s.bad, s.err, s.size, s.total = 0, None, b"", 0, None, 0, 0
        s.first = None

    def reset(s, inode):
        s.ino, s.pos, s.buf, s.bad, s.total, s.first = inode, 0, b"", 0, 0, None
        s.recs.clear()

    def poll(s):
        try:
            st = os.stat(s.path) if s.fd is None else os.fstat(s.fd)
        except OSError as e:
            s.err = e.strerror
            return
        s.size = st.st_size
        try:
            with (open(s.path, "rb") if s.fd is None else os.fdopen(os.dup(s.fd), "rb")) as f:
                st = os.fstat(f.fileno())
                f.seek(0)
                first = f.readline(65536)
                if s.ino != st.st_ino or st.st_size < s.pos or (s.first and first != s.first):
                    s.reset(st.st_ino)
                if first.endswith(b"\n"):
                    s.first = first
                f.seek(s.pos)
                while True:
                    data = f.read(4 << 20)
                    if not data:
                        break
                    s.pos += len(data)
                    s.buf += data
                    *lines, s.buf = s.buf.split(b"\n")
                    for ln in lines:
                        if not ln.strip():
                            continue
                        try:
                            r = json.loads(ln)
                        except ValueError:
                            s.bad += 1
                            continue
                        if isinstance(r, dict):
                            s.recs.append(r)
                            s.total += 1
                        else:
                            s.bad += 1
                f.seek(0)
                if s.first and f.readline(65536) != s.first:
                    s.reset(st.st_ino)
            s.err = None
        except OSError as e:
            s.err = e.strerror

    def info(s):
        return {"path": s.path, "error": s.err, "size": s.size, "records": s.total, "kept": len(s.recs), "invalid_lines": s.bad}


def g(d, *keys):
    for k in keys:
        if not isinstance(d, dict):
            return None
        d = d.get(k)
    return d


def containment_identity(process, proof):
    pid, ticks, boot = g(process, "tgid"), g(proof, "start_ticks"), g(proof, "boot_id")
    if (type(pid) is int and 0 < pid < 2**31 and type(ticks) is int and ticks >= 0
            and isinstance(boot, str) and len(boot) == 36):
        return pid, ticks, boot
    return None


class Data:
    def __init__(s, ev, al, sandbox=None, quarantine=None):
        s.ev, s.al, s.sandbox, s.quarantine = ev, al, sandbox, quarantine
        s.session = None
        s.review = None

    def refresh(s):
        s.ev.poll(); s.al.poll()
        # Events carry only monotonic time; alerts carry both, so a per-run offset gives wall time.
        s.off = {}
        for a in s.al.recs:
            m, w = a.get("emitted_monotonic_ns"), a.get("wall_time_unix_ns")
            if isinstance(m, int) and isinstance(w, int):
                s.off[a.get("run_id")] = w - m

    def sandbox_sessions(s, a):
        if s.sandbox is None:
            return {"rows": [], "error": None}
        s.sandbox.poll()
        if a.get("session"):
            history = [record for record in s.sandbox.recs if record.get("session_id") == a["session"]]
            return {"rows": history[-1:], "history": history, "error": s.sandbox.err}
        latest = {}
        for record in reversed(s.sandbox.recs):
            session = record.get("session_id")
            if isinstance(session, str):
                latest.setdefault(session, record)
            if len(latest) >= 200:
                break
        return {"rows": list(latest.values()), "error": s.sandbox.err}

    def containment(s, a):
        if s.quarantine is None:
            return {"rows": [], "total": 0, "error": None, "invalid": 0, "truncated": False}
        s.quarantine.poll()
        histories, identities, states = {}, {}, {}
        invalid = s.quarantine.bad
        for record in s.quarantine.recs:
            alert_id, action, stage = (record.get(key) for key in ("alert_id", "action", "stage"))
            identity = containment_identity(record, record)
            prior = record.get("prior_custody")
            if (record.get("schema_version") != 1 or not isinstance(alert_id, str) or not alert_id
                    or not isinstance(action, str) or action not in CONTAINMENT_TRANSITIONS
                    or stage not in ("rejected", "intent", "signal_sent", "failed", "verified", "unconfirmed")
                    or stage != "rejected" and identity is None
                    or stage == "failed" and (type(prior) is not int or not 0 <= prior < len(CUSTODY))):
                invalid += 1
                continue
            if stage != "rejected":
                if identities.setdefault(alert_id, identity) != identity:
                    invalid += 1
                    continue
                pending, sent = CONTAINMENT_TRANSITIONS[action]
                state = {"intent": pending, "signal_sent": sent, "verified": sent, "unconfirmed": pending, "failed": prior}[stage]
                states[identity] = CUSTODY[state]
            # Iteration order from newest action, even when it belongs to an older case.
            history = histories.pop(alert_id, [])
            history.append(record)
            histories[alert_id] = history

        selected = a.get("alert")
        keys = ([selected] if selected in histories else []) if selected else list(reversed(histories))[:200]
        wanted = set(keys)
        alerts = {record["alert_id"]: record for record in s.al.recs
                  if isinstance(record.get("alert_id"), str) and record["alert_id"] in wanted}
        rows = []
        for alert_id in keys:
            history = histories[alert_id]
            identity = identities.get(alert_id)
            alert = alerts.get(alert_id)
            process = g(alert, "process")
            proof = g(alert, "containment_identity")
            candidate = identity or next((target for record in reversed(history)
                                          if (target := containment_identity(record, record))), None)
            alert_identity = containment_identity(process, proof)
            if candidate and (g(process, "tgid") not in (None, candidate[0])
                              or proof and alert_identity != candidate):
                alert, process = None, None
            source = "journal" if identity else "rejected candidate" if candidate else "alert" if alert_identity else None
            candidate = candidate or alert_identity
            latest = {}
            quarantine, quarantine_finished = None, False
            for record in reversed(history):
                action, stage = record["action"], record["stage"]
                latest.setdefault(action, record)
                if action != "quarantine" or stage == "rejected" or quarantine is not None:
                    continue
                if stage in ("signal_sent", "verified", "unconfirmed") or stage == "intent" and not quarantine_finished:
                    quarantine = record
                quarantine_finished = True
            row = {"alert_id": alert_id, "pid": candidate[0] if candidate else g(process, "tgid"),
                   "boot_id": candidate[2] if candidate else None,
                   "start_ticks": str(candidate[1]) if candidate else None,
                   "identity_source": source,
                   "comm": g(process, "comm"), "comm_hex": g(process, "comm_hex"),
                   "severity": g(alert, "severity"), "score": g(alert, "score"),
                   "reason": g(alert, "explanation"), "alert_available": alert is not None,
                   "recorded_state": states.get(identity), "quarantine": quarantine,
                   "quarantine_result": latest.get("quarantine"),
                   "release": latest.get("release"), "terminate": latest.get("terminate"),
                   "history_count": len(history)}
            if selected:
                row["alert"] = alert
                row["history"] = list(reversed(history))
            rows.append(row)
        return {"rows": rows, "total": len(histories), "error": s.quarantine.err, "invalid": invalid,
                "truncated": s.quarantine.total > len(s.quarantine.recs)}

    @staticmethod
    def review_generation(alert):
        process = g(alert, "process")
        return g(alert, "run_id"), g(process, "tgid"), g(process, "start_ns")

    def review_status(s, a):
        response = s.review.request({"action": "pending"}) if s.review else {}
        pending = response.get("pending", [])
        if a.get("alert"):
            pending = [entry for entry in pending if entry["alert"]["alert_id"] == a["alert"]]
        elif all(a.get(key) for key in ("run", "pid", "start")):
            wanted = (a["run"], int(a["pid"]), int(a["start"]))
            pending = [entry for entry in pending if s.review_generation(entry["alert"]) == wanted]
        return {"pending": pending, "review_enabled": s.review is not None, "review_error": response.get("error")}

    def threats(s, a):
        snapshot = s.session.risk() if s.session else None
        run = g(snapshot, "run_id") or g(s.session.policy if s.session else None, "run_id")
        review = s.review_status({})
        pending = review["pending"]
        cases = s.containment({})["rows"]
        current = [row for row in s.al.recs if row.get("run_id") == run]
        generations = collections.defaultdict(list)
        for alert in current:
            process = alert.get("process") or {}
            generations[(process.get("tgid"), process.get("start_ns"))].append(alert)
        watched = {s.review_generation(entry["alert"]): entry for entry in pending}
        custody = {case["alert_id"]: case for case in reversed(cases)}
        rows = []
        evidence_keys = set()
        for row in g(snapshot, "processes") or []:
            key = (row["tgid"], row["start_ns"])
            alerts = generations[key]
            factors = row["score_factors"]
            evidence_ids = {factor["event_id"] for factor in factors}
            patterns = []
            for alert in alerts:
                if alert.get("correlation") and any(ref["event_id"] in evidence_ids for ref in alert["evidence"]):
                    patterns.append(alert.get("correlation_pattern") or alert["correlation"])
                    evidence_ids.update(ref["event_id"] for ref in alert["evidence"])
            evidence_keys.update(evidence_ids)
            case = watched.get((run, *key))
            recorded = next((custody[alert["alert_id"]] for alert in reversed(alerts)
                             if alert["alert_id"] in custody), None)
            scope = "leader_stopped" if case else g(recorded, "recorded_state")
            outcome = g(recorded, "quarantine_result")
            if scope in (None, "unmanaged") and g(outcome, "stage") in ("rejected", "failed"):
                scope = "quarantine_" + outcome["stage"]
            rows.append(dict(row, containment=scope, patterns=list(dict.fromkeys(patterns)),
                             review_start_ns=str(row["start_ns"]), containment_check=g(outcome, "failure_check") if not case else None,
                             evidence_ids=sorted(evidence_ids)))
        events = {record["event_id"]: s.ev_row(record) for record in s.ev.recs
                  if record.get("run_id") == run and record.get("event_id") in evidence_keys}
        return {"live": snapshot is not None, "run_id": run, "rows": rows, "events": events, **review}

    def wall_ms(s, run, mono):
        o = s.off.get(run)
        return (mono + o) // 1_000_000 if o is not None and isinstance(mono, int) else None

    def ev_row(s, r):
        return {"r": r, "t": s.wall_ms(r.get("run_id"), r.get("timestamp_monotonic_ns"))}

    def al_row(s, r):
        m = r.get("wall_time_unix_ns")
        return {"r": r, "t": m // 1_000_000 if isinstance(m, int) else None}

    @staticmethod
    def hit(r, q):
        return not q or q in json.dumps(r, ensure_ascii=False).lower()

    def events(s, a):
        typ, q, run, eid = a.get("type"), a.get("q", "").lower(), a.get("run"), a.get("id")
        ids = set(a["ids"].split(",")) if a.get("ids") else None
        if ids is not None and (not run or len(ids) > 32 or any(not key.isascii() or not key.isdecimal() for key in ids)):
            raise ValueError("Supply a run ID and up to 32 numeric event IDs")
        lim, out = min(int(a.get("limit", 200) or 200), 1000), []
        for r in reversed(s.ev.recs):
            if typ and r.get("event_type") != typ: continue
            if run and r.get("run_id") != run: continue
            if eid and str(r.get("event_id")) != eid: continue
            if ids is not None and str(r.get("event_id")) not in ids: continue
            if not s.hit(r, q): continue
            out.append(s.ev_row(r))
            if len(out) >= lim: break
        return out

    def network(s, a):
        def numeric(key, low, high):
            value = a.get(key)
            if value is None:
                return None
            if not value.isascii() or not value.isdecimal() or not low <= int(value) <= high:
                raise ValueError(f"Invalid {key}")
            return int(value)

        pid, port = numeric("pid", 1, 2**32 - 1), numeric("port", 0, 65535)
        family = a.get("family")
        if family not in (None, "IPv4", "IPv6"):
            raise ValueError("Invalid address family")
        destination = ipaddress.ip_network(a["destination"], strict=False) if "destination" in a else None
        limit = numeric("limit", 1, 1000) or 200
        q = a.get("q", "").lower()
        rows, processes = [], {}
        total = 0
        for event in reversed(s.ev.recs):
            if event.get("event_type") != "NETWORK_CONNECT":
                continue
            process = event.get("process") or {}
            payload = event.get("payload") or {}
            address = payload.get("destination_address")
            af = payload.get("address_family") or payload.get("family")
            if (pid is not None and process.get("tgid") != pid or
                    port is not None and payload.get("destination_port") != port or
                    family is not None and af != family or not s.hit(event, q)):
                continue
            if destination is not None:
                try:
                    if not address or ipaddress.ip_address(address) not in destination:
                        continue
                except ValueError:
                    continue
            total += 1
            run, tgid, start = event.get("run_id"), process.get("tgid"), process.get("start_ns")
            # Missing generations cannot safely be combined with other observations.
            key = (run, tgid, start, event.get("event_id") if start is None else None)
            entry = processes.setdefault(key, {
                "run_id": run, "pid": tgid, "start_ns": str(start) if start is not None else None,
                "comm": process.get("comm"), "attempts": 0,
            })
            entry["attempts"] += 1
            if len(rows) < limit:
                rows.append(s.ev_row(event))
        ranked = sorted(processes.values(), key=lambda item: item["attempts"], reverse=True)
        return {"rows": rows, "total": total, "processes": ranked[:10]}

    def alerts(s, a):
        sev, q, lim, out = a.get("sev"), a.get("q", "").lower(), min(int(a.get("limit", 200) or 200), 1000), []
        for r in reversed(s.al.recs):
            if a.get("id") and r.get("alert_id") != a["id"]: continue
            if sev and r.get("severity") != sev: continue
            if not s.hit(r, q): continue
            out.append(s.al_row(r))
            if len(out) >= lim: break
        return out

    def processes(s, a):
        q, P = a.get("q", "").lower(), {}
        alerts = collections.Counter((g(x, "process", "tgid"), g(x, "process", "start_ns")) for x in s.al.recs)
        for r in s.ev.recs:
            p = r.get("process") or {}
            k = (p.get("tgid"), p.get("start_ns"))
            e = P.get(k)
            if e is None:
                e = P[k] = {"tgid": k[0], "start_ns": k[1], "comm": p.get("comm"), "uid": p.get("uid"), "gid": p.get("gid"),
                            "parent_tgid": p.get("parent_tgid"), "count": 0, "types": collections.Counter(), "last": 0,
                            "run_id": r.get("run_id"), "exit_seen": False, "alerts": alerts.get(k, 0)}
            e["count"] += 1
            e["types"][r.get("event_type")] += 1
            e["last"] = max(e["last"], r.get("timestamp_monotonic_ns") or 0)
            if r.get("event_type") == "PROCESS_EXIT": e["exit_seen"] = True
        rows = [e for e in P.values() if not q or q in json.dumps(e, default=str).lower()]
        rows.sort(key=lambda e: e["last"], reverse=True)
        for e in rows: e["t"] = s.wall_ms(e["run_id"], e["last"])
        return rows[:500]

    def summary(s, a=None):
        types, comms, paths, sev = collections.Counter(), collections.Counter(), collections.Counter(), collections.Counter()
        current_run = s.ev.recs[-1].get("run_id") if s.ev.recs else None
        tmax = max((r.get("timestamp_monotonic_ns") or 0 for r in s.ev.recs
                    if r.get("run_id") == current_run), default=0)
        B, W = 60, 5_000_000_000
        tl = [collections.Counter() for _ in range(B)]
        for r in s.ev.recs:
            t = r.get("event_type")
            types[t] += 1
            comms[g(r, "process", "comm")] += 1
            if t == "FILE_OPEN": paths[g(r, "payload", "path")] += 1
            i = (tmax - (r.get("timestamp_monotonic_ns") or 0)) // W
            if r.get("run_id") == current_run and 0 <= i < B: tl[i][t] += 1
        for alert in s.al.recs: sev[alert.get("severity")] += 1
        top = lambda c: [[k, v] for k, v in c.most_common(10) if k is not None]
        result = {"files": {"events": s.ev.info(), "alerts": s.al.info()}, "types": dict(types), "severity": dict(sev),
                "top_comms": top(comms), "top_paths": top(paths), "timeline": [dict(b) for b in reversed(tl)],
                "bucket_s": W // 10**9, "total_events": len(s.ev.recs), "total_alerts": len(s.al.recs),
                "recent_alerts": s.alerts({"limit": 5}), "run_id": current_run,
                "runs": sorted({r["run_id"] for tail in (s.ev, s.al) for r in tail.recs
                                if isinstance(r.get("run_id"), str)})[-5:]}
        if a and a.get("journals") == "1":
            result["journals"] = {}
            for label, journal, keys in (("quarantine", s.quarantine, ("action", "stage")),
                                         ("sandbox", s.sandbox, ("profile", "status"))):
                if journal is not None:
                    journal.poll()
                    if journal.recs:
                        entry = journal.recs[-1]
                        result["journals"][label] = {key: entry.get(key) for key in keys}
        return result


class Session:
    """Read session metadata and sample only the monitor's pinned procfs record."""

    def __init__(self, pid, scope, hooks, policy_fd, metrics_fd, risk_fd=None):
        self.pid, self.scope, self.hooks, self.metrics_fd = pid, scope, hooks, metrics_fd
        self.policy = None
        self.previous = None
        self.risk_fd, self.risk_sample = risk_fd, None
        if policy_fd is not None:
            try:
                raw = os.pread(policy_fd, (2 << 20) + 1, 0)
                if len(raw) <= 2 << 20:
                    policy = json.loads(raw)
                    if isinstance(policy, dict) and policy.get("schema_version") == 1:
                        self.policy = policy
            except (OSError, ValueError):
                pass

    def risk(self):
        if self.risk_fd is None:
            return None
        try:
            fcntl.lockf(self.risk_fd, fcntl.LOCK_SH | fcntl.LOCK_NB)
            try:
                raw = os.pread(self.risk_fd, 1 << 20, 0)
            finally:
                fcntl.lockf(self.risk_fd, fcntl.LOCK_UN)
            sample = json.loads(raw)
            if (sample.get("schema_version") == 1 and type(sample.get("sample_ns")) is int
                    and isinstance(sample.get("processes"), list)
                    and sample.get("run_id") == g(self.policy, "run_id")):
                self.risk_sample = sample
        except (OSError, ValueError, AttributeError):
            pass
        if self.risk_sample and time.monotonic_ns() - self.risk_sample["sample_ns"] <= 2_500_000_000:
            return self.risk_sample
        return None

    def health(self):
        result = {"mode": "managed", "pid": self.pid, "scope": self.scope, "hooks": self.hooks,
                  "status": "attached", "policy_available": self.policy is not None,
                  "run_id": g(self.policy, "run_id"), "metrics": None}
        if self.metrics_fd is None:
            return result
        try:
            line = os.pread(self.metrics_fd, 8192, 0)
            pid, end = int(line.split(b" ", 1)[0]), line.rindex(b")")
            fields = line[end + 2:].split()
            if pid != self.pid or fields[0] in (b"Z", b"X"):
                result["status"] = "stopped"
                return result
            hz = os.sysconf("SC_CLK_TCK")
            cpu_time = (int(fields[11]) + int(fields[12])) / hz
            uptime = max(0, time.clock_gettime(time.CLOCK_BOOTTIME) - int(fields[19]) / hz)
            rss = max(0, int(fields[21])) * os.sysconf("SC_PAGE_SIZE")
            now = time.monotonic()
            previous = self.previous
            cpu_percent = None
            if previous and now - previous[0] < 1:
                cpu_percent = previous[2]
            else:
                if previous and cpu_time >= previous[1]:
                    cpu_percent = round(100 * (cpu_time - previous[1]) / (now - previous[0]), 2)
                self.previous = (now, cpu_time, cpu_percent)
            result["metrics"] = {"cpu_percent": cpu_percent, "rss_bytes": rss,
                                 "uptime_seconds": int(uptime), "sampled_unix_ms": time.time_ns() // 1_000_000}
        except ProcessLookupError:
            result["status"] = "stopped"
        except (OSError, ValueError, IndexError):
            pass
        return result


class ReviewChannel:
    def __init__(self, fd):
        self.socket = socket.socket(socket.AF_UNIX, socket.SOCK_SEQPACKET, 0, fileno=fd)
        self.socket.setblocking(False)
        self.lock = threading.Lock()

    def request(self, message):
        with self.lock:
            try:
                fd = self.socket.fileno()
                os.write(fd, json.dumps(message).encode())
                if not select.select([fd], [], [], 5)[0]:
                    raise TimeoutError
                return json.loads(os.read(fd, 131072))
            except (OSError, ValueError):
                self.socket.close()
                return {"error": "Administrator review channel unavailable"}


def make_handler(data, allowed_hosts, token=None):
    static = {"/": ("index.html", "text/html; charset=utf-8"), "/style.css": ("style.css", "text/css; charset=utf-8"),
              "/app.js": ("app.js", "application/javascript; charset=utf-8")}
    api = {"/api/summary": data.summary, "/api/events": data.events, "/api/alerts": data.alerts,
           "/api/processes": data.processes, "/api/network": data.network, "/api/sandbox": data.sandbox_sessions,
           "/api/quarantine": data.containment, "/api/threats": data.threats, "/api/review": data.review_status,
           "/api/health": lambda a: data.session.health() if data.session else {"mode": "logs", "status": "unverified"},
           "/api/rules": lambda a: {"policy": data.session.policy if data.session else None}}
    authorization = b"Basic " + base64.b64encode(f"monitor:{token}".encode()) if token else None

    class H(BaseHTTPRequestHandler):
        def log_message(self, *a): pass

        def send(self, code, body, ctype):
            self.send_response(code)
            for k, v in (("Content-Type", ctype), ("Content-Length", str(len(body))), ("Cache-Control", "no-store"),
                         ("X-Content-Type-Options", "nosniff"), ("X-Frame-Options", "DENY"), ("Referrer-Policy", "no-referrer"),
                         ("Content-Security-Policy", "default-src 'none'; script-src 'self'; style-src 'self' 'unsafe-inline'; connect-src 'self'")):
                self.send_header(k, v)
            self.end_headers()
            self.wfile.write(body)

        def authorize(self):
            if self.headers.get("Host", "") not in allowed_hosts:
                self.send(403, b"forbidden host", "text/plain")
                return False
            if authorization is not None and not hmac.compare_digest(
                    self.headers.get("Authorization", "").encode("latin-1"), authorization):
                self.send_response(401)
                self.send_header("WWW-Authenticate", 'Basic realm="Runtime Security Monitor"')
                self.send_header("Cache-Control", "no-store")
                self.send_header("Content-Length", "0")
                self.end_headers()
                return False
            return True

        def do_GET(self):
            if not self.authorize():
                return
            u = urlparse(self.path)
            if u.path in static:
                name, ct = static[u.path]
                with open(os.path.join(HERE, "static", name), "rb") as f:
                    return self.send(200, f.read(), ct)
            if u.path in api:
                a = {k: v[0] for k, v in parse_qs(u.query).items()}
                try:
                    with LOCK:
                        if u.path not in ("/api/health", "/api/rules", "/api/review"):
                            data.refresh()
                        body = json.dumps(api[u.path](a), default=str).encode()
                except Exception as e:  # keep serving on bad input
                    return self.send(400, json.dumps({"error": str(e)}).encode(), "application/json")
                return self.send(200, body, "application/json")
            self.send(404, b"not found", "text/plain")

        def do_POST(self):
            if self.path != "/api/review" or data.review is None or authorization is None:
                return self.send(405, b"read-only", "text/plain")
            if not self.authorize():
                return
            if (self.headers.get("Origin") != "http://" + self.headers["Host"]
                    or self.headers.get("X-Monitor-Review") != "confirm"):
                return self.send(403, b"review confirmation required", "text/plain")
            try:
                length = int(self.headers.get("Content-Length", "0"))
                if (not 0 < length <= 512 or self.headers.get("Content-Type") != "application/json"
                        or self.headers.get("Transfer-Encoding")):
                    raise ValueError
                self.connection.settimeout(3)
                request = json.loads(self.rfile.read(length))
                if (not isinstance(request, dict) or set(request) != {"alert_id", "action"}
                        or request["action"] not in ("keep", "release", "terminate")
                        or not isinstance(request["alert_id"], str) or not REVIEW_ID.fullmatch(request["alert_id"])):
                    raise ValueError
            except (OSError, ValueError):
                return self.send(400, b'{"error":"Invalid review request"}', "application/json")
            outcome = data.review.request(request)
            return self.send(409 if "error" in outcome else 200, json.dumps(outcome).encode(), "application/json")

        do_PUT = do_DELETE = do_PATCH = lambda self: self.send(405, b"read-only", "text/plain")

    return H


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--events", default=os.environ.get("DASH_EVENTS", os.path.join(ROOT, "logs", "events.jsonl")))
    p.add_argument("--alerts", default=os.environ.get("DASH_ALERTS", os.path.join(ROOT, "logs", "alerts.jsonl")))
    p.add_argument("--port", type=int, default=int(os.environ.get("DASH_PORT", "8765")))
    p.add_argument("--host", default="127.0.0.1", help="loopback only")
    p.add_argument("--max-records", type=int, default=50000, help="records kept in memory per file")
    p.add_argument("--events-fd", type=int, help=argparse.SUPPRESS)
    p.add_argument("--alerts-fd", type=int, help=argparse.SUPPRESS)
    p.add_argument("--sandbox", help="Sandbox journal path (defaults beside the event log)")
    p.add_argument("--sandbox-fd", type=int, help=argparse.SUPPRESS)
    p.add_argument("--quarantine", help="Containment journal path (defaults beside the event log)")
    p.add_argument("--quarantine-fd", type=int, help=argparse.SUPPRESS)
    p.add_argument("--policy-fd", type=int, help=argparse.SUPPRESS)
    p.add_argument("--risk-fd", type=int, help=argparse.SUPPRESS)
    p.add_argument("--review-fd", type=int, help=argparse.SUPPRESS)
    p.add_argument("--metrics-fd", type=int, help=argparse.SUPPRESS)
    p.add_argument("--monitor-pid", type=int, help=argparse.SUPPRESS)
    p.add_argument("--scope", choices=("all", "process"), help=argparse.SUPPRESS)
    p.add_argument("--hooks", type=int, help=argparse.SUPPRESS)
    a = p.parse_args()
    if a.host not in ("127.0.0.1", "localhost"):
        sys.exit("refusing to bind to non-loopback address")
    if hasattr(os, "geteuid") and os.geteuid() == 0:
        sys.exit("dashboard server must run as an ordinary user")
    token = os.environ.pop("MONITOR_DASHBOARD_TOKEN", None)
    if any(fd is not None for fd in (a.events_fd, a.alerts_fd, a.sandbox_fd, a.quarantine_fd,
                                     a.policy_fd, a.metrics_fd, a.risk_fd, a.review_fd, a.monitor_pid)):
        if a.events_fd is None or a.alerts_fd is None or not token or os.geteuid() == 0:
            p.error("managed dashboard needs two log descriptors, a password and an ordinary user")
        os.fstat(a.events_fd)
        os.fstat(a.alerts_fd)
        if a.sandbox_fd is not None:
            os.fstat(a.sandbox_fd)
        if a.quarantine_fd is not None:
            os.fstat(a.quarantine_fd)
    sandbox_log = a.sandbox or os.path.join(os.path.dirname(a.events), "sandbox.jsonl")
    quarantine_log = a.quarantine or os.path.join(os.path.dirname(a.events), "quarantine.jsonl")
    data = Data(Tail(a.events, a.max_records, a.events_fd), Tail(a.alerts, a.max_records, a.alerts_fd),
                Tail(sandbox_log, min(a.max_records, 2000), a.sandbox_fd),
                Tail(quarantine_log, a.max_records, a.quarantine_fd))
    if a.monitor_pid is not None and a.scope is not None and a.hooks is not None:
        data.session = Session(a.monitor_pid, a.scope, a.hooks, a.policy_fd, a.metrics_fd, a.risk_fd)
    if a.review_fd is not None:
        data.review = ReviewChannel(a.review_fd)
    hosts = {f"127.0.0.1:{a.port}", f"localhost:{a.port}"}
    srv = ThreadingHTTPServer(("127.0.0.1", a.port), make_handler(data, hosts, token))
    print(f"Dashboard: http://127.0.0.1:{a.port}\n events: {a.events}\n alerts: {a.alerts}\nCtrl+C to stop")
    try:
        srv.serve_forever()
    except KeyboardInterrupt:
        pass


if __name__ == "__main__":
    main()
