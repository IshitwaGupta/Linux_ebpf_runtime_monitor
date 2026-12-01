"use strict";
const $ = s => document.querySelector(s);
const esc = s => String(s ?? "").replace(/[&<>"']/g, c => ({"&":"&amp;","<":"&lt;",">":"&gt;",'"':"&quot;","'":"&#39;"}[c]));
const COLORS = ["#4fb3ff","#59c7a0","#f2d04b","#ff9b3d","#c58bff","#ff5c6c","#7ee0e0","#a3b18a"];
const S = {tab: "overview", timer: null, sum: null, rows: []};
const hex = n => (typeof n === "number" ? "0x" + n.toString(16) : "");
const ts = row => row.t ? new Date(row.t).toLocaleTimeString() : "";
const mono = r => typeof r.timestamp_monotonic_ns === "number" ? "+" + (r.timestamp_monotonic_ns / 1e9).toFixed(3) + "s" : "";
const sevB = v => `<span class="sev ${esc(String(v).toLowerCase())}">${esc(v)}</span>`;
const correlationLabel = {process_sequence: "Same process", ancestry_sequence: "Parent–child"};
const kv = o => o && typeof o === "object" ? Object.entries(o).map(([k, v]) => `${k}=${typeof v === "object" ? JSON.stringify(v) : v}`).join(" ") : "";
function detail(r) {
  const p = r.payload || {};
  if (r.event_type === "FILE_OPEN") return `${p.operation || ""} ${p.path ?? ""}${p.path_truncated ? " [truncated]" : ""} flags=${hex(p.open_flags)}`;
  if (r.event_type === "PROCESS_EXIT") return `scope=${p.scope} wait_status=${p.wait_status}`;
  return kv(p); // payload field names for other types are not in the samples, so show them as logged
}
function table(head, rows, onclickAttr) {
  if (!rows.length) return `<p class="note">No matching records.</p>`;
  return `<div class="wrap"><table><thead><tr>${head.map(h => `<th>${h}</th>`).join("")}</tr></thead><tbody>${rows.join("")}</tbody></table></div>`;
}
const evRow = (x, i) => { const r = x.r, p = r.process || {};
  return `<tr data-i="${i}"><td>${esc(ts(x) || mono(r))}</td><td>${esc(r.event_id)}</td><td>${esc(r.event_type)}</td><td>${esc(p.comm)}</td><td>${esc(p.tgid)}</td><td>${esc(p.uid)}</td><td class="mono">${esc(detail(r))}</td><td>${esc(r.phase)}/${esc(r.outcome)}</td></tr>`; };
const EV_HEAD = ["Time", "ID", "Type", "Process", "PID", "UID", "Detail", "Phase/outcome"];
const NET_HEAD = ["Time", "Process", "PID", "Executable", "Destination IP", "Port", "Family", "Phase/outcome"];
const netInputs = ["#net-pid", "#net-destination", "#net-port", "#net-family"];
const custodyLabel = {
  unmanaged: "Unmanaged", stop_pending: "Stop intent pending", stop_requested: "Stop signal accepted",
  release_pending: "Release intent pending", released: "Continue signal accepted",
  terminate_pending: "Termination intent pending", terminate_requested: "Kill signal accepted",
};
const timeLabel = record => record?.wall_time_unix_ns
  ? new Date(record.wall_time_unix_ns / 1e6).toLocaleString() : "—";
const actionOutcome = record => {
  if (!record) return "—";
  if (record.stage === "signal_sent") return "Signal accepted";
  if (record.stage === "intent") return "Intent recorded; outcome unknown";
  return `${record.stage === "rejected" ? "Rejected" : "Failed"} (errno ${record.errno ?? "unknown"})`;
};
const actionCell = record => record
  ? `<td title="${esc(timeLabel(record))}">${esc(actionOutcome(record))}</td>` : "<td>—</td>";
const quarantineRow = row => {
  const identity = row.boot_id ? `${row.boot_id} / ${row.start_ticks}` : "Unavailable";
  const name = row.comm ?? (row.comm_hex ? `0x${row.comm_hex}` : "Unavailable");
  const reason = row.reason ?? (row.alert_available ? "No alert explanation recorded" : "Alert details unavailable");
  return `<tr><td>${esc(name)}</td><td>${esc(row.pid ?? "—")}</td>
    <td class="mono" title="${esc(identity)}">${esc(identity)}${row.identity_source === "rejected candidate" ? " (candidate)" : row.identity_source === "alert" ? " (alert)" : ""}</td>
    <td class="mono">${esc(row.alert_id)}</td><td>${row.severity ? sevB(row.severity) : "—"}</td>
    <td>${esc(row.score ?? "—")}</td><td>${esc(timeLabel(row.quarantine))}${row.quarantine?.stage === "intent" ? " (intent)" : ""}</td>
    <td title="${esc(reason)}">${esc(reason)}</td><td>${esc(custodyLabel[row.recorded_state] ?? "No recorded state")}</td>
    ${actionCell(row.release)}${actionCell(row.terminate)}
    <td><a href="#" data-containment="${esc(row.alert_id)}">View history (${row.history_count})</a></td></tr>`;
};
const containmentCommands = [
  ["Set the log directory and alert ID", `read -r -p 'Monitor log directory: ' LOG_DIR
read -r -p 'Containment alert ID: ' ALERT_ID`],
  ["Observe current state", 'sudo bin/monitor containment status --log-dir "$LOG_DIR" --alert "$ALERT_ID"'],
  ...["quarantine", "release", "terminate"].map(action => [
    `Approve ${action}`, `sudo bin/monitor ${action} --log-dir "$LOG_DIR" --alert "$ALERT_ID" --approve`,
  ]),
];
const netRow = (x, i) => {
  const r = x.r, p = r.process || {}, n = r.payload || {};
  return `<tr data-i="${i}"><td>${esc(ts(x) || mono(r))}</td><td>${esc(p.comm)}</td><td>${esc(p.tgid)}</td>
    <td>${esc(p.executable ?? "Unknown")}</td><td class="mono">${esc(n.destination_address ?? "Unknown")}</td>
    <td>${esc(n.destination_port ?? "Unknown")}</td><td>${esc(n.address_family ?? n.family)}</td>
    <td>${esc(n.connection_phase ?? r.phase)}/${esc(n.connection_outcome ?? r.outcome)}</td></tr>`;
};
const bars = (pairs, fmt = esc) => { const m = Math.max(1, ...pairs.map(p => p[1])); return pairs.map(([k, v]) => `<div class="bar"><span title="${esc(k)}">${fmt(k)}</span><i style="width:${v / m * 100}%"></i><b>${v}</b></div>`).join("") || `<p class="note">No data yet.</p>`; };
const qs = o => new URLSearchParams(Object.entries(o).filter(([, v]) => v)).toString();
const api = async (p, o = {}) => {
  const r = await fetch(`/api/${p}?${qs(o)}`);
  if (!r.ok) {
    const detail = await r.json().catch(() => ({}));
    throw new Error(detail.error || p + " " + r.status);
  }
  return r.json();
};

function chart(sum) {
  const c = $("#tl"); if (!c) return;
  const dpr = devicePixelRatio || 1, w = c.clientWidth, h = c.clientHeight; c.width = w * dpr; c.height = h * dpr;
  const x = c.getContext("2d"); x.scale(dpr, dpr);
  const types = Object.keys(sum.types), tl = sum.timeline, max = Math.max(1, ...tl.map(b => Object.values(b).reduce((a, v) => a + v, 0)));
  const bw = w / tl.length; x.fillStyle = "#8393a7"; x.font = "11px system-ui"; x.fillText(max + " events", 2, 10);
  tl.forEach((b, i) => { let y = h - 14; types.forEach((t, k) => { const v = b[t] || 0, bh = v / max * (h - 28); x.fillStyle = COLORS[k % COLORS.length]; x.fillRect(i * bw + 1, y - bh, Math.max(1, bw - 2), bh); y -= bh; }); });
  x.fillStyle = "#8393a7"; x.fillText(`${tl.length * sum.bucket_s / 60} min ago`, 2, h - 2); x.fillText("latest event", w - 70, h - 2);
  $("#legend").innerHTML = types.map((t, k) => `<em><u style="background:${COLORS[k % COLORS.length]}"></u>${esc(t)}</em>`).join("");
}

const views = {
  async overview() {
    const s = S.sum, f = s.files, sev = Object.entries(s.severity).sort((a, b) => (b[1] - a[1]));
    const fi = (n, i) => `<p>${n}: <span class="mono">${esc(i.path)}</span><br>${i.error ? `<span class="err">${esc(i.error)}</span>` : `${i.records} records, ${i.size} bytes`}${i.invalid_lines ? `, <span class="err">${i.invalid_lines} invalid lines</span>` : ""}</p>`;
    $("#view").innerHTML = `<div class="kpis"><div class="card kpi"><b>${s.total_events}</b><span>Events loaded</span></div><div class="card kpi"><b>${s.total_alerts}</b><span>Alerts</span></div>
      <div class="card kpi"><b>${esc(Object.keys(s.types).length)}</b><span>Event types</span></div><div class="card kpi"><b>${esc(s.runs.length)}</b><span>Runs seen</span></div></div>
      <div class="card"><h2>Event activity, ${s.bucket_s}s buckets</h2><canvas id="tl"></canvas><div class="legend" id="legend"></div></div>
      <div class="grid"><div class="card"><h2>Alerts by severity</h2>${bars(sev, sevB)}</div><div class="card"><h2>Events by type</h2>${bars(Object.entries(s.types))}</div>
      <div class="card"><h2>Busiest processes</h2>${bars(s.top_comms)}</div><div class="card"><h2>Most opened paths</h2>${bars(s.top_paths)}</div>
      <div class="card"><h2>Log sources</h2>${fi("Events", f.events)}${fi("Alerts", f.alerts)}<p class="note">Event times are estimated from alert wall-clock times in the same run; otherwise monotonic offsets are shown.</p></div></div>`;
    chart(s);
  },
  async events() { S.rows = await api("events", {q: $("#q").value, type: $("#type").value, limit: 300});
    $("#view").innerHTML = table(EV_HEAD, S.rows.map(evRow)); },
  async network() {
    const [pid, destination, port, family] = netInputs.map(id => $(id).value.trim());
    const result = await api("network", {q: $("#q").value, pid, destination, port, family, limit: 300});
    S.rows = result.rows;
    const ranked = result.processes.map(p => [
      `${p.comm ?? "Unknown"} (PID ${p.pid ?? "?"}${p.start_ns ? `, start ${p.start_ns}` : ", identity unknown"})`,
      p.attempts,
    ]);
    $("#view").innerHTML = `<div class="card"><h2>Connect attempts by process</h2>${bars(ranked)}</div>
      <p class="note">Showing ${S.rows.length} of ${result.total} matching observations. Connect attempts have unknown outcomes. Administrators manage restrictions with <code>bin/monitor network restrict</code>.</p>`
      + table(NET_HEAD, S.rows.map(netRow)); },
  async files() { S.rows = await api("events", {q: $("#q").value, type: "FILE_OPEN", limit: 300});
    $("#view").innerHTML = `<div class="grid"><div class="card"><h2>Most opened paths (all loaded events)</h2>${bars(S.sum.top_paths)}</div></div><p class="note">Opens are attempts with unknown outcome. Paths are as the caller wrote them and may be relative or truncated.</p>` + table(EV_HEAD, S.rows.map(evRow)); },
  async alerts() { S.rows = await api("alerts", {q: $("#q").value, sev: $("#sev").value, limit: 300});
    $("#view").innerHTML = table(["Time", "Severity", "Score", "Correlation", "Rules", "Explanation", "PID", "Evidence"], S.rows.map((x, i) => { const r = x.r;
      return `<tr data-i="${i}"><td>${esc(ts(x))}</td><td>${sevB(r.severity)}</td><td>${esc(r.score)}</td><td>${esc(correlationLabel[r.correlation] || r.correlation || "")}</td><td>${esc((r.rules || []).map(z => z.id).join(", "))}</td><td>${esc(r.explanation)}</td><td>${esc(r.process?.tgid)}</td>
      <td>${(r.evidence || []).map(e => `<a href="#" data-ev="${esc(e.event_id)}" data-run="${esc(r.run_id)}">#${esc(e.event_id)} ${esc(e.phase)}</a>`).join(" ")}</td></tr>`; })); },
  async processes() { S.rows = await api("processes", {q: $("#q").value});
    $("#view").innerHTML = table(["Last seen", "PID", "Name", "UID", "Parent PID", "Events", "Event types", "Alerts", "Exit seen"], S.rows.map((p, i) =>
      `<tr data-i="${i}"><td>${esc(p.t ? new Date(p.t).toLocaleTimeString() : (p.last / 1e9).toFixed(3) + "s")}</td><td>${esc(p.tgid)}</td><td>${esc(p.comm)}</td><td>${esc(p.uid)}</td><td>${esc(p.parent_tgid)}</td><td>${p.count}</td><td>${esc(kv(p.types))}</td><td>${p.alerts || ""}</td><td>${p.exit_seen ? "yes" : ""}</td></tr>`));
    $("#view").insertAdjacentHTML("afterbegin", `<p class="note">Processes are keyed by PID and start time. An exit record is advisory and does not prove the process is gone.</p>`); },
  async quarantine() {
    const {rows, total, invalid, truncated, error} = await api("quarantine");
    if (S.tab !== "quarantine") return;
    $("#view").innerHTML = `<p class="note">Showing ${rows.length} of ${total} recorded alert cases. A signal accepted by the kernel does not confirm the current process state. Use <code>containment status</code> for a live, identity-checked observation.</p>
      ${error ? `<p class="note">Containment journal: ${esc(error)}</p>` : ""}
      ${invalid ? `<p class="note">${invalid} invalid journal records omitted.</p>` : ""}
      ${truncated ? `<p class="note">Older journal records are outside the dashboard’s loaded window.</p>` : ""}`
      + table(["Process", "PID", "Identity (boot ID / start ticks)", "Alert ID", "Severity", "Risk score",
               "Quarantine time", "Alert reason", "Last recorded state", "Release", "Termination", "Action history"],
              rows.map(quarantineRow))
      + `<div class="card"><h2>Administrator commands</h2><p>Run from the checkout. Use the active log directory and the original quarantine alert ID for release or termination.</p>
        ${containmentCommands.map(([label, command]) => `<p>${esc(label)}</p><pre>${esc(command)}</pre>`).join("")}</div>`;
  },
  async sandbox() {
    const {rows, error} = await api("sandbox");
    S.rows = rows;
    $("#view").innerHTML = `<p class="note">Run a fixture from the CLI with administrator approval. Select a row to inspect the isolation settings and captured output.</p>`
      + (error ? `<p class="note">Sandbox journal: ${esc(error)}</p>` : "")
      + table(["Time", "Profile", "Status", "Isolation", "Result", "Logs"], rows.map((row, i) => {
        const result = row.result;
        const outcome = result?.error || (result?.signal ? `Signal ${result.signal}` :
          result && result.exit_code >= 0 ? `Exit ${result.exit_code}` : "");
        const time = row.wall_time_unix_ns ? new Date(row.wall_time_unix_ns / 1e6).toLocaleTimeString() : "";
        return `<tr data-i="${i}"><td>${esc(time)}</td><td>${esc(row.profile)}</td><td>${esc(row.status)}</td>
          <td>${esc(result?.isolation_ready ? "Ready" : result ? "Unavailable" : "Pending")}</td><td>${esc(outcome)}</td>
          <td>${row.output || row.output_hex ? "Captured" : "—"}${result?.output_truncated ? " (truncated)" : ""}</td></tr>`;
      }));
  },
};

async function render() {
  try {
    S.sum = await api("summary");
    const ok = !S.sum.files.events.error; $("#status").textContent = ok ? "live " + new Date().toLocaleTimeString() : "events log: " + S.sum.files.events.error; $("#status").className = "pill " + (ok ? "ok" : "bad");
    fill("#type", Object.keys(S.sum.types), "All event types"); fill("#sev", Object.keys(S.sum.severity).sort((a, b) => b.localeCompare(a)), "All severities");
    $("#type").hidden = !["events"].includes(S.tab); $("#sev").hidden = S.tab !== "alerts"; $("#q").hidden = ["overview", "quarantine", "sandbox"].includes(S.tab);
    for (const id of netInputs) $(id).hidden = S.tab !== "network";
    await views[S.tab]();
  } catch (e) { $("#status").textContent = "error: " + e.message; $("#status").className = "pill bad"; }
}
function fill(sel, vals, all) { const el = $(sel), cur = el.value; if (el.dataset.k === vals.join()) return; el.dataset.k = vals.join();
  el.innerHTML = `<option value="">${all}</option>` + vals.map(v => `<option>${esc(v)}</option>`).join(""); el.value = vals.includes(cur) ? cur : ""; }
function schedule() { clearInterval(S.timer); const n = +$("#every").value; if (n) S.timer = setInterval(render, n); }
function show(obj) {
  $("#containment-detail").hidden = true;
  $("#json").hidden = false;
  $("#json").textContent = JSON.stringify(obj, null, 2);
  $("#dlg").showModal();
}

async function showContainment(alertId) {
  const {rows} = await api("quarantine", {alert: alertId});
  const row = rows[0];
  $("#json").hidden = true;
  const detail = $("#containment-detail");
  detail.hidden = false;
  detail.innerHTML = `<h2>Administrator action history</h2><p>Alert <span class="mono">${esc(alertId)}</span></p>`;
  if (!row) {
    detail.insertAdjacentHTML("beforeend", '<p class="note">Case outside the loaded journal window.</p>');
  } else {
    const ruleIds = (row.alert?.rules || []).map(rule => rule.id).join(", ");
    const alert = row.alert_available
      ? `<p><strong>Security alert</strong> ${esc(row.reason ?? "No alert explanation recorded")}${ruleIds ? ` · Rules ${esc(ruleIds)}` : ""}</p>`
      : '<p class="note">Associated alert details are unavailable in the loaded alert log.</p>';
    const actions = row.history.map(action => `<tr>
      <td>${esc(timeLabel(action))}</td><td>${esc(action.action)}</td><td>${esc(actionOutcome(action))}</td>
      <td>${esc(action.actor_uid ?? "—")}</td><td>${esc(action.actor_euid ?? "—")}</td>
      <td>${esc(action.actor_login_uid ?? "—")}</td><td>${esc(action.signal ?? "—")}</td>
      <td class="mono">${esc(action.request_id ?? "—")}</td></tr>`);
    detail.insertAdjacentHTML("beforeend", alert + table(
      ["Time", "Action", "Outcome", "UID", "Effective UID", "Login UID", "Signal", "Request ID"], actions));
  }
  if (!$("#dlg").open) $("#dlg").showModal();
}

$("#tabs").onclick = e => { const t = e.target.dataset.tab; if (!t) return; S.tab = t; [...$("#tabs").children].forEach(b => b.classList.toggle("on", b === e.target)); render(); };
$("#view").onclick = async e => {
  const containment = e.target.closest("a[data-containment]");
  if (containment) {
    e.preventDefault();
    try { await showContainment(containment.dataset.containment); }
    catch (error) { show({error: error.message}); }
    return;
  }
  const a = e.target.closest("a[data-ev]");
  if (a) { e.preventDefault(); const r = await api("events", {run: a.dataset.run, id: a.dataset.ev}); return show(r.length ? r[0].r : {note: "Evidence event not in the loaded window"}); }
  const tr = e.target.closest("tr[data-i]"); if (tr) { const x = S.rows[+tr.dataset.i]; show(x.r || x); }
};
let deb; for (const id of ["#q", "#type", "#sev", ...netInputs]) $(id).oninput = () => { clearTimeout(deb); deb = setTimeout(render, 250); };
$("#every").onchange = schedule; $("#close").onclick = () => $("#dlg").close();
document.querySelector('[data-tab="overview"]').classList.add("on"); render(); schedule();
