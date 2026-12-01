"use strict";

const $ = selector => document.querySelector(selector);
const esc = value => String(value ?? "").replace(/[&<>"']/g, char =>
  ({"&":"&amp;","<":"&lt;",">":"&gt;",'"':"&quot;","'":"&#39;"})[char]);
const number = value => typeof value === "number" && Number.isFinite(value) ? value.toLocaleString() : "—";
const human = value => typeof value === "string" && value ? value.toLowerCase().replaceAll("_", " ").replace(/^./, c => c.toUpperCase()) : "—";
const list = value => Array.isArray(value) ? value : [];
const timestamp = ms => Number.isFinite(ms) ? new Date(ms).toLocaleString([], {month:"short", day:"numeric", hour:"2-digit", minute:"2-digit", second:"2-digit"}) : "—";
const auditTime = record => timestamp(record?.wall_time_unix_ns / 1e6);
const eventTime = row => Number.isFinite(row.t) ? timestamp(row.t) :
  Number.isFinite(row.r.timestamp_monotonic_ns) ? "+" + (row.r.timestamp_monotonic_ns / 1e9).toFixed(3) + "s since boot" : "—";
const eventNames = {
  PROCESS_EXEC: "Image replaced", PROCESS_EXEC_ATTEMPT: "Exec attempt", PROCESS_FORK: "Process fork",
  PROCESS_EXIT: "Leader exit", FILE_OPEN: "File open", NETWORK_CONNECT: "Network connect", CREDENTIAL_CHANGE: "Credential request",
};
const eventName = type => Object.hasOwn(eventNames, type) ? eventNames[type] : human(type);
const severityColors = {CRITICAL:"#ff8298", HIGH:"#ffb571", MEDIUM:"#f6c971", LOW:"#53d9ba"};
const severities = Object.keys(severityColors);
const custody = {
  unmanaged:"Unmanaged", stop_pending:"Stop intent pending", stop_requested:"Stop signal accepted",
  release_pending:"Release intent pending", released:"Continue signal accepted",
  terminate_pending:"Termination intent pending", terminate_requested:"Kill signal accepted",
};

const icons = {
  shield:'<path d="M12 22s7-3.5 7-10V5l-7-3-7 3v7c0 6.5 7 10 7 10z"/><path d="m9 12 2 2 4-4"/>',
  grid:'<rect x="3" y="3" width="7" height="7" rx="1"/><rect x="14" y="3" width="7" height="7" rx="1"/><rect x="3" y="14" width="7" height="7" rx="1"/><rect x="14" y="14" width="7" height="7" rx="1"/>',
  pulse:'<path d="M2 12h5l3-8 4 16 3-8h5"/>',
  bell:'<path d="M18 8a6 6 0 0 0-12 0c0 6-3 6-3 8h18c0-2-3-2-3-8m-8 12a2 2 0 0 0 4 0"/>',
  layers:'<path d="m12 3 9 5-9 5-9-5zm-9 9 9 5 9-5m-18 4 9 5 9-5"/>',
  folder:'<path d="M3 6a2 2 0 0 1 2-2h4l2 3h8a2 2 0 0 1 2 2v9a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2z"/>',
  network:'<circle cx="12" cy="5" r="2.5"/><circle cx="5" cy="18" r="2.5"/><circle cx="19" cy="18" r="2.5"/><path d="m10.5 7.5-4 8m7-8 4 8M8 18h8"/>',
  lock:'<rect x="5" y="10" width="14" height="11" rx="2"/><path d="M8 10V7a4 4 0 0 1 8 0v3m-4 5v2"/>',
  cube:'<path d="m12 2 9 5v10l-9 5-9-5V7zm-9 5 9 5 9-5m-9 5v10"/>',
  rules:'<path d="M7 3v18M17 3v18M4 8h6m4 7h6"/>',
  heart:'<path d="M3 11a5 5 0 0 1 9-4 5 5 0 0 1 9 4c0 5-9 10-9 10S3 16 3 11z"/><path d="M7 12h3l2-3 2 4h3"/>',
  book:'<path d="M12 6c-3-2-6-3-10-2v15c4-1 7 0 10 2 3-2 6-3 10-2V4c-4-1-7 0-10 2zm0 0v15"/>',
  arrow:'<path d="M4 12h15m-6-6 6 6-6 6"/>',
  clock:'<circle cx="12" cy="12" r="9"/><path d="M12 7v5l3 2"/>',
  menu:'<path d="M4 6h16M4 12h16M4 18h16"/>',
  search:'<circle cx="10" cy="10" r="6"/><path d="m15 15 5 5"/>',
  close:'<path d="m6 6 12 12M6 18 18 6"/>',
  cpu:'<rect x="5" y="5" width="14" height="14" rx="2"/><rect x="9" y="9" width="6" height="6"/><path d="M9 2v3m6-3v3m-6 14v3m6-3v3M2 9h3m-3 6h3m14-6h3m-3 6h3"/>',
  terminal:'<rect x="3" y="5" width="18" height="14" rx="2"/><path d="m7 9 3 3-3 3m6 0h4"/>',
};
const icon = name => `<svg aria-hidden="true" width="17" height="17" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.65" stroke-linecap="round" stroke-linejoin="round">${icons[name] || ""}</svg>`;

const pages = {
  overview:["Command center", "Monitor runtime activity, investigate alerts, and review host safeguards."],
  events:["Live events", "Inspect the latest records from the kernel telemetry stream."],
  threats:["Threat Monitor", "Follow current detector scores, evidence, and pending administrator reviews."],
  alerts:["Alerts", "Investigate scored findings and the evidence behind each alert."],
  processes:["Processes", "Review observed process generations, parent relationships, and activity."],
  files:["File activity", "Inspect attempted file opens and the paths supplied by their callers."],
  network:["Network", "Explore connection attempts by process, destination, port, and address family."],
  quarantine:["Quarantine", "Review process containment decisions and their recorded outcomes."],
  sandbox:["Sandbox", "Inspect approved fixture runs, isolation settings, and captured results."],
  rules:["Security rules", "Read the effective YAML rules and scoring policy loaded by the daemon."],
  health:["System health", "Review current daemon measurements and the documented benchmark."],
  demo:["Demo guide", "Walk through live telemetry, correlation, and approved response with harmless fixtures."],
};
const state = {tab:"overview", timer:null, serial:0, health:null, rows:[], policy:null, scoreScale:1};
const netInputs = ["#net-pid", "#net-destination", "#net-port", "#net-family"];
const searchPages = ["events", "files", "processes", "network", "alerts", "rules"];

const query = params => new URLSearchParams(Object.entries(params).filter(([, value]) => value !== "" && value != null)).toString();
async function api(path, params = {}) {
  const suffix = query(params);
  const response = await fetch("/api/" + path + (suffix ? "?" + suffix : ""));
  if (!response.ok) {
    const body = await response.json().catch(() => ({}));
    const error = new Error(body.error || "Request failed (" + response.status + ")");
    error.status = response.status;
    throw error;
  }
  return response.json();
}

const badge = (text, tone = "") => `<span class="badge ${tone}">${esc(text)}</span>`;
const severity = value => `<span class="sev ${Object.hasOwn(severityColors, value) ? value.toLowerCase() : ""}">${esc(human(value))}</span>`;
const notice = (text, error = false) => `<p class="notice${error ? " error" : ""}">${esc(text)}</p>`;
const empty = (text = "No matching records in the loaded logs.") => `<p class="empty">${esc(text)}</p>`;
const command = text => `<pre><code>${esc(text)}</code></pre>`;
const label = (title, subtitle = "") => `<span class="row-title">${esc(title)}</span>${subtitle ? `<span class="row-sub">${esc(subtitle)}</span>` : ""}`;
const action = (name, index, text) => `<button type="button" class="link-button" data-action="${name}" data-index="${index}">${esc(text)}</button>`;
const link = (tab, text) => `<a class="link-button" href="#${tab}">${esc(text)}${icon("arrow")}</a>`;
const card = (name, content, sub = "", extra = "") => `<section class="card"><header class="card-header"><div><h2>${esc(name)}</h2>${sub ? `<p>${esc(sub)}</p>` : ""}</div>${extra}</header>${content}</section>`;
const metrics = (cards, compact = false) => `<div class="metrics${compact ? " compact" : ""}">${cards.join("")}</div>`;
const metric = (name, value, foot, glyph, tone = "") => `<section class="metric"><div class="metric-label"><span class="metric-icon ${tone}">${icon(glyph)}</span>${esc(name)}</div><strong>${esc(value)}</strong><p>${esc(foot)}</p></section>`;
const facts = rows => `<dl class="facts">${rows.map(([key, value]) => `<div><dt>${esc(key)}</dt><dd>${esc(value ?? "Unavailable")}</dd></div>`).join("")}</dl>`;
const table = (heads, rows, emptyText) => rows.length ? `<div class="table-wrap"><table><thead><tr>${heads.map(head => `<th scope="col">${esc(head)}</th>`).join("")}</tr></thead><tbody>${rows.map(cells => `<tr>${cells.map((cell, i) => `<td data-label="${esc(heads[i])}">${cell}</td>`).join("")}</tr>`).join("")}</tbody></table></div>` : empty(emptyText);
const barList = pairs => {
  const max = Math.max(1, ...pairs.map(([, count]) => count));
  return pairs.length ? pairs.map(([name, count]) => `<div class="bar"><span>${esc(name)}</span><progress aria-label="${esc(name)}" max="${max}" value="${count}"></progress><strong>${number(count)}</strong></div>`).join("") : empty();
};
const diskSize = bytes => typeof bytes === "number" ? (bytes / 1024 / 1024).toFixed(2) + " MiB" : "—";
function uptime(seconds) {
  if (typeof seconds !== "number") return "—";
  const hours = Math.floor(seconds / 3600), minutes = Math.floor(seconds / 60) % 60;
  return hours ? `${hours}h ${minutes}m` : `${minutes}m ${seconds % 60}s`;
}
function observation(phase, result) {
  if (phase === "attempt") return "Attempt · outcome unknown";
  if (result === "success") return "Succeeded";
  if (result === "failure") return "Failed";
  return "Observed · outcome unknown";
}
function eventDetail(event) {
  const p = event.payload || {};
  if (event.event_type === "NETWORK_CONNECT") {
    const address = p.destination_address;
    return address ? (p.address_family === "IPv6" || address.includes(":") ? "[" + address + "]" : address)
      + (p.destination_port != null ? ":" + p.destination_port : "") : "Destination unavailable";
  }
  if (event.event_type === "PROCESS_FORK") return p.child?.tgid ? "Child PID " + p.child.tgid : "Child identity unavailable";
  if (event.event_type === "PROCESS_EXIT") return p.wait_status != null ? "Raw wait status " + p.wait_status : "Process leader exit";
  if (event.event_type === "CREDENTIAL_CHANGE") return p.operation || "Credential request";
  const path = p.path ?? (p.path_hex ? "Path bytes: " + p.path_hex : "Path unavailable");
  return path + (p.path_truncated ? " (partial path)" : "");
}
function processName(process) {
  return process?.comm ?? (process?.comm_hex ? "Name bytes: " + process.comm_hex : "Unknown process");
}
function alertTitle(alert) {
  if (alert.correlation_pattern) {
    const pattern = list(state.policy?.correlation_patterns).find(item => item.id === alert.correlation_pattern);
    return pattern?.name || alert.explanation?.split(" (" + alert.correlation_pattern + ",")[0] || alert.correlation_pattern;
  }
  if (alert.correlation === "process_sequence") return "Exec, file and network sequence";
  if (alert.correlation === "ancestry_sequence") return "Parent–child activity sequence";
  return alert.rules?.[0]?.name || alert.rules?.[0]?.id || "Security alert";
}
function alertReason(alert) {
  return alert.explanation ?? alert.rules?.[0]?.description ?? "No explanation was recorded.";
}
function risk(alert, visibleMax = state.scoreScale) {
  if (!Number.isFinite(alert.score)) return "—";
  const critical = alert.run_id && alert.run_id === state.policy?.run_id ? state.policy.detector?.threshold_critical : null;
  const max = Math.max(critical || Math.max(visibleMax, alert.score), 1);
  const context = critical ? "Visual scale: critical threshold " + critical : "Visual scale: highest score in this view";
  const color = Object.hasOwn(severityColors, alert.severity) ? alert.severity.toLowerCase() : "";
  return `<div class="risk ${color}" title="${esc(context)}"><strong>${number(alert.score)} <small>pts</small></strong>
    <progress aria-label="Risk score ${number(alert.score)}. ${esc(context)}" max="${max}" value="${Math.min(max, alert.score)}"></progress></div>`;
}
function distribution(counts) {
  const known = severities.map(key => [key, counts[key] || 0]);
  const total = known.reduce((sum, [, count]) => sum + count, 0);
  let position = 0;
  const stops = known.filter(([, count]) => count > 0).map(([key, count]) => {
    const start = position;
    position += count / total * 100;
    return `${severityColors[key]} ${start}% ${position}%`;
  });
  const gradient = stops.length ? ` style="background:conic-gradient(${stops.join(",")})"` : "";
  return `<div class="distribution"><div class="ring"${gradient}><div><strong>${number(total)}</strong><span>classified alerts</span></div></div>
    <ul class="severity-list">${known.map(([key, count]) => `<li>${severity(key)}<strong>${number(count)}</strong></li>`).join("")}</ul></div>`;
}
function drawTimeline(data) {
  const canvas = $("#activity-chart");
  if (!canvas) return;
  const points = data.timeline.map(bucket => Object.values(bucket).reduce((sum, value) => sum + value, 0));
  if (!points.some(Boolean)) return;
  const scale = window.devicePixelRatio || 1, width = canvas.clientWidth, height = canvas.clientHeight;
  canvas.width = width * scale;
  canvas.height = height * scale;
  const ctx = canvas.getContext("2d");
  ctx.scale(scale, scale);
  const top = 12, bottom = height - 9, left = 38, right = width - 7, max = Math.max(...points);
  ctx.font = "10px system-ui";
  for (let index = 0; index < 5; index++) {
    const y = top + (bottom - top) * index / 4;
    ctx.strokeStyle = "#27364e";
    ctx.fillStyle = "#9caec8";
    ctx.beginPath(); ctx.moveTo(left, y); ctx.lineTo(right, y); ctx.stroke();
    ctx.fillText(String(Math.round(max * (4 - index) / 4)).slice(0, 10), 0, y + 3);
  }
  const pitch = (right - left) / points.length;
  const fill = ctx.createLinearGradient(0, top, 0, bottom);
  fill.addColorStop(0, "#63a9ff"); fill.addColorStop(1, "#214f86");
  ctx.fillStyle = fill;
  points.forEach((count, index) => {
    const bar = count / max * (bottom - top);
    ctx.fillRect(left + pitch * index + 1, bottom - bar, Math.max(pitch - 2, 1), bar);
  });
  canvas.setAttribute("aria-label", `Activity in ${data.bucket_s}-second intervals, peak ${number(max)} events per interval`);
}

function overview(data, health, model) {
  model.rows = data.recent_alerts || [];
  model.scoreScale = Math.max(1, ...model.rows.map(x => x.r.score || 0));
  const attached = health.status === "attached", currentRun = !health.run_id || health.run_id === data.run_id;
  const eventLog = data.files.events, alertLog = data.files.alerts;
  const lastAction = data.journals?.quarantine, lastSandbox = data.journals?.sandbox;
  const chart = data.timeline.some(bucket => Object.keys(bucket).length) ? `<canvas id="activity-chart" class="chart" role="img" aria-label="Event activity"></canvas>
    <div class="chart-caption"><span>${data.timeline.length * data.bucket_s / 60} min before latest event</span><span>Latest captured event</span></div>` : empty("No event activity available yet.");
  const protections = [
    ["shield", "Kernel monitoring", attached ? health.hooks + " hooks attached · " + (health.scope === "all" ? "All activity classes" : "Process scope") : "Live attachment unavailable in this view"],
    ["rules", "Detection policy", health.policy_available ? "Daemon policy snapshot available" : "Loaded policy unavailable"],
    ["lock", "Process containment", lastAction
      ? "Last recorded: " + human(lastAction.action) + " · " + (lastAction.stage === "signal_sent" ? "signal accepted" : human(lastAction.stage))
      : "Administrator approval required · no journal action shown"],
    ["network", "Network restrictions", "Explicit CLI apply · rule state available via CLI"],
    ["cube", "Sandbox", lastSandbox ? "Last recorded: " + profile(lastSandbox.profile) + " · " + human(lastSandbox.status)
      : "Bundled fixtures · explicit CLI approval"],
  ];
  const recent = table(["Finding", "Severity", "Risk", "Observed"], model.rows.map(({r, t}, i) => [
    action("alert", i, alertTitle(r)) + `<span class="row-sub">${esc(processName(r.process))}${r.process?.tgid ? " · PID " + esc(r.process.tgid) : ""}</span>`,
    severity(r.severity), risk(r, model.scoreScale), esc(timestamp(t)),
  ]), "No alerts in the loaded alert log.");
  return metrics([
    metric("Events loaded", eventLog.error ? "—" : number(data.total_events), "Active event log window", "pulse"),
    metric("Total alerts", alertLog.error ? "—" : number(data.total_alerts), number(data.severity.CRITICAL || 0) + " critical in loaded window", "bell", "red"),
    metric("Network attempts", eventLog.error ? "—" : number(data.types.NETWORK_CONNECT || 0), "Connect observations in loaded window", "network", "teal"),
    metric("Event types", eventLog.error ? "—" : number(Object.keys(data.types).length), attached ? health.hooks + " hooks attached" : "From available records", "layers", "violet"),
  ]) + (eventLog.error || alertLog.error ? notice("A log source is unavailable. Open System health for details.", true) : "") +
    `<div class="columns home">${card("Event activity", chart, currentRun ? "Latest recorded run · five-second buckets" : "Previous recorded run · waiting for current events", link("events", "View events"))}
      ${card("Threat severity", distribution(data.severity), "Distribution in the loaded alert log")}</div>
    <div class="columns home">${card("Recent alerts", recent, "Newest findings first", link("alerts", "All alerts"))}
      ${card("Protection status", `<ul class="protection">${protections.map(([glyph, text, detail]) => `<li><span>${icon(glyph)}</span><div><strong>${esc(text)}</strong><p>${esc(detail)}</p></div></li>`).join("")}</ul>`, "", link("health", "System health"))}</div>`;
}

const containmentCommandRows = [
  ["Check live process state", 'sudo bin/monitor containment status --log-dir "$LOG_DIR" --alert "$ALERT_ID"'],
  ["Approve quarantine", 'sudo bin/monitor quarantine --log-dir "$LOG_DIR" --alert "$ALERT_ID" --approve'],
  ["Approve release", 'sudo bin/monitor release --log-dir "$LOG_DIR" --alert "$ALERT_ID" --approve'],
  ["Approve termination", 'sudo bin/monitor terminate --log-dir "$LOG_DIR" --alert "$ALERT_ID" --approve'],
];
function commands(rows) {
  return rows.map(([title, code]) => `<div class="command"><strong>${esc(title)}</strong>${command(code)}</div>`).join("");
}
function outcome(record) {
  if (!record) return "—";
  if (record.stage === "verified") return badge("Outcome verified", "good");
  if (record.stage === "unconfirmed") return badge("Outcome unconfirmed", "warn");
  if (record.stage === "signal_sent") return badge("Signal accepted", "good");
  if (record.stage === "intent") return badge("Outcome pending", "warn");
  return badge((record.stage === "rejected" ? "Rejected" : "Failed") +
    (record.errno ? " · errno " + record.errno : ""), "bad");
}
function custodyStatus(row) {
  const recorded = Object.hasOwn(custody, row.recorded_state) ? custody[row.recorded_state] : "No custody recorded";
  return badge(recorded, row.recorded_state?.endsWith("_pending") ? "warn" : "info");
}
function journalNotice(result, name) {
  return (result.error ? notice(name + " journal unavailable: " + result.error, true) : "") +
    (result.invalid ? notice(number(result.invalid) + " unreadable journal records were omitted.", true) : "") +
    (result.truncated ? notice("Older records are outside the loaded journal window.") : "");
}
const sandboxNames = {checks:"Isolation checks", cpu:"CPU limit check", wall:"Wall-clock timeout"};
const profile = value => Object.hasOwn(sandboxNames, value) ? sandboxNames[value] : human(value);
const sandboxStatus = row => badge(human(row.status),
  row.status === "complete" ? "good" : row.status === "blocked" || row.status === "failed" ? "bad" :
    row.status === "timed_out" || row.status === "running" ? "warn" : "info");
function sandboxResult(result) {
  if (!result) return "Awaiting a result";
  if (result.error) return result.error;
  if (result.timed_out) return "Wall deadline reached";
  if (result.signal) return "Ended by signal " + result.signal;
  if (result.exit_code >= 0) return "Exit code " + result.exit_code;
  return "Outcome unavailable";
}

const views = {
  async overview(health, summary, model) { return overview(summary, health, model); },
  async events(_health, _summary, model) {
    model.rows = await api("events", {q:$("#q").value, type:$("#type").value, limit:120});
    return card("Recent events", table(["Observed", "Event", "Process", "Evidence", "Result"], model.rows.map((entry, i) => {
      const {r} = entry, p = r.process;
      return [esc(eventTime(entry)), action("event", i, eventName(r.event_type)),
        label(processName(p), p?.tgid ? "PID " + p.tgid : ""), esc(eventDetail(r)), esc(observation(r.phase, r.outcome))];
    })), "Up to 120 records · most recent first");
  },
  async files(_health, summary, model) {
    model.rows = await api("events", {q:$("#q").value, type:"FILE_OPEN", limit:120});
    return `<div class="columns">${card("File-open observations", table(["Observed", "Path", "Process", "Call"], model.rows.map((entry, i) => {
      const {r} = entry, p = r.process;
      return [esc(eventTime(entry)), action("event", i, eventDetail(r)), label(processName(p), p?.tgid ? "PID " + p.tgid : ""), esc(r.payload?.operation || "Open")];
    })), "Up to 120 records · caller-supplied paths")}${card("Most observed paths", barList(summary.top_paths), "From the loaded event window")}</div>`
      + notice("File-open records show attempts. Relative paths are kept as supplied by the caller.");
  },
  async network(_health, _summary, model) {
    const [pid, destination, port, family] = netInputs.map(id => $(id).value.trim());
    const data = await api("network", {q:$("#q").value, pid, destination, port, family, limit:120});
    model.rows = data.rows;
    return metrics([
      metric("Matching attempts", number(data.total), "Across the loaded event window", "network", "teal"),
      metric("Showing", number(data.rows.length), "Most recent matching records", "pulse"),
    ], true) + `<div class="columns">${card("Connections by destination", table(["Observed", "Process", "Destination", "Family", "Observation"], data.rows.map((entry, i) => {
      const {r} = entry, p = r.process, n = r.payload || {};
      return [esc(eventTime(entry)), label(processName(p), p?.tgid ? "PID " + p.tgid : ""),
        action("event", i, eventDetail(r)), esc(n.address_family || n.family || "—"),
        esc(observation(n.connection_phase ?? r.phase, n.connection_outcome ?? r.outcome))];
    })))}${card("Top processes", barList(data.processes.map(p => [`${p.comm ?? "Unknown process"} · PID ${p.pid ?? "?"}${p.start_ns ? " · generation " + p.start_ns : ""}`, p.attempts])), "Matching attempts by process generation")}</div>`
      + card("Administrator controls", `<p class="muted">The CLI applies a destination restriction only after explicit approval. The connection view reports attempts.</p>
        <details><summary>Inspect the current restrictions</summary>${command("sudo bin/monitor network restrict list")}</details>`, "", link("demo", "Demo workflow"));
  },
  async processes(_health, _summary, model) {
    model.rows = await api("processes", {q:$("#q").value});
    return card("Observed processes", table(["Process", "PID / Parent", "Events", "Alerts", "Last observed"], model.rows.map((p, i) => [
      action("process", i, p.comm || "Unknown process") + `<span class="row-sub">${p.exit_seen ? "Leader exit seen" : "No leader exit observed"}</span>`,
      esc(p.tgid ?? "—") + " / " + esc(p.parent_tgid ?? "—"), number(p.count), number(p.alerts),
      esc(Number.isFinite(p.t) ? timestamp(p.t) : (p.last / 1e9).toFixed(3) + "s since boot"),
    ])), "Grouped by PID and process generation");
  },
  async threats(_health, _summary, model) {
    const data = await api("threats");
    const pending = data.pending.map(entry => {
      const index = model.rows.push(entry) - 1;
      const {alert} = entry;
      return [action("review-case", index, alertTitle(alert)), esc(processName(alert.process) + " · PID " + alert.process.tgid),
        severity(alert.severity), risk(alert), badge("Verified stopped", "warn"), esc(entry.review_seconds + " s")];
    });
    const rows = data.rows.map(row => {
      const index = model.rows.push({row, events:data.events, run:data.run_id ?? _health.run_id}) - 1;
      const rules = [...new Set(row.score_factors.map(factor => factor.rule_id).filter(Boolean))];
      return [action("risk-process", index, processName(row)), esc(row.tgid), severity(row.severity), risk(row),
        esc(rules.join(", ") || "—"), esc(row.patterns.join(", ") || "—"),
        row.containment === "leader_stopped" ? badge("Verified stopped", "warn") :
          row.containment ? badge(human(row.containment), "info") : "—"];
    });
    return (data.review_error ? notice(data.review_error, true) : "") +
      (data.review_enabled ? card("Pending administrator reviews", pending.length ?
        table(["Finding", "Process", "Severity", "Risk", "State", "Review window"], pending)
        : empty("No designated process is awaiting review.")) : "") +
      card("Live process risk ranking", data.live ?
        table(["Process", "PID", "Severity", "Score", "Matched rules", "Patterns", "Containment"], rows,
          "No active process generations have a scored match.") : empty("Waiting for a fresh detector snapshot from a live managed session."));
  },
  async alerts(_health, _summary, model) {
    if (!state.policy && state.health?.policy_available) state.policy = (await api("rules")).policy;
    model.rows = await api("alerts", {q:$("#q").value, sev:$("#sev").value, limit:120});
    model.scoreScale = Math.max(1, ...model.rows.map(x => x.r.score || 0));
    return card("Alert investigations", table(["Finding", "Severity", "Risk", "Process", "Observed"], model.rows.map(({r, t}, i) => [
      action("alert", i, alertTitle(r)) + `<span class="row-sub">${esc(alertReason(r))}</span>`, severity(r.severity),
      risk(r, model.scoreScale), label(processName(r.process), r.process?.tgid ? "PID " + r.process.tgid : ""), esc(timestamp(t)),
    ])), "Select a finding to inspect its evidence, process identity, and score contributions.");
  },
  async quarantine(_health, _summary, model) {
    const data = await api("quarantine");
    model.rows = data.rows;
    const pending = data.rows.filter(row => row.recorded_state?.endsWith("_pending")).length;
    const stops = data.rows.filter(row => row.recorded_state === "stop_requested").length;
    const released = data.rows.filter(row => row.recorded_state === "released").length;
    const rows = data.rows.map((row, index) => [
      action("containment", index, row.comm || (row.comm_hex ? "Name bytes: " + row.comm_hex : "Unknown process")) +
        `<span class="row-sub">${row.pid ? "PID " + esc(row.pid) + " · " : ""}${esc(row.alert_id)}</span>`,
      custodyStatus(row), row.severity ? severity(row.severity) + " " + number(row.score) + " pts" : "—",
      esc(auditTime(row.quarantine)), outcome(row.release), outcome(row.terminate),
    ]);
    return metrics([
      metric("Recorded cases", number(data.total), "In the loaded audit journal", "lock"),
      metric("Stop accepted", number(stops), "Last recorded · shown cases", "shield", "teal"),
      metric("Continue accepted", number(released), "Last recorded · shown cases", "arrow", "violet"),
      metric("Pending intents", number(pending), "Shown cases needing review", "clock", "red"),
    ]) + journalNotice(data, "Containment") +
      card("Containment cases", table(["Process / Alert", "Recorded custody", "Risk", "Quarantine time", "Release", "Termination"],
        rows, "No administrator containment actions recorded."), `Showing ${data.rows.length} of ${data.total} cases · select a process to open its audit timeline.`) +
      card("Administrator workflow", notice("Accepted signals are journaled outcomes. Run containment status to verify the process’s current state.") +
        `<details><summary>Show approved CLI workflow</summary><p class="muted">Set LOG_DIR to the active log directory. Use the original alert ID for release or termination.</p>${commands(containmentCommandRows)}</details>`);
  },
  async sandbox(_health, _summary, model) {
    const data = await api("sandbox");
    model.rows = data.rows;
    const count = predicate => number(data.rows.filter(predicate).length);
    return metrics([
      metric("Recorded runs", number(data.rows.length), "Latest journal sessions shown", "cube"),
      metric("Isolation ready", count(r => r.result?.isolation_ready), "Runs that completed isolation setup", "shield", "teal"),
      metric("Wall timeouts", count(r => r.result?.timed_out), "Enforced deadlines", "clock", "violet"),
      metric("Blocked or failed", count(r => r.status === "blocked" || r.status === "failed"), "Journal outcomes", "lock", "red"),
    ]) + journalNotice(data, "Sandbox") +
      card("Analysis runs", table(["Profile", "Status", "Isolation", "Result", "Recorded"], data.rows.map((row, i) => [
        action("sandbox", i, profile(row.profile)), sandboxStatus(row),
        row.result ? badge(row.result.isolation_ready ? "Ready" : "Unavailable", row.result.isolation_ready ? "good" : "") : badge("Pending", "warn"),
        esc(sandboxResult(row.result)), esc(auditTime(row)),
      ]), "No approved sandbox fixture runs recorded."), "Select a profile for its timeline, isolation settings, and output.") +
      card("Administrator workflow", `<p class="muted">The CLI runs the bundled fixture only after an administrator approves it. The runner blocks execution when isolation setup fails.</p>
        <details><summary>Show approved fixture commands</summary>${commands(Object.entries(sandboxNames).map(([key, title]) => [title,
          'sudo bin/monitor sandbox run --demo ' + key + ' --log-dir "$LOG_DIR" --approve']))}</details>`);
  },
  async rules() {
    state.policy ??= (await api("rules")).policy;
    if (!state.policy) return empty("No loaded policy is available in this view. Start the managed monitor to inspect its effective YAML configuration.");
    const {rules, detector, correlation_patterns, run_id} = state.policy;
    const q = $("#q").value.trim().toLowerCase();
    const found = list(rules).filter(rule => !q || JSON.stringify(rule).toLowerCase().includes(q));
    const patterns = list(correlation_patterns).filter(pattern => !q || JSON.stringify(pattern).toLowerCase().includes(q));
    const settings = [["Correlation window", "correlation_window_ns"], ["Alert cooldown", "alert_cooldown_ns"]]
      .map(([name, key]) => [name, (detector?.[key] / 1e9) + " s"]);
    return (detector ? metrics(severities.map((value, i) => metric(human(value) + " threshold",
      number(detector["threshold_" + value.toLowerCase()]) + " pts", "Effective minimum score", "rules", ["red", "", "violet", "teal"][i]))) +
      card("Correlation policy", facts([...settings, ["Minimum stage severity", human(detector.correlation_min_rule_severity)],
        ["Per-rule cap", number(detector.per_rule_cap) + " pts"], ["Ancestry bonus", number(detector.ancestry_bonus) + " pts"],
        ["Exec-pair deduplication", detector.deduplicate_exec_pairs ? "On" : "Off"],
        ["Process window capacity", number(detector.process_window_capacity)]])) : notice("YAML detection is disabled in the active session.")) +
      (patterns.length ? card("Behavioral patterns", table(["Pattern", "Ordered rule tags", "Maximum window", "Bonus"],
        patterns.map(pattern => [label(pattern.name, pattern.id), list(pattern.steps).map(step =>
          esc(eventName(step.event_type) + " · " + list(step.tags).map(tag => tag.value).join(" or ")) +
          (step.has_enabled_rule ? "" : ' <span class="muted">(no enabled rule)</span>')).join("<br>"),
        number(pattern.window_ns / 1e9) + " s", "Up to " + number(pattern.bonus) + " pts"])),
        "Rule window overrides can shorten these windows. The full network sequence takes precedence over the shorter pattern.") : "") +
      card("Loaded YAML rules", found.length ? `<div class="rule-list">${found.map(rule => card(rule.name || rule.id,
        `<div class="rule-status">${badge(rule.enabled ? "Enabled" : "Disabled", rule.enabled ? "good" : "")}${severity(rule.severity)}${badge(eventName(rule.event_type), "info")}</div>
        <p>${esc(rule.description || "No description supplied.")}</p>
        <details><summary>Match conditions and scoring</summary>${facts([
          ["Condition logic", rule.match === "all" ? "All clauses" : "Any clause"],
          ...Object.entries(rule.conditions || {}).map(([key, value]) => [human(key),
            Array.isArray(value) ? value.map(item => item.value).join(", ") : key.endsWith("_ns") ? (value / 1e9) + " s" :
            typeof value === "boolean" ? (value ? "Yes" : "No") : value]),
          ["Score weight", rule.weight ? number(rule.weight) + " pts" : "Derived from severity"],
          ["Correlation window override", rule.correlation_window_ns ? (rule.correlation_window_ns / 1e9) + " s" : "Global policy"],
          ...(rule.tags?.length ? [["Tags", rule.tags.map(tag => tag.value).join(", ")]] : []),
        ])}</details>`, rule.id)).join("")}</div>` : empty("No policies match this search."),
      `Run ${run_id || "unavailable"} · ${found.length} of ${list(rules).length} loaded rules · captured at startup`);
  },
  async health(health, summary) {
    const live = health.status === "attached", m = health.metrics;
    const liveCards = live ? metrics([
      metric("Daemon CPU", m?.cpu_percent != null ? m.cpu_percent.toFixed(2) + "%" : "—",
        m ? "Interval sample · one core = 100%" : "Procfs sample unavailable", "cpu"),
      metric("Resident memory", diskSize(m?.rss_bytes), "Current daemon RSS", "layers", "teal"),
      metric("Daemon uptime", uptime(m?.uptime_seconds), "Since process start", "clock", "violet"),
      metric("Attached hooks", number(health.hooks), health.scope === "all" ? "All activity classes" : "Process scope", "shield"),
    ]) : notice("Live metrics are only available for an active managed monitor session.");
    const logs = ["events", "alerts"].map(key => {
      const log = summary.files[key];
      return `<div class="command"><strong>${esc(human(key))}</strong><p class="mono muted">${esc(log.path)}</p>
        ${log.error ? notice(log.error, true) : facts([["Retained in view", number(log.kept)],
        ["Records read in active file", number(log.records)], ["Active file size", diskSize(log.size)], ["Invalid lines", number(log.invalid_lines)]])}</div>`;
    }).join("");
    return card("Current daemon measurements", liveCards +
      (live ? facts([["Daemon PID", health.pid], ["Run ID", health.run_id], ["Latest sample", timestamp(m?.sampled_unix_ms)],
        ["CPU sample", m?.cpu_percent != null ? "Measured over the previous interval" : m ? "Waiting for the next sample" : "Unavailable"]]) : ""),
      live ? "Live · sampled from the daemon’s Linux process record" : "No current process sample") +
      card("Log health", logs, "Active segments · the event log rotates at 16 MiB") +
      card("Preliminary benchmark", notice("Historical measurements. No workload slowdown was observed in these trials. The sample does not establish a performance improvement.") +
        facts([["Host CPU", "Intel Core i5-1334U · 12 logical CPUs"], ["Usable memory", "14 GiB"],
          ["Daemon lifetime-average CPU", "0.3%"], ["Daemon RSS", "18,572 KiB"]]) +
        table(["Condition", "Trial 1", "Trial 2", "Trial 3", "Median"],
          [["Baseline", "4.75 s", "4.34 s", "4.75 s", "4.75 s"], ["Monitored", "4.42 s", "4.25 s", "4.29 s", "4.29 s"]]),
        "Historical · recorded in docs/TEST_RESULTS.md");
  },
  async demo() { return demoGuide(); },
};

function eventDialog(row, backToAlert = false) {
  const r = row.r, p = r.process, data = r.payload || {};
  const eventFacts = [["Record", "#" + (r.event_id ?? "unknown")], ["Observed", eventTime(row)],
    ["Observation", observation(r.phase, r.outcome)], ["Run ID", r.run_id]];
  if (r.event_type === "FILE_OPEN") eventFacts.push(["System call", data.operation], ["Directory descriptor", data.dirfd]);
  if (r.event_type === "NETWORK_CONNECT") eventFacts.push(["Address family", data.address_family || data.family]);
  if (data.requested) eventFacts.push(["Credential arguments", list(data.requested).map(x => x.unchanged ? "unchanged" : x.value).join(", ")]);
  present(eventName(r.event_type), (backToAlert ? '<button class="link-button" type="button" data-action="back-alert">Back to alert investigation</button>' : "") +
    card("Event evidence", `<p class="mono">${esc(eventDetail(r))}</p>` + facts(eventFacts)) +
    processCard(p) + `<details><summary>Original event record</summary>${command(JSON.stringify(r, null, 2))}</details>`);
}
function processCard(p, containment) {
  return card("Process identity", facts([
    ["Process", processName(p)], ["PID", p?.tgid], ["Executable", p?.executable ?? p?.executable_hex],
    ["Parent PID", p?.parent?.tgid ?? p?.parent_tgid], ["User ID", p?.uid],
    ["Process start (ns)", p?.start_ns], ...(containment ? [["Boot ID", containment.boot_id], ["Start ticks", containment.start_ticks]] : []),
  ]));
}
function processDialog(p) {
  present(p.comm || "Process details", processCard(p) +
    card("Observed activity", facts([["Group ID", p.gid], ["Run ID", p.run_id], ["Events", p.count],
      ["Alerts", p.alerts], ["Leader exit observed", p.exit_seen ? "Yes" : "No"]]) +
      barList(Object.entries(p.types).map(([type, count]) => [eventName(type), count]))));
}

// A running dashboard can serve newly edited static assets before its server is restarted.
let reviewEndpointAvailable = true;

async function liveReview(parameters) {
  if (!parameters || Object.values(parameters).some(value => value == null)) return {};
  try {
    if (reviewEndpointAvailable) {
      try {
        const status = await api("review", parameters);
        return {entry:status.pending[0], error:status.review_error};
      } catch (error) {
        if (error.status !== 404) throw error;
        reviewEndpointAvailable = false;
      }
    }
    const status = await api("threats");
    const entry = status.pending.find(({alert}) => parameters.alert ?
      alert.alert_id === parameters.alert : alert.run_id === parameters.run &&
      alert.process?.tgid === parameters.pid && Number.isSafeInteger(alert.process.start_ns) &&
      String(alert.process.start_ns) === parameters.start);
    return {entry, error:status.review_error};
  } catch {
    return {error:"Live administrator review status is unavailable."};
  }
}

function reviewControls({entry, error}) {
  if (!entry) return error ? card("Administrator decision", notice(error, true)) : "";
  const choices = [["release", "Release"], ["keep", "Keep Quarantined"], ["terminate", "Terminate"]];
  return card("Administrator decision",
    `<p>The workload is verified stopped. This hold has <strong id="review-seconds">${esc(entry.review_seconds)}</strong> seconds remaining.</p>
    <div class="rule-status">${choices.map(([key, label]) =>
      `<button type="button" class="button" data-review="${key}" data-case="${esc(entry.alert.alert_id)}">${label}</button>`).join("")}</div>
    <p id="review-result" role="status"></p>`);
}

function reviewPanel(review) {
  return `<div id="review-controls">${reviewControls(review)}</div>`;
}

function watchReview(parameters, initial) {
  if (!parameters) return;
  const version = dialogVersion;
  let current = initial;
  let reading = false;
  reviewTimer = setInterval(async () => {
    if (reading || reviewSubmitting || !$("#dlg").open || dialogVersion !== version) return;
    reading = true;
    const next = await liveReview(parameters);
    reading = false;
    if (reviewSubmitting || dialogVersion !== version || !$("#dlg").open || !$("#review-controls")) return;
    const key = result => result.entry?.alert.alert_id;
    if (key(current) !== key(next) || current.error !== next.error)
      $("#review-controls").innerHTML = reviewControls(next);
    else if (next.entry && $("#review-seconds"))
      $("#review-seconds").textContent = next.entry.review_seconds;
    current = next;
  }, 1000);
}

async function alertDialog(row) {
  const {r, t} = row;
  dialogAlert = row;
  present("Investigating alert", empty("Loading correlated evidence…"));
  const current = dialogVersion;
  const reviewParameters = r.alert_id ? {alert:r.alert_id} : null;
  const reviewPromise = liveReview(reviewParameters);
  const evidence = list(r.evidence);
  let eventRows = [];
  let evidenceError = false;
  if (r.run_id && evidence.length) {
    try {
      eventRows = await api("events", {run:r.run_id, ids:evidence.map(ref => ref.event_id).join(","), limit:32});
    } catch {
      evidenceError = true;
    }
  }
  const review = await reviewPromise;
  if (!$("#dlg").open || current !== dialogVersion) return;
  dialogEvents = eventRows;
  const byId = new Map(eventRows.map((event, index) => [event.r.event_id, [event, index]]));
  const hitDescription = r.correlation_pattern
    ? (r.ancestor ? "The detector linked rule matches across a verified parent–child relationship."
      : "The detector linked ordered rule matches for one process generation.")
    : r.correlation === "process_sequence"
    ? "The detector linked a successful image replacement, a file-open attempt, and a connection attempt for the same process generation."
    : r.correlation === "ancestry_sequence"
      ? "The detector used a verified parent–child relationship to link execution and file activity to a later connection attempt."
      : "The detector scored activity matching the rule conditions below.";
  const timeline = evidence.map(ref => {
    const match = byId.get(ref.event_id), event = match?.[0], process = event?.r.process;
    const title = event ? action("evidence", match[1], eventName(event.r.event_type)) : label("Evidence #" + ref.event_id);
    return `<li>${title}<span class="row-sub">${esc(event ? eventTime(event) : "Outside the loaded event window")}
      · ${esc(observation(ref.phase, ref.outcome))}${process?.tgid ? " · PID " + esc(process.tgid) : ""}</span>
      ${event ? `<p class="mono">${esc(eventDetail(event.r))}</p>` : ""}</li>`;
  }).join("");
  const rules = list(r.rules).map(rule => `<li>${label(rule.name || rule.id || "Rule", rule.id)}
    <p class="muted">${esc(rule.description || "No description recorded.")}</p></li>`).join("");
  const factors = list(r.score_factors).map(factor => [esc(factor.rule_id || "Correlation"),
    esc(factor.reason || "Score contribution"), number(factor.points) + " pts" + (factor.capped ? " · capped" : ""),
    factor.event_id != null ? "#" + esc(factor.event_id) : "—"]);
  const alertSummary = `<div class="rule-status">${severity(r.severity)}</div><p>${esc(hitDescription)}</p>` + risk(r) +
    facts([["Alert ID", r.alert_id], ["Observed", timestamp(t)], ["Trigger record", r.trigger_event_id],
      ...(r.correlation_pattern ? [["Pattern", r.correlation_pattern]] : []), ["Run ID", r.run_id]]) +
    `<p class="muted">${esc(alertReason(r))}</p>`;
  present(alertTitle(r), reviewPanel(review) + card("Finding and risk", alertSummary) +
    processCard(r.process, r.containment_identity) +
    (r.ancestor ? card("Correlated ancestor", facts([["Parent PID", r.ancestor.tgid], ["Parent start (ns)", r.ancestor.start_ns],
      ["Name", r.ancestor.comm], ["Executable", r.ancestor.executable]])) : "") +
    card("Evidence timeline", evidenceError ? notice("Linked event records could not be read.", true) +
      (timeline ? `<ol class="timeline">${timeline}</ol>` : empty()) : timeline ? `<ol class="timeline">${timeline}</ol>` : empty("No evidence links were logged."),
      "Event sequence and observation outcomes") +
    card("Matched rules", rules ? `<ul class="stack">${rules}</ul>` : empty("No rule details were logged.")) +
    (factors.length ? card("Score contributions", table(["Rule", "Reason", "Contribution", "Evidence"], factors)) : "") +
    (r.containment_identity && !review.entry ? card("Administrator review", notice("This alert carries a boot-scoped process identity. The containment backend revalidates eligibility and identity before any approved action."),
      "", link("quarantine", "Containment workflow")) : ""));
  watchReview(reviewParameters, review);
}
async function riskProcessDialog(entry) {
  const {row, events, run} = entry;
  present("Investigating process", empty("Loading live hold status…"));
  const current = dialogVersion;
  const reviewParameters = run ? {run, pid:row.tgid, start:row.review_start_ns ?? (Number.isSafeInteger(row.start_ns) ? String(row.start_ns) : null)} : null;
  const review = await liveReview(reviewParameters);
  if (!$("#dlg").open || current !== dialogVersion) return;
  dialogEvents = row.evidence_ids.map(id => events[id]).filter(Boolean)
    .sort((a, b) => a.r.timestamp_monotonic_ns - b.r.timestamp_monotonic_ns);
  dialogAlert = null;
  const timeline = dialogEvents.map((event, i) => `<li>${action("evidence", i, eventName(event.r.event_type))}
    <span class="row-sub">${esc(eventTime(event))} · PID ${esc(event.r.process?.tgid)}</span>
    <p class="mono">${esc(eventDetail(event.r))}</p></li>`).join("");
  const factors = row.score_factors.map(factor => [esc(factor.rule_id || "Correlation"),
    esc(factor.reason), esc(factor.points + " pts" + (factor.capped ? " · capped" : "")), "#" + esc(factor.event_id)]);
  present(processName(row) + " risk", reviewPanel(review) + card("Current detector assessment", risk(row) + facts([
    ["PID", row.tgid], ["Severity", human(row.severity)], ["Patterns", row.patterns.join(", ") || "—"],
    ["Containment", human(review.entry ? review.entry.state : row.containment)],
    ...(row.containment_check ? [["Failed check", human(row.containment_check)]] : [])])) +
    card("Score contributions", table(["Rule", "Reason", "Contribution", "Evidence"], factors)) +
    card("Evidence timeline", timeline ? `<ol class="timeline">${timeline}</ol>` : empty("Evidence is outside the loaded event window.")));
  watchReview(reviewParameters, review);
}

function reviewCaseDialog(entry) {
  return alertDialog({r:entry.alert, t:entry.alert.wall_time_unix_ns / 1e6});
}

async function containmentDialog(row) {
  present("Containment case", empty("Loading audit history…"));
  const current = dialogVersion;
  const [result, review] = await Promise.all([api("quarantine", {alert:row.alert_id}), liveReview({alert:row.alert_id})]);
  if (!$("#dlg").open || current !== dialogVersion) return;
  const detail = result.rows[0];
  if (!detail) return present("Containment case", empty("This case is outside the loaded journal window."));
  const alias = detail.identity_source === "rejected candidate" ? "Rejected candidate" : detail.identity_source === "alert" ? "Associated alert" : "Containment journal";
  const report = facts([["Process", detail.comm ?? detail.comm_hex], ["PID", detail.pid], ["Alert ID", detail.alert_id],
    ["Boot ID", detail.boot_id], ["Start ticks", detail.start_ticks], ["Identity source", detail.boot_id ? alias : null],
    ["Quarantine time", auditTime(detail.quarantine)], ["Score", detail.score], ["Severity", human(detail.severity)]]);
  const history = list(detail.history).map(entry => `<li>${label(human(entry.action), auditTime(entry))}${outcome(entry)}
    ${entry.observation ? `<p>${esc(human(entry.observation))}</p>` : ""}
    ${entry.failure_check ? `<p>Failed check · ${esc(human(entry.failure_check))}</p>` : ""}
    <p class="muted">Operator UID ${esc(entry.operator_uid ?? "—")} · UID ${esc(entry.actor_uid ?? "—")} · Effective UID ${esc(entry.actor_euid ?? "—")} · Login UID ${esc(entry.actor_login_uid ?? "—")}</p>
    <p class="row-sub mono">Request ${esc(entry.request_id ?? "—")}${entry.signal ? " · Signal " + esc(entry.signal) : ""}</p></li>`).join("");
  present(detail.comm ? detail.comm + " containment case" : "Containment case",
    reviewPanel(review) + card("Process and recorded custody", report + `<p>${custodyStatus(detail)}</p>` +
      notice("Custody reflects the last recorded journal state. Verify the current process state through the CLI.")) +
    card("Associated alert", detail.alert_available ?
      `<p>${esc(detail.reason || "No explanation was logged.")}</p>` +
        `<button type="button" class="link-button" data-alert-key="${esc(detail.alert_id)}">Open alert investigation ${icon("arrow")}</button>`
      : empty("Associated alert details are outside the loaded alert window.")) +
    card("Administrator action timeline", history ? `<ol class="timeline">${history}</ol>` : empty(),
      "Most recent records first") +
    `<details class="card"><summary>Show CLI workflow</summary>${commands(containmentCommandRows)}</details>`);
  watchReview({alert:row.alert_id}, review);
}
async function sandboxDialog(row) {
  present(profile(row.profile), empty("Loading sandbox timeline…"));
  const current = dialogVersion;
  const {rows, history} = await api("sandbox", {session:row.session_id});
  if (!$("#dlg").open || current !== dialogVersion) return;
  const latest = rows[0] || row, m = latest.result;
  const settingsLabels = {network:"Network", filesystem:"Filesystem", processes:"Processes", privileges:"Privileges",
    wall_seconds:"Wall timeout (s)", cpu_seconds:"CPU limit (s)", memory_bytes:"Memory limit (bytes)",
    file_bytes:"File size limit (bytes)", open_files:"Open file limit", uid_process_limit:"Mapped UID process limit"};
  const timeline = list(history).map(entry => `<li>${label(human(entry.status), auditTime(entry))}${sandboxStatus(entry)}
    <p class="row-sub">Administrator effective UID ${esc(entry.actor_euid ?? "—")}</p></li>`).join("");
  present(profile(latest.profile),
    card("Run result", `<p>${sandboxStatus(latest)}</p>` + facts([["Result", sandboxResult(m)],
      ["Isolation", m ? m.isolation_ready ? "Ready" : "Unavailable" : "Pending"],
      ["CPU time", m?.cpu_time_us != null ? (m.cpu_time_us / 1e6).toFixed(3) + " s" : null],
      ["Wall time", m?.wall_time_us != null ? (m.wall_time_us / 1e6).toFixed(3) + " s" : null],
      ["Peak RSS", diskSize(m?.peak_memory_bytes)], ["Session", latest.session_id]])) +
    card("Isolation settings", facts(Object.entries(latest.settings || {}).map(([key, value]) =>
      [Object.hasOwn(settingsLabels, key) ? settingsLabels[key] : human(key), value]))) +
    card("Execution timeline", timeline ? `<ol class="timeline">${timeline}</ol>` : empty()) +
    card("Captured workload output", latest.output || latest.output_hex ? command(latest.output ?? ("Hex output\n" + latest.output_hex))
      + (m?.output_truncated ? notice("The bounded output capture reached its limit.") : "") : empty("No output recorded.")));
}

function demoGuide() {
  const start = "bin/monitor-demo prepare\nbin/monitor-demo start";
  const observe = "bin/monitor-demo test benign\nbin/monitor-demo test execution\nbin/monitor-demo test file\nbin/monitor-demo test network";
  return card("Start a live session", `<p>Run from the checkout in a native Ubuntu terminal. The launcher prompts for sudo when starting live monitoring. Open the printed loopback URL and use the session password shown by the CLI instructions.</p>`
    + command(start), "Build, log, and monitor from the same checkout", link("overview", "Command center")) +
    `<div class="columns equal">${card("Observe a harmless workload", `<p>Run this as your ordinary user. Open Events and File activity to find the process and file observations. Network and credential syscall-entry records show attempts.</p>`
      + command(observe), "", link("events", "Live events"))}
      ${card("Inspect sandbox isolation", `<p>Use the active session log directory. The checks profile verifies isolation with the bundled workload after explicit approval.</p>`
      + command('sudo bin/monitor sandbox run --demo checks --log-dir "$PWD/logs/academic-demo" --approve'), "", link("sandbox", "Sandbox"))}</div>` +
    card("Watch a live threat accumulate risk",
      command("bin/monitor-demo test combined") +
      `<p>Run the command in a second terminal while Threat Monitor is open. After the execution and test-file stages, the localhost connection completes CORR_001. Open the pending review to inspect its evidence and choose Release, Keep Quarantined, or Terminate.</p>`,
      "Uses the live managed session", link("threats", "Threat Monitor")) +
    card("Finish the demo", command("bin/monitor-demo status\nbin/monitor-demo stop") +
      `<p class="muted">Stop runs only for the launcher’s own log directory. JSONL output stays on disk.</p>`);
}

let dialogVersion = 0;
let dialogEvents = [];
let dialogAlert = null;
let reviewTimer;
let reviewSubmitting = false;
function present(title, content) {
  clearInterval(reviewTimer);
  reviewSubmitting = false;
  dialogVersion++;
  $("#dialog-title").textContent = title;
  $("#dialog-body").innerHTML = content;
  const dialog = $("#dlg");
  if (!dialog.open) dialog.showModal();
  dialog.scrollTop = 0;
}
const detailActions = {
  alert: alertDialog, "risk-process": riskProcessDialog, "review-case": reviewCaseDialog, event: eventDialog, process: processDialog, containment: containmentDialog, sandbox: sandboxDialog,
};
$("#view").addEventListener("click", async event => {
  const button = event.target.closest("button[data-action]");
  if (!button) return;
  const row = state.rows[Number(button.dataset.index)];
  const handler = detailActions[button.dataset.action];
  if (row && handler) {
    let version = dialogVersion;
    try {
      const result = handler(row);
      version = dialogVersion;
      await result;
    } catch (error) {
      if ($("#dlg").open && version === dialogVersion) present("Record unavailable", notice(error.message, true));
    }
  }
});
$("#dialog-body").addEventListener("click", async event => {
  const button = event.target.closest("button");
  if (!button) return;
  try {
    if (button.dataset.review) {
      const choice = button.textContent.trim();
      if (!window.confirm(choice + " for this verified workload?")) return;
      const panel = $("#review-result"), version = dialogVersion;
      const buttons = [...$("#dialog-body").querySelectorAll("button[data-review]")];
      buttons.forEach(item => { item.disabled = true; });
      reviewSubmitting = true;
      let finished = false;
      try {
        const response = await fetch("/api/review", {method:"POST",
          headers:{"Content-Type":"application/json", "X-Monitor-Review":"confirm"},
          body:JSON.stringify({alert_id:button.dataset.case, action:button.dataset.review})});
        const result = await response.json();
        if (!response.ok) throw new Error(result.error || "Review failed");
        if (version === dialogVersion) {
          panel.textContent = "Verified outcome · " + human(result.outcome);
          if (button.dataset.review === "keep")
            buttons.forEach(item => { item.disabled = false; });
          else {
            finished = true;
            clearInterval(reviewTimer);
          }
        }
      } catch (error) {
        if (version === dialogVersion) {
          panel.textContent = error.message;
          buttons.forEach(item => { item.disabled = false; });
        }
      } finally {
        if (!finished && version === dialogVersion) reviewSubmitting = false;
      }
      return;
    }
    if (button.dataset.action === "evidence" && dialogEvents[Number(button.dataset.index)])
      eventDialog(dialogEvents[Number(button.dataset.index)], true);
    if (button.dataset.action === "back-alert" && dialogAlert) await alertDialog(dialogAlert);
    if (button.dataset.alertKey) {
      const current = dialogVersion;
      const rows = await api("alerts", {id:button.dataset.alertKey, limit:1});
      if (!$("#dlg").open || current !== dialogVersion) return;
      if (rows.length) await alertDialog(rows[0]);
      else present("Alert unavailable", empty("The associated alert is outside the loaded alert window."));
    }
  } catch (error) {
    if ($("#dlg").open) present("Record unavailable", notice(error.message, true));
  }
});
$("#close").addEventListener("click", () => $("#dlg").close());
$("#dlg").addEventListener("close", () => { clearInterval(reviewTimer); dialogVersion++; render(true); });

function fillOptions(selector, values, all, format = human) {
  const select = $(selector);
  const before = select.value, key = values.join(",");
  if (select.dataset.key === key) return;
  select.dataset.key = key;
  select.innerHTML = `<option value="">${esc(all)}</option>` + values.map(value =>
    `<option value="${esc(value)}">${esc(format(value))}</option>`).join("");
  select.value = values.includes(before) ? before : "";
}
function updateSession(health) {
  const status = $("#status");
  let [label, tone] = ["Recorded logs", ""];
  if (health.status === "attached") [label, tone] = ["Live monitoring", "live"];
  if (health.status === "stopped") [label, tone] = ["Monitor stopped", "problem"];
  if (health.status === "error") [label, tone] = ["Connection error", "problem"];
  if (status.lastElementChild.textContent !== label) status.lastElementChild.textContent = label;
  status.className = ("status " + tone).trim();
}
let inFlight = false;
let pendingRefresh = false;
let chartData = null;
async function render(force = false) {
  if (!force && ($("#dlg").open || $("#view").contains(document.activeElement) || $("#view details[open]"))) return;
  if (inFlight) { pendingRefresh ||= force; return; }
  inFlight = true;
  const current = state.serial, key = state.tab;
  let connected = false;
  try {
    const [health, summary] = await Promise.all([api("health"),
      ["overview", "events", "alerts", "files", "health"].includes(key)
        ? api("summary", key === "overview" ? {journals:1} : {}) : null]);
    if (current !== state.serial) return;
    connected = true;
    state.health = health;
    updateSession(health);
    if (summary) {
      fillOptions("#type", Object.keys(summary.types).filter(x => x !== "null"), "All event types", eventName);
      fillOptions("#sev", severities.filter(value => summary.severity[value]), "All severities");
    }
    const model = {rows:[], scoreScale:1};
    const html = await views[key](health, summary, model);
    if (current !== state.serial) return;
    if (!force && ($("#dlg").open || $("#view").contains(document.activeElement) || $("#view details[open]"))) return;
    state.rows = model.rows;
    state.scoreScale = model.scoreScale;
    $("#view").innerHTML = html;
    chartData = key === "overview" ? summary : null;
    if (chartData) drawTimeline(chartData);
  } catch (error) {
    if (current === state.serial) $("#view").innerHTML = notice(error.message, true);
    if (current === state.serial && !connected) updateSession({status:"error"});
  } finally {
    inFlight = false;
    if (pendingRefresh) {
      pendingRefresh = false;
      render(true);
    }
  }
}
function menu(open) {
  $("#sidebar").classList.toggle("open", open);
  $("#menu-toggle").setAttribute("aria-expanded", String(open));
}
function navigate() {
  const hash = location.hash.slice(1);
  if (hash === "main") return;
  if ($("#dlg").open) $("#dlg").close();
  state.tab = Object.hasOwn(pages, hash) ? hash : "overview";
  state.serial++;
  const [title, subtitle] = pages[state.tab];
  $("#title").textContent = title;
  $("#crumb").textContent = title;
  $("#subtitle").textContent = subtitle;
  $("#heading-action").innerHTML = state.tab === "overview" ? '<a href="#demo" class="button">' + icon("book") + "Open demo guide</a>" : "";
  document.querySelectorAll("[data-tab]").forEach(anchor => {
    if (anchor.dataset.tab === state.tab) anchor.setAttribute("aria-current", "page");
    else anchor.removeAttribute("aria-current");
  });
  $("#search").hidden = !searchPages.includes(state.tab);
  $("#filters").hidden = $("#search").hidden;
  $("#q").value = "";
  $("#type").hidden = state.tab !== "events";
  $("#sev").hidden = state.tab !== "alerts";
  for (const id of netInputs) $(id).hidden = state.tab !== "network";
  $("#view").innerHTML = empty("Loading " + title.toLowerCase() + "…");
  chartData = null;
  menu(false);
  window.scrollTo(0, 0);
  render(true);
}
function schedule() {
  clearInterval(state.timer);
  const interval = Number($("#every").value);
  if (interval) state.timer = setInterval(render, interval);
}
let searchTimer;
for (const id of ["#q", "#type", "#sev", ...netInputs]) {
  $(id).addEventListener("input", () => {
    clearTimeout(searchTimer);
    searchTimer = setTimeout(() => render(true), 230);
  });
}
$("#menu-toggle").addEventListener("click", () => menu($("#menu-toggle").getAttribute("aria-expanded") === "false"));
$("#sidebar").addEventListener("click", event => {
  if (event.target.closest("a[href^='#']")) menu(false);
});
document.addEventListener("keydown", event => { if (event.key === "Escape") menu(false); });
document.querySelectorAll("[data-icon]").forEach(el => { el.innerHTML = icon(el.dataset.icon); });
$("#every").addEventListener("change", schedule);
window.addEventListener("hashchange", navigate);
window.addEventListener("resize", () => { if (chartData) drawTimeline(chartData); });
navigate();
schedule();
