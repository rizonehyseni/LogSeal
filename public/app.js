const $ = (id) => document.getElementById(id);
const api = async (path, opts = {}) => {
  const res = await fetch(`/api${path}`, {
    headers: { "Content-Type": "application/json" },
    ...opts,
    body: opts.body ? JSON.stringify(opts.body) : undefined,
  });
  const data = await res.json().catch(() => ({}));
  if (!res.ok) throw new Error(data.error || res.statusText);
  return data;
};
const esc = (s) => String(s ?? "").replace(/[&<>"']/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" })[c]);
const safeHttpUrl = (value) => {
  try {
    const url = new URL(value, window.location.href);
    return ["http:", "https:"].includes(url.protocol) ? esc(url.href) : "#";
  } catch {
    return "#";
  }
};
const lines = (list) => `line${list.length > 1 ? "s" : ""} ${list.join(", ")}`;
const plural = (n, word, many = `${word}s`) => `${n} ${n === 1 ? word : many}`;
const short = (h, n = 10) => (h ? `${h.slice(0, n)}…${h.slice(-6)}` : "");
const time = (iso) => new Date(iso).toLocaleTimeString([], { hour12: false });
const ago = (iso) => {
  const s = Math.max(0, Math.round((Date.now() - new Date(iso)) / 1000));
  return s < 2 ? "just now" : s < 120 ? `${s} s ago` : `${Math.round(s / 60)} min ago`;
};

let status = null;
let report = null; // last verification result
let selectedSeq = null;
let filterQuery = ""; // log filter, e.g. "ip=10.* user=arta*"
let currentLogEntries = [];
let seenFindings = null;
let lastAlerts = [];
let lastSignals = []; // risk signals with no alert for their IP
let incidentId = null; // alert open in the incident panel
let lastCleanAt = null; // last check that found nothing wrong, from the server
let flash = { seq: null, until: 0 }; // line highlighted after a jump from a finding // finding keys already shown, to announce new ones once
const partnerChecks = {}; // alert id -> verification result
let sealCount = 0; // for the "Verifying N batches…" label
let alertIps = new Set(); // IPs named in alerts, to mark the attacker's lines
// Batches sealed since the page loaded: highlighted briefly when they appear.
let knownVersions = null;
const freshUntil = new Map(); // version -> timestamp
const FRESH_MS = 2500;
const isFresh = (version) => (freshUntil.get(version) ?? 0) > Date.now();

// ---------- rendering ----------

function renderStatus() {
  if (!status) return;
  const streamValue = String(status.stream ?? "");
  const streamName = status.logSource ? streamValue : streamValue.split("/").at(-1);
  $("stream").textContent = streamName;
  $("stream").title = status.logSource ? `Log stream ${streamName}, reading ${status.logSource}` : `Log stream ${streamName}`;
  const svc = (name, up) => `<span class="svc ${up ? "up" : ""}">${name}</span>`;
  $("services").innerHTML =
    svc("Registry API", status.registry.up) +
    svc(`Chain ${status.chain.chainId ?? ""}`, status.chain.chainId !== null) +
    (status.bcbcti.enabled ? svc("BCBCTI", status.bcbcti.up) : "");
  $("traffic").textContent = status.trafficRunning ? "Stop traffic" : "Start traffic";
  $("control-bar").hidden = !status.controlsEnabled;
  $("logging").textContent = status.loggingStopped ? "Restart logging" : "Stop logging";
  $("traffic").disabled = status.loggingStopped;
  document.body.classList.toggle("with-control-bar", status.controlsEnabled);
  const link = $("tar-link");
  if (status.streamTarId) {
    link.textContent = short(status.streamTarId.split(":").pop(), 8);
    link.title = status.streamTarId;
    link.href = status.streamExplorerUrl;
  } else {
    link.textContent = "";
  }
}

// Readable names for log events; the raw name stays in the tooltip and the proof.
const EVENT_LABELS = {
  "auth.login:failure": "Login failed",
  "auth.login": "Login",
  "auth.logout": "Logout",
  "auth.mfa": "MFA check",
  "file.read": "File read",
  "admin.export": "Data export",
  "admin.user.create": "User created",
};
const eventLabel = (event, outcome) => EVENT_LABELS[`${event}:${outcome}`] ?? EVENT_LABELS[event] ?? event;

function lineResults() {
  const map = new Map();
  for (const b of report?.batches ?? []) {
    for (const l of b.lines) {
      // A duplicated sequence is an inserted row. Use its fingerprint so the
      // genuine row with that sequence keeps its own verification result.
      const key = l.currentLeaf ? `${l.seq}:${l.currentLeaf}` : l.seq;
      const statuses = map.get(key) ?? [];
      statuses.push(l.status);
      map.set(key, statuses);
    }
  }
  return map;
}

// Log filter: field=pattern conditions separated by spaces, * as a wildcard.
// A bare pattern matches the IP. event= matches the raw name or the label shown.
const FILTER_FIELDS = new Set(["ip", "user", "event", "outcome", "detail"]);
function parseLogFilter(query) {
  const terms = [];
  for (const token of query.trim().split(/\s+/).filter(Boolean)) {
    const split = token.indexOf("=");
    const field = (split < 0 ? "ip" : token.slice(0, split)).toLowerCase();
    const pattern = split < 0 ? token : token.slice(split + 1);
    if (!FILTER_FIELDS.has(field) || !pattern) {
      return { terms: [], error: "Use ip=10.* or user=arta*. Separate conditions with spaces." };
    }
    const escaped = pattern.replace(/[.+?^${}()|[\]\\]/g, "\\$&").replace(/\*/g, ".*");
    terms.push({ field, matcher: new RegExp(`^${escaped}$`, "i") });
  }
  return { terms, error: "" };
}
const fieldValues = (row, field) =>
  field === "event" ? [row.event, eventLabel(row.event, row.outcome)] : [String(row[field] ?? "")];

function renderLogs(logs) {
  const results = lineResults();
  const deletedSeqs = new Set(
    (report?.batches ?? []).flatMap((b) => b.lines.filter((l) => l.status === "deleted").map((l) => l.seq)),
  );
  const present = new Set(logs.map((l) => l.seq));
  const rows = logs.map((l) => {
    const byLeaf = results.get(`${l.seq}:${l.leaf}`);
    const bySequence = results.get(l.seq);
    return { ...l, result: byLeaf?.shift() ?? bySequence?.shift() };
  });
  // Lines the verifier says were sealed but are no longer in the file.
  for (const seq of deletedSeqs) if (!present.has(seq)) rows.push({ seq, deleted: true });
  const filter = parseLogFilter(filterQuery);
  const active = Boolean(filterQuery.trim());
  const matches = (r) => !filter.error && filter.terms.every(({ field, matcher }) => fieldValues(r, field).some((v) => matcher.test(v)));
  const logRows = rows.filter((r) => !r.deleted && matches(r)).slice(-300).reverse();
  const deletedRows = active ? [] : rows.filter((r) => r.deleted).sort((a, b) => b.seq - a.seq);

  $("filter-error").textContent = filter.error;
  $("filter-error").hidden = !filter.error;
  $("log-filter").setAttribute("aria-invalid", filter.error ? "true" : "false");
  $("clear-log-filter").disabled = !active;
  $("log-count").textContent = active ? `${logRows.length} of ${logs.length} lines` : `${logs.length} lines`;
  if (logRows.length === 0 && deletedRows.length === 0) {
    const message = logs.length === 0 ? "No log lines yet. Start traffic to begin." : "No lines match this filter.";
    $("log-rows").innerHTML = `<tr class="empty"><td colspan="7"><div class="empty-state"><img src="favicon.svg" alt="" width="96" /><span>${message}</span></div></td></tr>`;
    return;
  }
  // Show each deleted line where it used to be: before the first remaining
  // line with a lower sequence number (rows are newest first).
  const display = [...logRows];
  for (const d of deletedRows) {
    const at = display.findIndex((r) => !r.deleted && r.seq < d.seq);
    if (at === -1) display.push(d);
    else display.splice(at, 0, d);
  }
  $("log-rows").innerHTML = display
    .map((r) => {
      if (r.deleted) {
        return `<tr class="deleted${r.seq === flash.seq && Date.now() < flash.until ? " flash" : ""}" data-seq="${r.seq}"><td>${r.seq}</td><td colspan="6">Sealed line deleted from the log file</td></tr>`;
      }
      const cls = [
        r.sealed ? "" : "unsealed",
        r.outcome === "failure" ? "failure" : "",
        ["modified", "reordered", "inserted"].includes(r.result) ? "modified" : "",
        r.seq === selectedSeq ? "selected" : "",
        r.seq === flash.seq && Date.now() < flash.until ? "flash" : "",
        alertIps.has(r.ip) ? "attacker" : "",
        r.sealed && isFresh(r.version) ? "fresh" : "",
      ].join(" ");
      const flag = ["modified", "reordered", "inserted"].includes(r.result) ? ` <span class="flag">${r.result}</span>` : "";
      return `<tr class="${cls}" data-seq="${r.seq}" data-status="${esc(r.result)}">
        <td>${r.seq}</td><td>${time(r.ts)}</td><td title="${esc(r.event)}${r.outcome === "failure" ? " (failure)" : ""}">${esc(eventLabel(r.event, r.outcome))}${flag}</td>
        <td>${esc(r.user)}</td><td class="mono"><button class="ip-link" data-ip="${esc(r.ip)}" title="Show only ${esc(r.ip)}">${esc(r.ip)}</button></td><td class="detail">${esc(r.detail)}</td>
        <td>${r.sealed ? r.version : "pending"}</td></tr>`;
    })
    .join("");
}

// Top sources: the IPs with the most failed logins, then the most events.
// Same colours as the activity chart: red failed logins, grey other events.
function renderSources(logs) {
  const by = new Map();
  for (const l of logs) {
    const s = by.get(l.ip) ?? { ip: l.ip, failed: 0, other: 0 };
    if (l.outcome === "failure") s.failed += 1;
    else s.other += 1;
    by.set(l.ip, s);
  }
  const top = [...by.values()].sort((a, b) => b.failed - a.failed || b.failed + b.other - (a.failed + a.other)).slice(0, 5);
  if (!top.length) {
    $("top-ips").innerHTML = `<li class="empty-li"><div class="empty-state"><img src="favicon.svg" alt="" width="56" /><span>No sources yet.</span></div></li>`;
    return;
  }
  const max = Math.max(...top.map((s) => s.failed + s.other));
  $("top-ips").innerHTML = top
    .map((s) => {
      const total = s.failed + s.other;
      const pct = (n) => ((n / max) * 100).toFixed(1);
      const label = [s.failed ? `${s.failed} failed` : "", s.other ? `${s.other} other` : ""].filter(Boolean).join(", ");
      return `<li class="${filterQuery === `ip=${s.ip}` ? "active" : ""}">
        <button class="src" data-ip="${esc(s.ip)}" title="Show only ${esc(s.ip)} in the security log">
          <span class="src-head"><span class="mono">${esc(s.ip)}</span>${alertIps.has(s.ip) ? `<span class="sev high">Alert</span>` : ""}<span class="src-n">${total}</span></span>
          <span class="src-bar" role="img" aria-label="${esc(label)}"><i class="fail" style="width:${pct(s.failed)}%"></i><i class="other" style="width:${pct(s.other)}%"></i></span>
        </button>
      </li>`;
    })
    .join("");
}

function renderSeals(seals) {
  const byVersion = new Map((report?.batches ?? []).map((b) => [b.version, b]));
  // Heartbeats are shown in the activity chart; the list keeps batches of lines.
  const lineSeals = seals.filter((s) => s.count > 0);
  $("seals").innerHTML =
    lineSeals
      .slice()
      .reverse()
      .map((s) => {
        const b = byVersion.get(s.version);
        let state = "";
        let bad = false;
        if (b) {
          bad = b.status !== "intact";
          state = b.status === "intact" ? "Matches chain" : b.status === "tampered" ? "Lines changed" : "Record rewritten";
        }
        // Each batch carries the checksum of the one before: drawn as a link.
        const link = s.version > 1 ? `<span class="link ${b && !b.chainLinkOk && b.status !== "record-altered" ? "broken" : ""}" aria-hidden="true"></span>` : "";
        return `<li class="${[bad ? "bad" : "", isFresh(s.version) ? "fresh" : ""].join(" ")}">
          <span class="v">v${s.version}</span>
          <span><span>${s.heartbeat || s.count === 0 ? "Heartbeat, no new lines" : s.firstSeq === s.lastSeq ? `Line ${s.firstSeq}` : `Lines ${s.firstSeq}–${s.lastSeq}`}</span><br><span class="sum" title="${esc(s.checksum)}">${short(s.checksum.toLowerCase(), 14)}</span></span>
          <span class="state ${b ? (bad ? "bad" : "ok") : ""}">${state}</span>${link}</li>`;
      })
      .join("") || `<li class="empty-li"><div class="empty-state"><img src="favicon.svg" alt="" width="56" /><span>Nothing sealed yet.</span></div></li>`;
}


// Integrity check: a neutral panel with a status chip, key figures and a
// findings table. Colour is limited to the chips.
function findingsFrom(r) {
  const out = [];
  const add = (severity, type, where, detail, seq = null) => out.push({ severity, type, where, detail, seq });
  for (const b of r.batches) {
    if (b.status === "record-altered") {
      add("Critical", "Stored record rewritten", `Batch v${b.version}`, "The stored batch record no longer matches its on-chain checksum");
      continue;
    }
    for (const l of b.lines) {
      if (l.status === "modified") add("Critical", "Line modified", `Line ${l.seq}, batch v${b.version}`, "Content differs from its sealed fingerprint", l.seq);
      if (l.status === "deleted") add("Critical", "Line deleted", `Line ${l.seq}, batch v${b.version}`, "Sealed line is missing from the log file", l.seq);
      if (l.status === "inserted") add("Critical", "Line inserted", `Line ${l.seq}, batch v${b.version}`, "Line was never sealed in this batch", l.seq);
      if (l.status === "reordered") add("High", "Line out of order", `Line ${l.seq}, batch v${b.version}`, "Line was moved within the log file", l.seq);
    }
    for (const u of b.unreadable) add("High", "Damaged line", `File line ${u.position}, batch v${b.version}`, "Not a valid log entry");
    if (!b.chainLinkOk) add("Critical", "Chain link broken", `Batch v${b.version}`, "Does not name the checksum of the batch before it");
  }
  for (const g of r.gaps) {
    add("High", "Sealing gap", g.beforeVersion === null ? `After batch v${g.afterVersion}` : `Batch v${g.afterVersion} to v${g.beforeVersion}`,
      g.beforeVersion === null ? `No seal since ${time(g.from)} (${g.seconds} s)` : `No seal from ${time(g.from)} to ${time(g.to)} (${g.seconds} s)`);
  }
  const sealedDamage = r.batches.reduce((n, b) => n + b.unreadable.length, 0);
  for (const u of r.unreadableLines.slice(sealedDamage)) add("High", "Damaged line", `File line ${u.position}`, "Not a valid log entry, after the last sealed batch");
  return out;
}

// Integrity strip: always shown and always one row high, so nothing below it
// moves. The findings themselves open in a side panel.
function renderVerdict() {
  const findings = report ? findingsFrom(report) : [];
  const checked = report ? report.batches.reduce((n, b) => n + b.lines.filter((l) => l.status !== "inserted").length, 0) : null;
  const lineBatches = report ? report.batches.filter((b) => !b.heartbeat) : [];
  const verified = lineBatches.filter((b) => b.status === "intact").length;
  const tampered = lineBatches.length - verified;
  const gaps = report?.gaps.length ?? 0;
  if (report && !findings.length && lineBatches.length) lastCleanAt = report.checkedAt;
  const chip = !report
    ? `<span class="chip">Not checked yet</span>`
    : findings.length
      ? `<span class="chip bad">${plural(findings.length, "finding")}</span>`
      : report.batches.length
        ? `<span class="chip ok">Verified</span>`
        : `<span class="chip">Nothing sealed yet</span>`;
  const stat = (value, label, tone = "", title = "") =>
    `<div class="stat ${report && value ? tone : ""}"${title ? ` title="${title}"` : ""}><span class="v">${report ? value : "–"}</span><span class="l">${label}</span></div>`;
  const every = status?.verifyIntervalSeconds ? `, rechecked every ${status.verifyIntervalSeconds} s` : "";
  $("verdict").innerHTML = `
    <div class="strip-row">
      <h2>Integrity</h2>${chip}
      <div class="stats">
        ${stat(lineBatches.length, "batches sealed", "", report ? `${checked} lines in ${lineBatches.length} batches` : "")}
        ${stat(verified, "verified")}
        ${stat(tampered, "tampered", "bad", "Batches whose lines or stored record no longer match the chain")}
        ${stat(gaps, plural(gaps, "missing period").replace(/^\d+ /, ""), "warn", "Periods with no seal: logging or sealing was stopped")}
        ${stat(report?.unsealedLines, "awaiting seal")}
      </div>
      <span class="muted small checked" ${report ? `title="Last check ${time(report.checkedAt)} against ${plural(report.onChainVersions, "on-chain version")}${every}"` : ""}>${
        lastCleanAt ? `Last clean check ${time(lastCleanAt)} (${ago(lastCleanAt)})` : report ? "No clean check yet" : every ? `Checked automatically every ${status.verifyIntervalSeconds} s` : ""
      }</span>
      ${findings.length ? `<button class="small outline-bad" id="open-findings">View findings</button>` : ""}
    </div>`;
  if (!$("findings-panel").hidden) renderFindings(findings);
}

function renderFindings(findings) {
  if (!report) return;
  const head = `<p class="muted small">Checked ${time(report.checkedAt)} against ${plural(report.onChainVersions, "on-chain version")} of
    <span class="mono">${esc(short((report.streamTarId ?? "").split(":").pop(), 8))}</span>.</p>`;
  $("findings").innerHTML = findings.length
    ? `${head}
    <table class="findings">
      <thead><tr><th>Severity</th><th>Finding</th><th>Where</th><th>Detail</th></tr></thead>
      <tbody>${findings.map((f) => `<tr${f.seq !== null ? ` class="jump" data-seq="${f.seq}" title="Show line ${f.seq} in the log"` : ""}><td><span class="sev ${f.severity.toLowerCase()}">${f.severity}</span></td>
        <td>${esc(f.type)}</td><td class="mono">${esc(f.where)}</td><td class="muted">${esc(f.detail)}</td></tr>`).join("")}</tbody>
    </table>
    <p class="muted small">Click a line finding to show that line in the security log.</p>`
    : `${head}<div class="empty-state"><img src="favicon.svg" alt="" width="56" /><span>No findings. Every sealed line matches its on-chain checksum.</span></div>`;
}

// ---------- incident investigation ----------
// Everything about one alert in time order: the attacker's events, lines that
// were changed after sealing, the alert itself and the integrity checks.
function incidentEvents(a) {
  const logs = currentLogEntries;
  const lineStatus = new Map();
  for (const b of report?.batches ?? []) {
    for (const l of b.lines) {
      const prev = lineStatus.get(l.seq);
      if (!prev || prev.status === "intact") lineStatus.set(l.seq, { status: l.status, version: b.version });
    }
  }
  const own = logs.filter((l) => l.ip === a.ip);
  const firstSeq = Math.min(...own.map((l) => l.seq), ...a.evidence.map((e) => e.seq));
  const lastTs = Math.max(...own.map((l) => Date.parse(l.ts)), Date.parse(a.createdAt));
  const windowEnd = lastTs + 5 * 60_000;
  const changed = (seq) => ["modified", "deleted", "inserted", "reordered"].includes(lineStatus.get(seq)?.status);
  const rows = logs.filter((l) => l.seq >= firstSeq && (l.ip === a.ip || (changed(l.seq) && Date.parse(l.ts) <= windowEnd)));
  const events = rows.map((l) => ({ kind: "line", t: Date.parse(l.ts), seq: l.seq, line: l, check: lineStatus.get(l.seq) }));
  // Sealed lines that are gone from the file: placed after the line before them.
  const present = new Set(logs.map((l) => l.seq));
  for (const [seq, st] of lineStatus) {
    if (st.status !== "deleted" || present.has(seq) || seq < firstSeq) continue;
    const before = logs.filter((l) => l.seq < seq).at(-1);
    events.push({ kind: "line", t: before ? Date.parse(before.ts) : Date.parse(a.createdAt), seq, line: null, check: st });
  }
  events.push({ kind: "alert", t: Date.parse(a.createdAt), seq: Infinity });
  for (const s of a.signals ?? []) events.push({ kind: "signal", t: Date.parse(s.at), seq: s.seq + 0.5, signal: s });
  if (lastCleanAt && Date.parse(lastCleanAt) >= events[0]?.t) events.push({ kind: "clean", t: Date.parse(lastCleanAt), seq: Infinity });
  if (report && (rows.some((l) => changed(l.seq)) || events.some((e) => e.check?.status === "deleted"))) {
    events.push({ kind: "tamper", t: Date.parse(report.checkedAt), seq: Infinity });
  }
  return events.sort((x, y) => x.t - y.t || x.seq - y.seq);
}

function incidentSummary(a, events) {
  // The attacker's own lines, plus lines changed after sealing: an attacker who
  // rewrites a line (e.g. to an internal IP) must not drop out of the story.
  const altered = (e) => e.check && e.check.status !== "intact";
  const lines = events.filter((e) => e.kind === "line" && e.line && (e.line.ip === a.ip || altered(e)));
  const note = (e) => (altered(e) ? " (line altered after sealing)" : "");
  const fails = lines.filter((e) => e.line.event === "auth.login" && e.line.outcome === "failure");
  const login = lines.find((e) => e.line.event === "auth.login" && e.line.outcome !== "failure");
  const did = [
    ...lines.filter((e) => e.line.event === "admin.export").map((e) => `exported ${e.line.detail.split(" ")[0]}${note(e)}`),
    ...lines.filter((e) => e.line.event === "admin.user.create").map((e) => `${e.line.detail}${note(e)}`),
  ];
  const changed = events.filter((e) => e.kind === "line" && altered(e));
  const deleted = changed.filter((e) => !e.line).length;
  const users = [...new Set(fails.map((e) => e.line.user))];
  const span = fails.length > 1 ? Math.round((fails.at(-1).t - fails[0].t) / 1000) : 0;
  let sentence = `${a.ip} failed to log in${users.length ? ` as ${users.join(", ")}` : ""} ${plural(fails.length, "time")}${span ? ` in ${span} s` : ""}`;
  if (login) sentence += `, then logged in at ${time(login.line.ts)}${note(login)}`;
  sentence += did.length ? ` and ${did.join(", then ")}.` : ".";
  if (changed.length) {
    sentence += changed.length === 1 ? " One line of this incident was" : ` ${changed.length} lines of this incident were`;
    sentence += ` changed in the log after sealing${deleted ? `, ${deleted === 1 ? "one of them deleted" : `${deleted} of them deleted`}` : ""}; the chain shows they no longer match what was recorded.`;
  }
  return {
    sentence,
    facts: [
      ["Severity", a.severity === "critical" ? '<span class="bad-text">Critical: the brute force succeeded</span>' : "High"],
      ["Source IP", `<span class="mono">${esc(a.ip)}</span>`],
      ["Target account", esc(users.join(", ") || "unknown")],
      ["Failed logins", String(fails.length)],
      ["Logged in", login ? `yes, ${time(login.line.ts)}${altered(login) ? ' <span class="bad-text">(line altered)</span>' : ""}` : "no"],
      ["Actions after login", did.length ? esc(did.join("; ")) : "none seen"],
      ["Changed after sealing", changed.length ? `<span class="bad-text">${plural(changed.length, "line")}${deleted ? `, ${deleted} deleted` : ""}</span>` : "none"],
    ],
  };
}

function renderIncident() {
  const a = lastAlerts.find((x) => x.id === incidentId);
  if (!a) return;
  const events = incidentEvents(a);
  const sum = incidentSummary(a, events);
  $("incident-title").innerHTML = `Incident: brute-force login from <span class="mono ip-title">${esc(a.ip)}</span>`;
  const item = (e) => {
    if (e.kind === "alert") {
      return `<li class="ev ev-alert"><span class="t">${time(new Date(e.t).toISOString())}</span><span class="dot"></span>
        <div><strong>Alert raised</strong> <span class="sev high">High</span><br><span class="muted small">STIX indicator ${a.tarId ? `registered in BCBCTI as <span class="mono">${esc(short(a.tarId.split(":").pop(), 8))}</span>` : esc(a.status)}, backed by ${plural(a.evidence.length, "sealed line")}</span></div></li>`;
    }
    if (e.kind === "signal") {
      const label = { "login-after-brute-force": "Brute force succeeded", "privileged-after-login": "Privileged action after that login", "off-hours-login": "Login outside working hours" }[e.signal.kind];
      return `<li class="ev ev-signal"><span class="t">${time(e.signal.at)}</span><span class="dot"></span>
        <div><strong>${esc(label)}</strong> <span class="tag warn">risk signal</span><br><span class="muted small">${esc(e.signal.text)}</span></div></li>`;
    }
    if (e.kind === "clean") {
      return `<li class="ev ev-ok"><span class="t">${time(new Date(e.t).toISOString())}</span><span class="dot"></span>
        <div><strong>Last clean check</strong><br><span class="muted small">Every sealed line matched the chain</span></div></li>`;
    }
    if (e.kind === "tamper") {
      return `<li class="ev ev-bad"><span class="t">${time(new Date(e.t).toISOString())}</span><span class="dot"></span>
        <div><strong>Check found changes</strong><br><span class="muted small">Lines below no longer match their on-chain checksums</span></div></li>`;
    }
    const st = e.check?.status;
    const sealTag = !e.check ? `<span class="tag">not sealed yet</span>`
      : st === "intact" ? `<span class="tag ok">sealed v${e.check.version}, intact</span>`
      : `<span class="tag bad">sealed v${e.check.version}, ${esc(st)}</span>`;
    if (!e.line) {
      return `<li class="ev ev-bad jump" data-seq="${e.seq}"><span class="t">–</span><span class="dot"></span>
        <div><strong>Line ${e.seq} deleted</strong> ${sealTag}<br><span class="muted small">It was sealed, then removed from the log file</span></div></li>`;
    }
    const l = e.line;
    const suspicious = l.ip === a.ip && ((l.event === "auth.login" && l.outcome !== "failure") || l.event === "admin.export" || l.event === "admin.user.create");
    const cls = st && st !== "intact" ? "ev-bad" : l.outcome === "failure" ? "ev-fail" : suspicious ? "ev-warn" : "";
    return `<li class="ev ${cls} jump" data-seq="${l.seq}" title="Show line ${l.seq} in the log"><span class="t">${time(l.ts)}</span><span class="dot"></span>
      <div><strong>${esc(eventLabel(l.event, l.outcome))}</strong> <span class="muted small">line ${l.seq}</span> ${sealTag}<br>
      <span class="muted small">${esc(l.user)}${l.ip !== a.ip ? `, now shows <span class="mono">${esc(l.ip)}</span>` : ""}${l.detail ? `, ${esc(l.detail)}` : ""}</span></div></li>`;
  };
  $("incident").innerHTML = `
    <p class="incident-sum">${esc(sum.sentence)}</p>
    <dl class="kv incident-facts">${sum.facts.map(([k, v]) => `<dt>${k}</dt><dd>${v}</dd>`).join("")}</dl>
    <h3 class="incident-h">Timeline</h3>
    <ol class="timeline-list">${events.map(item).join("")}</ol>
    <p class="muted small">Click an event to show its line in the security log. Lines marked changed or deleted no longer match what was sealed on the chain.</p>
    <div class="incident-actions">
      ${a.evidencePackage ? `<a class="button-link" href="/api/alerts/${encodeURIComponent(a.id)}/evidence" download>Download evidence package</a>` : ""}
    </div>`;
}

function openIncident(id) {
  closeProof();
  closeFindings();
  incidentId = id;
  $("incident-panel").hidden = false;
  renderIncident();
}
function closeIncident() {
  $("incident-panel").hidden = true;
  incidentId = null;
}

function openFindings() {
  closeProof();
  if (typeof closeIncident === "function") closeIncident();
  $("findings-panel").hidden = false;
  renderFindings(report ? findingsFrom(report) : []);
}
function closeFindings() {
  $("findings-panel").hidden = true;
}

function renderAlerts(alerts) {
  const loose = lastSignals.slice(-2).reverse().map((sg) => `<div class="alert signal-card">
      <div class="alert-head"><span class="sev low">Low</span><span class="muted small">${time(sg.at)}, risk signal</span></div>
      <div>${esc(sg.text)}</div></div>`).join("");
  if (!alerts.length && loose) return ($("alerts").innerHTML = loose);
  if (!alerts.length) return ($("alerts").innerHTML = `<div class="empty-state"><img src="favicon.svg" alt="" width="56" /><span>No alerts.</span></div>`);
  $("alerts").innerHTML = alerts
    .slice()
    .reverse()
    .map((a) => {
      const check = partnerChecks[a.id];
      const stateText = { pending: "Registering via BCBCTI…", registered: "Registered", failed: "Failed", disabled: "BCBCTI off" }[a.status];
      const kind = String(a.indicator.name).replace(/ source .*$/, "");
      return `<div class="alert">
        <div class="alert-head"><span class="sev ${a.severity === "critical" ? "critical" : "high"}">${a.severity === "critical" ? "Critical" : "High"}</span><span class="muted small">${time(a.createdAt)}, ${stateText.toLowerCase()}</span></div>
        <h3>${esc(kind)}</h3>
        <button class="alert-ip mono" data-ip="${esc(a.ip)}" title="Show only this IP in the security log">${esc(a.ip)}</button>
        <dl class="kv">
          <dt>Evidence</dt><dd>${plural(a.evidence.length, "sealed line")} (${a.evidence.map((e) => e.seq).join(", ")})</dd>
          ${a.tarId ? `<dt>Alert TAR</dt><dd><a href="${safeHttpUrl(a.explorerUrl)}" target="_blank" rel="noopener">${esc(short(a.tarId.split(":").pop(), 10))}</a></dd>` : ""}
        </dl>
        ${a.signals?.length ? `<div class="signals"><div class="signals-h">Risk signals</div><ul>${a.signals.map((s) => `<li>${esc(s.text)}</li>`).join("")}</ul></div>` : ""}
        <details class="stix"><summary>STIX 2.1 indicator</summary>
          <dl class="kv stix-kv">
            ${a.indicator.confidence !== undefined ? `<dt>Confidence</dt><dd>${esc(a.indicator.confidence)} / 100</dd>` : ""}
            ${a.indicator.valid_until ? `<dt>Valid until</dt><dd>${esc(new Date(a.indicator.valid_until).toLocaleDateString([], { day: "numeric", month: "short", year: "numeric" }))}</dd>` : ""}
            ${a.indicator.external_references?.[0] ? `<dt>ATT&amp;CK</dt><dd><a href="${safeHttpUrl(a.indicator.external_references[0].url)}" target="_blank" rel="noopener">${esc(a.indicator.external_references[0].external_id)} Password Guessing</a></dd>` : ""}
          </dl>
          <pre>${esc(a.indicator.pattern)}</pre></details>
        ${a.error ? `<p class="flag">${esc(a.error)}</p>` : ""}
        <button class="small primary" data-investigate="${esc(a.id)}">Investigate</button>
        ${a.status === "registered" ? `<button class="small" data-partner="${esc(a.id)}">Verify as partner</button>` : ""}
        ${a.evidencePackage ? `<a class="small" style="margin-left:10px" href="/api/alerts/${encodeURIComponent(a.id)}/evidence" download>Download evidence package</a>` : ""}
        ${check ? renderPartnerCheck(check) : ""}
      </div>`;
    })
    .join("") + loose;
}

function renderPartnerCheck(c) {
  if (c.error) return `<p class="flag">${esc(c.error)}</p>`;
  const li = (ok, text) => `<li class="${ok ? "" : "fail"}">${text}</li>`;
  const results = [c.stix.tarMatchesChain, c.stix.objectMatchesTar, ...c.evidence.map((e) => e.sealed)];
  const passed = results.filter(Boolean).length;
  const allOk = passed === results.length;
  return `<details class="partner" ${allOk ? "" : "open"}>
  <summary class="${allOk ? "pass" : "fail"}">${allOk ? `All ${passed} partner checks passed` : `${results.length - passed} of ${results.length} partner checks failed`}</summary>
  <ul class="checks">
    ${li(c.stix.tarMatchesChain, "Alert record matches its on-chain checksum")}
    ${li(c.stix.objectMatchesTar, "Indicator matches the hash anchored by BCBCTI")}
    ${c.evidence.map((e) => li(e.sealed, `Line ${e.seq}: sealed in batch ${e.version} on-chain`)).join("")}
  </ul>
  <p class="muted small">The partner receives these ${c.evidence.length} lines and nothing else from the log.</p>
  </details>`;
}

async function showProof(seq) {
  selectedSeq = seq;
  closeFindings();
  closeIncident();
  $("proof-panel").hidden = false;
  $("proof-title").textContent = `Proof for line ${seq}`;
  $("proof").innerHTML = `<p class="muted">Checking…</p>`;
  try {
    const { check: p, proof } = await api(`/proof/${seq}`);
    const li = (ok, text) => `<li class="${ok ? "" : "fail"}">${text}</li>`;
    $("proof").innerHTML = `
      <pre>${esc(JSON.stringify(proof.entry, null, 2))}</pre>
      <dl class="kv">
        <dt>Line fingerprint</dt><dd>${short(p.leaf, 16)}</dd>
        <dt>Sealed fingerprint</dt><dd>${short(p.sealedLeaf, 16)}</dd>
        <dt>Batch</dt><dd>v${p.version} of ${esc(short(p.tarId.split(":").pop(), 8))}</dd>
        <dt>Batch checksum</dt><dd>${short(p.batchChecksum, 16)}</dd>
        <dt>On-chain checksum</dt><dd>${short(p.chainChecksum, 16)}</dd>
      </dl>
      <ul class="checks">
        ${li(p.lineMatches, "Line matches its sealed fingerprint")}
        ${li(p.batchMatchesChain, "Batch matches the checksum in its smart contract")}
      </ul>
      <p class="muted small">Other lines disclosed: ${p.otherLinesDisclosed}. The rest of the batch is only salted fingerprints.</p>
      <a href="/api/proof/${seq}/download" download>Download proof file</a>
      <p class="muted small">Anyone can check the file against the chain with <span class="mono">npm run verify-proof -- &lt;file&gt;</span>.</p>`;
  } catch (err) {
    $("proof").innerHTML = `<p class="flag">${esc(err.message)}</p>`;
  }
}

// ---------- activity timeline (live, last 5 minutes) ----------

const WINDOW_MS = 5 * 60 * 1000;
const BUCKET_MS = 10 * 1000;
const NS = "http://www.w3.org/2000/svg";
let lastLogs = [];
let lastSeals = [];

function svgEl(tag, attrs, parent) {
  const el = document.createElementNS(NS, tag);
  for (const [k, v] of Object.entries(attrs)) el.setAttribute(k, v);
  if (parent) parent.appendChild(el);
  return el;
}

const hhmm = (ms) => new Date(ms).toLocaleTimeString([], { hour12: false, hour: "2-digit", minute: "2-digit" });

function renderTimeline(logs = lastLogs, seals = lastSeals) {
  lastLogs = logs;
  lastSeals = seals;
  const host = $("timeline");
  const W = Math.max(320, host.clientWidth);
  const H = host.clientHeight || 168; // shorter on small screens, set in CSS
  const pad = { l: 36, r: 10, t: 10, b: 22 };
  const trackH = 26;
  const plotBottom = H - pad.b - trackH - 8;
  const trackY = H - pad.b - trackH / 2;

  const end = Math.ceil(Date.now() / BUCKET_MS) * BUCKET_MS;
  const start = end - WINDOW_MS;
  const n = WINDOW_MS / BUCKET_MS;
  const x = (t) => pad.l + ((t - start) / WINDOW_MS) * (W - pad.l - pad.r);

  const fail = new Array(n).fill(0);
  const other = new Array(n).fill(0);
  for (const l of logs) {
    const t = Date.parse(l.ts);
    if (!(t >= start && t < end)) continue;
    const i = Math.floor((t - start) / BUCKET_MS);
    if (l.outcome === "failure") fail[i]++;
    else other[i]++;
  }
  const peak = Math.max(...fail.map((f, i) => f + other[i]));
  const yMax = Math.max(4, Math.ceil(peak / 2) * 2);
  const y = (v) => plotBottom - (v / yMax) * (plotBottom - pad.t);

  const svg = svgEl("svg", { width: W, height: H, viewBox: `0 0 ${W} ${H}`, role: "img",
    "aria-label": `Events per 10 seconds over the last 5 minutes; ${fail.reduce((a, b) => a + b, 0)} failed logins` });

  // Recessive grid and axis
  for (const v of [yMax / 2, yMax]) {
    svgEl("line", { x1: pad.l, x2: W - pad.r, y1: y(v), y2: y(v), class: "grid" }, svg);
    const t = svgEl("text", { x: pad.l - 8, y: y(v) + 4, class: "tick", "text-anchor": "end" }, svg);
    t.textContent = String(v);
  }
  svgEl("line", { x1: pad.l, x2: W - pad.r, y1: plotBottom, y2: plotBottom, class: "axis" }, svg);
  const zero = svgEl("text", { x: pad.l - 8, y: plotBottom + 4, class: "tick", "text-anchor": "end" }, svg);
  zero.textContent = "0";
  for (let t = Math.ceil(start / 60000) * 60000; t <= end; t += 60000) {
    const lbl = svgEl("text", { x: x(t), y: H - 6, class: "tick", "text-anchor": "middle" }, svg);
    lbl.textContent = hhmm(t);
  }

  // Columns: failed logins at the baseline so an attack shows as a red spike
  const slot = (W - pad.l - pad.r) / n;
  const bw = Math.min(24, slot - 4);
  for (let i = 0; i < n; i++) {
    const cx = pad.l + i * slot + (slot - bw) / 2;
    const total = fail[i] + other[i];
    if (total > 0) {
      const segs = [
        { v: fail[i], cls: "bar fail" },
        { v: other[i], cls: "bar other" },
      ].filter((s) => s.v > 0);
      let base = 0;
      segs.forEach((sg, k) => {
        const top = y(base + sg.v);
        const bottom = y(base) - (k > 0 ? 2 : 0); // 2px surface gap between segments
        const h = Math.max(1, bottom - top);
        const last = k === segs.length - 1;
        const r = last ? Math.min(4, h, bw / 2) : 0; // rounded data-end, square at the baseline
        svgEl("path", { class: sg.cls, d: `M${cx},${bottom}V${top + r}Q${cx},${top} ${cx + r},${top}H${cx + bw - r}Q${cx + bw},${top} ${cx + bw},${top + r}V${bottom}Z` }, svg);
        base += sg.v;
      });
    }
    // Hit area: the whole slot, taller than the mark
    const from = start + i * BUCKET_MS;
    svgEl("rect", { x: pad.l + i * slot, y: pad.t, width: slot, height: plotBottom - pad.t, class: "hit", tabindex: total ? 0 : -1,
      "data-tip": `${time(new Date(from).toISOString())}–${time(new Date(from + BUCKET_MS).toISOString())}|${fail[i]} failed logins|${other[i]} other events` }, svg);
  }

  // Seal track: one marker per sealed batch, gaps where sealing stopped
  svgEl("line", { x1: pad.l, x2: W - pad.r, y1: trackY, y2: trackY, class: "grid" }, svg);
  const byVersion = new Map((report?.batches ?? []).map((b) => [b.version, b]));
  const sealTime = new Map(seals.map((s) => [s.version, Date.parse(s.sealedAt)]));
  for (const g of report?.gaps ?? []) {
    const a = sealTime.get(g.afterVersion);
    const b = g.beforeVersion === null ? Date.now() : sealTime.get(g.beforeVersion);
    if (a === undefined || b === undefined || b < start) continue;
    const x1 = x(Math.max(a, start));
    const x2 = x(Math.min(b, end));
    svgEl("rect", { x: x1, y: trackY - 9, width: Math.max(2, x2 - x1), height: 18, rx: 4, class: "gap",
      "data-tip": `No seals for ${g.seconds} s|Logging was switched off` }, svg);
    if (x2 - x1 > 90) {
      const lbl = svgEl("text", { x: (x1 + x2) / 2, y: trackY + 4, class: "gap-label", "text-anchor": "middle" }, svg);
      lbl.textContent = `No seals, ${g.seconds} s`;
    }
  }
  // Seals closer together than a marker's width are drawn as one marker with
  // a count. It takes the worst status in the group, so tampering always shows.
  const marks = [];
  for (const s of seals) {
    const t = sealTime.get(s.version);
    if (!(t >= start && t <= end + BUCKET_MS)) continue;
    const b = byVersion.get(s.version);
    const state = !b ? "pending" : b.status === "intact" ? "ok" : "bad";
    const heartbeat = s.count === 0;
    const what = heartbeat ? "Heartbeat, no new lines" : s.firstSeq === s.lastSeq ? `Line ${s.firstSeq}` : `Lines ${s.firstSeq}–${s.lastSeq}`;
    const verdictText = !b ? "not verified yet" : b.status === "intact" ? "matches the chain" : b.status === "tampered" ? "lines changed" : "record rewritten";
    marks.push({ s, t, cx: x(t), state, heartbeat, what, verdictText });
  }
  marks.sort((a, b) => a.cx - b.cx);
  const groups = [];
  for (const m of marks) {
    const g = groups.at(-1);
    if (g && m.cx - g[0].cx < 14) g.push(m);
    else groups.push([m]);
  }
  const rank = { bad: 2, pending: 1, ok: 0 };
  for (const g of groups) {
    if (g.length === 1) {
      const m = g[0];
      svgEl("circle", { cx: m.cx, cy: trackY, r: m.heartbeat ? 3.5 : 5, class: `seal ${m.state}${m.heartbeat ? " heartbeat" : ""}` }, svg);
      svgEl("circle", { cx: m.cx, cy: trackY, r: 12, class: "hit", tabindex: 0,
        "data-tip": `Batch v${m.s.version}, ${time(m.s.sealedAt)}|${m.what}|${m.verdictText}` }, svg);
      continue;
    }
    const cx = g.reduce((n, m) => n + m.cx, 0) / g.length;
    const state = g.reduce((w, m) => (rank[m.state] > rank[w] ? m.state : w), "ok");
    svgEl("circle", { cx, cy: trackY, r: 8, class: `seal cluster ${state}` }, svg);
    const n = svgEl("text", { x: cx, y: trackY + 3.5, class: "cluster-n", "text-anchor": "middle" }, svg);
    n.textContent = g.length;
    const rows = g.slice(0, 6).map((m) => `v${m.s.version}: ${m.what.replace("Heartbeat, no new lines", "heartbeat")}, ${m.verdictText}`);
    if (g.length > 6) rows.push(`and ${g.length - 6} more`);
    svgEl("circle", { cx, cy: trackY, r: 14, class: "hit", tabindex: 0,
      "data-tip": `${g.length} batches, ${time(g[0].s.sealedAt)}–${time(g.at(-1).s.sealedAt)}|${rows.join("|")}` }, svg);
  }

  host.replaceChildren(svg);
}

// One tooltip for the chart; text only, never HTML
function showTip(target, clientX, clientY) {
  const tip = $("chart-tip");
  const [head, ...rows] = target.dataset.tip.split("|");
  tip.replaceChildren();
  const h = document.createElement("strong");
  h.textContent = head;
  tip.appendChild(h);
  for (const r of rows) {
    const d = document.createElement("div");
    d.textContent = r;
    tip.appendChild(d);
  }
  tip.hidden = false;
  const box = $("timeline").getBoundingClientRect();
  tip.style.left = `${Math.min(clientX - box.left + 14, box.width - 200)}px`;
  tip.style.top = `${clientY - box.top + 8}px`;
}
$("timeline").addEventListener("pointermove", (e) => {
  const t = e.target.closest("[data-tip]");
  if (t) showTip(t, e.clientX, e.clientY);
  else $("chart-tip").hidden = true;
});
$("timeline").addEventListener("pointerleave", () => ($("chart-tip").hidden = true));
$("timeline").addEventListener("focusin", (e) => {
  const t = e.target.closest("[data-tip]");
  if (!t) return;
  const r = t.getBoundingClientRect();
  showTip(t, r.left + r.width / 2, r.top);
});
$("timeline").addEventListener("focusout", () => ($("chart-tip").hidden = true));
window.addEventListener("resize", () => renderTimeline());

// ---------- data ----------

async function refresh() {
  try {
    const [logs, seals, alerts, latest] = await Promise.all([api("/logs"), api("/seals"), api("/alerts"),
      // Optional: a failed check result must not stop the log from updating.
      api("/verify/latest").catch(() => ({ report: null }))]);
    lastSignals = await api("/signals").catch(() => []);
    currentLogEntries = logs;
    if (latest.report && (!report || latest.report.checkedAt > report.checkedAt)) setReport(latest.report, true);
    lastCleanAt = latest.lastCleanAt ?? lastCleanAt;
    alertIps = new Set(alerts.map((a) => a.ip));
    lastAlerts = alerts;
    const versions = seals.map((x) => x.version);
    if (knownVersions) for (const v of versions) if (!knownVersions.has(v)) freshUntil.set(v, Date.now() + FRESH_MS);
    knownVersions = new Set(versions);
    sealCount = seals.length;
    renderLogs(logs);
    renderSeals(seals);
    renderTimeline(logs, seals);
    renderSources(logs);
    renderAlerts(alerts);
    renderVerdict();
    if (!$("incident-panel").hidden) renderIncident();
  } catch (err) {
    console.error(err);
  }
}

async function refreshStatus() {
  try {
    status = await api("/status");
    renderStatus();
  } catch (err) {
    console.error(err);
  }
}

// In-page notice instead of browser pop-ups.
let noticeTimer = null;
function notice(message, kind = "info", onClick = null) {
  const el = $("notice");
  el.textContent = message;
  el.className = `notice ${kind}${onClick ? " clickable" : ""}`;
  el.onclick = onClick ? () => ((el.hidden = true), onClick()) : null;
  el.hidden = false;
  clearTimeout(noticeTimer);
  noticeTimer = setTimeout(() => (el.hidden = true), kind === "error" ? 8000 : 5000);
}

// Runs a button's action with a progress label, then refreshes the page.
async function action(button, busyLabel, fn) {
  const label = button.textContent;
  button.disabled = true;
  button.setAttribute("aria-busy", "true");
  if (busyLabel) button.textContent = typeof busyLabel === "function" ? busyLabel() : busyLabel;
  try {
    await fn();
  } catch (err) {
    notice(err.message, "error");
  } finally {
    button.disabled = false;
    button.removeAttribute("aria-busy");
    button.textContent = label;
    await Promise.all([refresh(), refreshStatus()]);
  }
}

$("traffic").onclick = (e) =>
  action(e.target, null, () => api("/traffic", { method: "POST", body: { on: !status?.trafficRunning } }));
$("attack").onclick = (e) =>
  action(e.target, "Attacking…", async () => {
    await api("/attack", { method: "POST" });
    notice("Brute-force attack started against the admin account.");
  });
$("hide").onclick = (e) =>
  action(e.target, "Editing…", async () => {
    const r = await api("/tamper", { method: "POST", body: { mode: "hide-tracks" } });
    const done = [];
    if (r.modified.length) done.push(`changed ${lines(r.modified)}`);
    if (r.deleted.length) done.push(`deleted ${lines(r.deleted)}`);
    notice(done.length ? `The attacker ${done.join(" and ")} in the log file.` : "No attacker lines left to edit.");
  });
$("forge").onclick = (e) =>
  action(e.target, "Rewriting…", async () => {
    const r = await api("/tamper", { method: "POST", body: { mode: "forge-records" } });
    notice(
      r.forgedVersions.length
        ? `The attacker rewrote the stored record of batch ${r.forgedVersions.join(", ")}${r.registryCopyForged ? " in LogSeal and in the Registry" : " in LogSeal"}.`
        : "No edited lines to cover up. Edit the log file first.",
    );
  });
$("logging").onclick = (e) =>
  action(e.target, null, async () => {
    const stop = !status?.loggingStopped;
    await api("/logging", { method: "POST", body: { on: !stop } });
    notice(stop ? "The attacker stopped the logging agent. Nothing is logged or sealed now." : "Logging restarted.");
  });
$("verify").onclick = (e) =>
  action(e.target, () => `Verifying ${sealCount === 1 ? "1 batch" : `${sealCount} batches`}…`, async () => {
    // Verification only reads; it never seals or changes anything.
    setReport(await api("/verify", { method: "POST" }), false);
    const found = findingsFrom(report).length;
    const sealed = report.batches.reduce((n, b) => n + b.lines.filter((l) => l.status !== "inserted").length, 0);
    if (found) {
      openFindings();
      notice(`Checked against the chain: ${plural(found, "finding")}.`, "error");
    } else if (report.batches.length) {
      notice(`Verified against the chain: all ${plural(sealed, "sealed line")} in ${plural(report.batches.filter((b) => !b.heartbeat).length, "batch", "batches")} match their on-chain checksums.`, "ok");
    } else {
      notice("Nothing sealed yet. Lines are sealed in batches as they arrive.");
    }
    renderVerdict();
    const strip = $("verdict");
    strip.classList.remove("just-checked");
    void strip.offsetWidth;
    strip.classList.add("just-checked");
  });

// A new report, from the Verify button or the server's automatic check. New
// findings from an automatic check are announced: nobody asked for them.
function setReport(next, automatic) {
  const keys = findingsFrom(next).map((f) => `${f.type}|${f.where}`);
  const fresh = seenFindings ? keys.filter((k) => !seenFindings.has(k)) : [];
  seenFindings = new Set(keys);
  report = next;
  if (automatic && fresh.length) notice(`Automatic check found ${plural(fresh.length, "new finding")}. Click to view.`, "error", openFindings);
}

function setIpFilter(ip) {
  filterQuery = ip ? `ip=${ip}` : "";
  $("log-filter").value = filterQuery;
  renderLogs(currentLogEntries);
  if (ip) $("log-rows").closest(".panel").scrollIntoView({ behavior: "smooth", block: "start" });
}

// Scrolls to a line and flashes it. Clears the IP filter if it hides the line.
function jumpToLine(seq) {
  filterQuery = "";
  $("log-filter").value = "";
  flash = { seq, until: Date.now() + 2500 };
  refresh().then(() => document.querySelector(`#log-rows tr[data-seq="${seq}"]`)?.scrollIntoView({ behavior: "smooth", block: "center" }));
}

$("top-ips").addEventListener("click", (e) => {
  const ip = e.target.closest("[data-ip]")?.dataset.ip;
  if (ip) setIpFilter(filterQuery === `ip=${ip}` ? null : ip);
});
$("alerts").addEventListener("click", (e) => {
  const inv = e.target.closest("[data-investigate]")?.dataset.investigate;
  if (inv) return openIncident(inv);
  const ip = e.target.closest("[data-ip]")?.dataset.ip;
  if (ip) setIpFilter(filterQuery === `ip=${ip}` ? null : ip);
});
$("verdict").addEventListener("click", (e) => {
  if (e.target.closest("#open-findings")) openFindings();
});
$("findings").addEventListener("click", (e) => {
  const tr = e.target.closest("tr.jump");
  if (tr) jumpToLine(Number(tr.dataset.seq));
});
$("findings-close").onclick = closeFindings;
$("incident-close").onclick = closeIncident;
$("incident").addEventListener("click", (e) => {
  const li = e.target.closest("li.jump");
  if (li) jumpToLine(Number(li.dataset.seq));
});
$("log-filter").addEventListener("input", (e) => {
  filterQuery = e.target.value;
  renderLogs(currentLogEntries);
});
$("clear-log-filter").onclick = () => {
  setIpFilter(null);
  $("log-filter").focus();
};
$("reset").onclick = (e) =>
  action(e.target, null, async () => {
    if (!confirm("Start a new log stream? The current log and its seals are cleared from this dashboard.")) return;
    await api("/reset", { method: "POST" });
    report = null;
    seenFindings = null;
    lastCleanAt = null;
    filterQuery = "";
    $("log-filter").value = "";
    closeProof();
    closeFindings();
    closeIncident();
    Object.keys(partnerChecks).forEach((k) => delete partnerChecks[k]);
  });
function closeProof() {
  $("proof-panel").hidden = true;
  selectedSeq = null;
}
$("proof-close").onclick = closeProof;
document.addEventListener("keydown", (e) => {
  if (e.key !== "Escape") return;
  if (!$("proof-panel").hidden) closeProof();
  if (!$("findings-panel").hidden) closeFindings();
  if (!$("incident-panel").hidden) closeIncident();
});
$("log-rows").addEventListener("click", (e) => {
  const ip = e.target.closest(".ip-link")?.dataset.ip;
  if (ip) return setIpFilter(filterQuery === `ip=${ip}` ? null : ip);
  const tr = e.target.closest("tr[data-seq]");
  if (tr && !tr.classList.contains("deleted") && tr.dataset.status !== "inserted") showProof(Number(tr.dataset.seq));
});
$("alerts").addEventListener("click", async (e) => {
  const id = e.target.dataset?.partner;
  if (!id) return;
  e.target.disabled = true;
  try {
    partnerChecks[id] = await api(`/alerts/${encodeURIComponent(id)}/verify`, { method: "POST" });
  } catch (err) {
    partnerChecks[id] = { error: err.message };
  }
  refresh();
});

refreshStatus();
refresh();
setInterval(refresh, 1000);
setInterval(refreshStatus, 5000);
