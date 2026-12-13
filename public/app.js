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
const plural = (n, word) => `${n} ${word}${n === 1 ? "" : "s"}`;
const short = (h, n = 10) => (h ? `${h.slice(0, n)}…${h.slice(-6)}` : "");
const time = (iso) => new Date(iso).toLocaleTimeString([], { hour12: false });

let status = null;
let report = null; // last verification result
let selectedSeq = null;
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
  $("stream").textContent = status.logSource ? `${status.stream}, reading ${status.logSource}` : status.stream;
  const svc = (name, up) => `<span class="svc ${up ? "up" : ""}">${name}</span>`;
  $("services").innerHTML =
    svc("Registry API", status.registry.up) +
    svc(`Chain ${status.chain.chainId ?? ""}`, status.chain.chainId !== null) +
    (status.bcbcti.enabled ? svc("BCBCTI", status.bcbcti.up) : "");
  $("traffic").textContent = status.trafficRunning ? "Stop traffic" : "Start traffic";
  $("demo-bar").hidden = !status.demoControls;
  $("logging").textContent = status.loggingStopped ? "Restart logging" : "Stop logging";
  $("traffic").disabled = status.loggingStopped;
  document.body.classList.toggle("with-demo-bar", status.demoControls);
  const link = $("tar-link");
  if (status.streamTarId) {
    link.textContent = short(status.streamTarId.split(":").pop(), 8);
    link.title = status.streamTarId;
    link.href = status.streamExplorerUrl;
  } else {
    link.textContent = "";
  }
}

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
  const logRows = rows.filter((r) => !r.deleted).slice(-300).reverse();
  const deletedRows = rows.filter((r) => r.deleted).sort((a, b) => b.seq - a.seq);

  $("log-count").textContent = `${logs.length} lines`;
  if (logs.length === 0 && deletedRows.length === 0) {
    $("log-rows").innerHTML = `<tr class="empty"><td colspan="7">No log lines yet. Start traffic to begin.</td></tr>`;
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
        return `<tr class="deleted" data-seq="${r.seq}"><td>${r.seq}</td><td colspan="6">Sealed line deleted from the log file</td></tr>`;
      }
      const cls = [
        r.sealed ? "" : "unsealed",
        r.outcome === "failure" ? "failure" : "",
        ["modified", "reordered", "inserted"].includes(r.result) ? "modified" : "",
        r.seq === selectedSeq ? "selected" : "",
        alertIps.has(r.ip) ? "attacker" : "",
        r.sealed && isFresh(r.version) ? "fresh" : "",
      ].join(" ");
      const flag = ["modified", "reordered", "inserted"].includes(r.result) ? ` <span class="flag">${r.result}</span>` : "";
      return `<tr class="${cls}" data-seq="${r.seq}" data-status="${esc(r.result)}">
        <td>${r.seq}</td><td>${time(r.ts)}</td><td>${esc(r.event)} ${r.outcome === "failure" ? "failed" : ""}${flag}</td>
        <td>${esc(r.user)}</td><td class="mono">${esc(r.ip)}</td><td class="detail">${esc(r.detail)}</td>
        <td>${r.sealed ? r.version : "pending"}</td></tr>`;
    })
    .join("");
}

function renderSeals(seals) {
  const byVersion = new Map((report?.batches ?? []).map((b) => [b.version, b]));
  $("seals").innerHTML =
    seals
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
      .join("") || `<li><span></span><span class="muted">Nothing sealed yet.</span><span></span></li>`;
}

const pendingNote = () =>
  report?.unsealedLines
    ? ` ${plural(report.unsealedLines, "newer line")} ${report.unsealedLines === 1 ? "is" : "are"} not sealed yet and ${report.unsealedLines === 1 ? "was" : "were"} not checked.`
    : "";

function renderVerdict() {
  const el = $("verdict");
  if (!report) return (el.hidden = true);
  el.hidden = false;
  const s = report.summary;
  if (report.batches.length === 0) {
    el.className = "verdict ok";
    el.innerHTML = `<strong>Nothing sealed yet.</strong>`;
    return;
  }
  if (s.tampered === 0 && s.unreadable === 0 && s.gaps === 0) {
    const checked = report.batches.reduce((n, b) => n + b.lines.length, 0);
    el.className = "verdict ok";
    el.innerHTML = `<strong>All ${checked} sealed lines in ${s.intact} batches match the blockchain.</strong>
      <div class="detail">Checked ${time(report.checkedAt)} against ${report.onChainVersions} on-chain versions of ${esc(short(report.streamTarId.split(":").pop(), 8))}.${pendingNote()}</div>`;
    return;
  }
  const parts = [];
  for (const b of report.batches.filter((x) => x.status !== "intact")) {
    if (b.status === "record-altered") {
      parts.push(`Batch ${b.version}: the stored record no longer matches its on-chain checksum. It was rewritten after sealing.`);
    } else {
      const mod = b.lines.filter((l) => l.status === "modified").map((l) => l.seq);
      const del = b.lines.filter((l) => l.status === "deleted").map((l) => l.seq);
      const ins = b.lines.filter((l) => l.status === "inserted").map((l) => l.seq);
      const moved = b.lines.filter((l) => l.status === "reordered").map((l) => l.seq);
      const bits = [];
      if (mod.length) bits.push(`${lines(mod)} modified`);
      if (del.length) bits.push(`${lines(del)} deleted`);
      if (ins.length) bits.push(`${lines(ins)} inserted`);
      if (moved.length) bits.push(`${lines(moved)} moved out of order`);
      if (b.unreadable.length) bits.push(`${plural(b.unreadable.length, "damaged line")} in the file`);
      if (!b.chainLinkOk) bits.push("chain link to previous batch broken");
      parts.push(`Batch ${b.version}: ${bits.join(", ")}.`);
    }
  }
  for (const g of report.gaps) {
    parts.push(
      g.beforeVersion === null
        ? `Logging stopped: no seal since ${time(g.from)} (${g.seconds} s).`
        : `Logging stopped: no seal between ${time(g.from)} and ${time(g.to)} (${g.seconds} s).`,
    );
  }
  const sealedDamage = report.batches.reduce((n, b) => n + b.unreadable.length, 0);
  if (s.unreadable > sealedDamage) parts.push(`${plural(s.unreadable - sealedDamage, "damaged line")} after the last sealed batch.`);
  if (report.unsealedLines) parts.push(pendingNote().trim());
  el.className = "verdict bad";
  const headline = s.gaps
    ? "A sealing gap was detected."
    : s.tampered
    ? `Tampering detected in ${s.tampered} of ${report.batches.length} batches.`
    : s.unreadable
      ? "Damaged lines found in the log file."
      : "Logging was switched off.";
  el.innerHTML = `<strong>${headline}</strong>
    <div class="detail">${parts.map(esc).join("<br>")}</div>`;
}

function renderAlerts(alerts) {
  if (!alerts.length) return ($("alerts").innerHTML = `<p class="muted">No alerts.</p>`);
  $("alerts").innerHTML = alerts
    .slice()
    .reverse()
    .map((a) => {
      const check = partnerChecks[a.id];
      const stateText = { pending: "Registering via BCBCTI…", registered: "Registered", failed: "Failed", disabled: "BCBCTI off" }[a.status];
      return `<div class="alert">
        <h3>${esc(a.indicator.name)}</h3>
        <div class="muted">${time(a.createdAt)}, ${stateText.toLowerCase()}</div>
        <dl class="kv">
          <dt>STIX pattern</dt><dd>${esc(a.indicator.pattern)}</dd>
          ${a.tarId ? `<dt>Alert TAR</dt><dd><a href="${safeHttpUrl(a.explorerUrl)}" target="_blank" rel="noopener">${esc(short(a.tarId.split(":").pop(), 10))}</a></dd>` : ""}
          <dt>Evidence</dt><dd>lines ${a.evidence.map((e) => e.seq).join(", ")}</dd>
        </dl>
        ${a.error ? `<p class="flag">${esc(a.error)}</p>` : ""}
        ${a.status === "registered" ? `<button class="small" data-partner="${esc(a.id)}">Verify as partner</button>` : ""}
        ${a.evidencePackage ? `<a class="small" style="margin-left:10px" href="/api/alerts/${encodeURIComponent(a.id)}/evidence" download>Download evidence package</a>` : ""}
        ${check ? renderPartnerCheck(check) : ""}
      </div>`;
    })
    .join("");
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

// ---------- data ----------

async function refresh() {
  try {
    const [logs, seals, alerts] = await Promise.all([api("/logs"), api("/seals"), api("/alerts")]);
    alertIps = new Set(alerts.map((a) => a.ip));
    const versions = seals.map((x) => x.version);
    if (knownVersions) for (const v of versions) if (!knownVersions.has(v)) freshUntil.set(v, Date.now() + FRESH_MS);
    knownVersions = new Set(versions);
    sealCount = seals.length;
    renderLogs(logs);
    renderSeals(seals);
    renderAlerts(alerts);
    renderVerdict();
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
function notice(message, kind = "info") {
  const el = $("notice");
  el.textContent = message;
  el.className = `notice ${kind}`;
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
    report = await api("/verify", { method: "POST" });
  });
$("reset").onclick = (e) =>
  action(e.target, null, async () => {
    if (!confirm("Start a new log stream? The current log and its seals are cleared from this dashboard.")) return;
    await api("/reset", { method: "POST" });
    report = null;
    closeProof();
    Object.keys(partnerChecks).forEach((k) => delete partnerChecks[k]);
  });
function closeProof() {
  $("proof-panel").hidden = true;
  selectedSeq = null;
}
$("proof-close").onclick = closeProof;
document.addEventListener("keydown", (e) => {
  if (e.key === "Escape" && !$("proof-panel").hidden) closeProof();
});
$("log-rows").addEventListener("click", (e) => {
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
