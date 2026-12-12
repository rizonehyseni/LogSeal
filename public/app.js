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
const short = (h, n = 10) => (h ? `${h.slice(0, n)}…${h.slice(-6)}` : "");
const time = (iso) => new Date(iso).toLocaleTimeString([], { hour12: false });

let status = null;
let report = null; // last verification result
let selectedSeq = null;
const partnerChecks = {}; // alert id -> verification result

// ---------- rendering ----------

function renderStatus() {
  if (!status) return;
  $("stream").textContent = status.stream;
  const svc = (name, up) => `<span class="svc ${up ? "up" : ""}">${name}</span>`;
  $("services").innerHTML =
    svc("Registry API", status.registry.up) +
    svc(`Chain ${status.chain.chainId ?? ""}`, status.chain.chainId !== null) +
    (status.bcbcti.enabled ? svc("BCBCTI", status.bcbcti.up) : "");
  $("traffic").textContent = status.trafficRunning ? "Stop traffic" : "Start traffic";
  for (const id of ["traffic", "attack", "hide", "forge", "reset"]) $(id).hidden = !status.demoControls;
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
  for (const b of report?.batches ?? []) for (const l of b.lines) map.set(l.seq, l.status);
  return map;
}

function renderLogs(logs) {
  const results = lineResults();
  const present = new Set(logs.map((l) => l.seq));
  const rows = logs.map((l) => ({ ...l, result: results.get(l.seq) }));
  // Lines the verifier says were sealed but are no longer in the file.
  for (const [seq, st] of results) if (st === "deleted" && !present.has(seq)) rows.push({ seq, deleted: true });
  rows.sort((a, b) => a.seq - b.seq);

  $("log-count").textContent = `${logs.length} lines`;
  $("log-rows").innerHTML = rows
    .slice(-300)
    .reverse()
    .map((r) => {
      if (r.deleted) {
        return `<tr class="deleted" data-seq="${r.seq}"><td>${r.seq}</td><td colspan="6">Sealed line deleted from the log file</td></tr>`;
      }
      const cls = [
        r.sealed ? "" : "unsealed",
        r.outcome === "failure" ? "failure" : "",
        r.result === "modified" || r.result === "reordered" ? "modified" : "",
        r.seq === selectedSeq ? "selected" : "",
      ].join(" ");
      const flag = r.result === "modified" || r.result === "reordered" ? ` <span class="flag">${r.result}</span>` : "";
      return `<tr class="${cls}" data-seq="${r.seq}">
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
        return `<li class="${bad ? "bad" : ""}">
          <span class="v">v${s.version}</span>
          <span><span>Lines ${s.firstSeq}–${s.lastSeq}</span><br><span class="sum" title="${s.checksum}">${short(s.checksum.toLowerCase(), 14)}</span></span>
          <span class="state ${b ? (bad ? "bad" : "ok") : ""}">${state}</span></li>`;
      })
      .join("") || `<li><span></span><span class="muted">Nothing sealed yet.</span><span></span></li>`;
}

const pendingNote = () =>
  report?.unsealedLines ? ` ${report.unsealedLines} newer line(s) are not sealed yet and were not checked.` : "";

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
  if (s.tampered === 0 && s.unreadable === 0) {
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
      if (mod.length) bits.push(`line ${mod.join(", ")} modified`);
      if (del.length) bits.push(`line ${del.join(", ")} deleted`);
      if (ins.length) bits.push(`line ${ins.join(", ")} inserted`);
      if (moved.length) bits.push(`line ${moved.join(", ")} moved out of order`);
      if (b.unreadable.length) bits.push(`${b.unreadable.length} damaged line${b.unreadable.length > 1 ? "s" : ""} in the file`);
      if (!b.chainLinkOk) bits.push("chain link to previous batch broken");
      parts.push(`Batch ${b.version}: ${bits.join(", ")}.`);
    }
  }
  const sealedDamage = report.batches.reduce((n, b) => n + b.unreadable.length, 0);
  if (s.unreadable > sealedDamage) parts.push(`${s.unreadable - sealedDamage} damaged line(s) after the last sealed batch.`);
  if (report.unsealedLines) parts.push(`${report.unsealedLines} newer line(s) are not sealed yet and were not checked.`);
  el.className = "verdict bad";
  el.innerHTML = `<strong>${s.tampered ? `Tampering detected in ${s.tampered} of ${report.batches.length} batches.` : "Damaged lines found in the log file."}</strong>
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
        <div class="muted">${time(a.createdAt)} · ${a.evidence.length} evidence lines · ${stateText}</div>
        <dl class="kv">
          <dt>STIX pattern</dt><dd>${esc(a.indicator.pattern)}</dd>
          ${a.tarId ? `<dt>Alert TAR</dt><dd><a href="${a.explorerUrl}" target="_blank" rel="noopener">${esc(short(a.tarId.split(":").pop(), 10))}</a></dd>` : ""}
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
  return `<ul class="checks">
    ${li(c.stix.tarMatchesChain, "Alert record matches its on-chain checksum")}
    ${li(c.stix.objectMatchesTar, "Indicator matches the hash anchored by BCBCTI")}
    ${c.evidence.map((e) => li(e.sealed, `Line ${e.seq}: sealed in batch ${e.version} on-chain`)).join("")}
  </ul>
  <p class="muted small">The partner receives these ${c.evidence.length} lines and nothing else from the log.</p>`;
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

async function action(button, fn) {
  button.disabled = true;
  try {
    await fn();
  } catch (err) {
    alert(err.message);
  } finally {
    button.disabled = false;
    await Promise.all([refresh(), refreshStatus()]);
  }
}

$("traffic").onclick = (e) => action(e.target, () => api("/traffic", { method: "POST", body: { on: !status?.trafficRunning } }));
$("attack").onclick = (e) => action(e.target, () => api("/attack", { method: "POST" }));
$("hide").onclick = (e) => action(e.target, () => api("/tamper", { method: "POST", body: { mode: "hide-tracks" } }));
$("forge").onclick = (e) => action(e.target, () => api("/tamper", { method: "POST", body: { mode: "forge-records" } }));
$("verify").onclick = (e) =>
  action(e.target, async () => {
    // Verification only reads; it never seals or changes anything.
    report = await api("/verify", { method: "POST" });
  });
$("reset").onclick = (e) =>
  action(e.target, async () => {
    if (!confirm("Start a new log stream? The current log and its seals are cleared from this dashboard.")) return;
    await api("/reset", { method: "POST" });
    report = null;
    selectedSeq = null;
    $("proof-panel").hidden = true;
    Object.keys(partnerChecks).forEach((k) => delete partnerChecks[k]);
  });
$("proof-close").onclick = () => {
  $("proof-panel").hidden = true;
  selectedSeq = null;
};
$("log-rows").addEventListener("click", (e) => {
  const tr = e.target.closest("tr[data-seq]");
  if (tr && !tr.classList.contains("deleted")) showProof(Number(tr.dataset.seq));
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
