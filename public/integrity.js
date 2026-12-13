// Integrity page details: monitoring status, findings, every batch with its
// on-chain checksum, missing periods, and how to verify without trusting
// LogSeal. Rendered below the Integrity page's chart (index.html, page-integrity)
// while that page is shown; the page's integrity strip already has the counts.
(() => {
  const el = (id) => document.getElementById(id);
  const e = (v) => String(v ?? "").replace(/[&<>"']/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" })[c]);
  const hhmmss = (iso) => (iso ? new Date(iso).toLocaleTimeString([], { hour12: false }) : "–");
  const cut = (h, n = 12) => (h ? `${h.slice(0, n)}…${h.slice(-6)}` : "");
  const secsUntil = (iso) => Math.max(0, Math.round((Date.parse(iso) - Date.now()) / 1000));
  const secsSince = (iso) => Math.max(0, Math.round((Date.now() - Date.parse(iso)) / 1000));
  const since = (iso) => {
    if (!iso) return "never";
    const s = secsSince(iso);
    return s < 2 ? "just now" : s < 120 ? `${s} s ago` : `${Math.round(s / 60)} min ago`;
  };
  const get = (path) => fetch(`/api${path}`).then((r) => (r.ok ? r.json() : Promise.reject(new Error(String(r.status)))));

  let timer = null;
  let detected = null; // { at, firstFound } for "found N s after it happened"

  function ensureHost() {
    const page = el("page-integrity");
    if (!page) return null;
    let host = el("integrity-details");
    if (!host) {
      host = document.createElement("section");
      host.id = "integrity-details";
      host.className = "panel integrity-page";
      host.setAttribute("aria-label", "Integrity details");
      host.innerHTML = `<div id="integrity-body"></div>`;
      page.appendChild(host);
      host.addEventListener("click", (ev) => {
        const row = ev.target.closest("tr[data-seq]");
        if (row && typeof jumpToLine === "function") {
          if (typeof showPage === "function") showPage("overview", true);
          jumpToLine(Number(row.dataset.seq));
        }
      });
    }
    return host;
  }

  async function render() {
    const body = el("integrity-body");
    if (!body) return;
    let latest, status;
    try {
      [latest, status] = await Promise.all([get("/verify/latest"), get("/status")]);
    } catch (err) {
      body.innerHTML = `<p class="muted">Could not load the integrity data (${e(err.message)}). Restart LogSeal if it runs older code.</p>`;
      return;
    }
    const r = latest.report;
    const interval = status.verifyIntervalSeconds;
    const next = latest.nextCheckAt;

    // ---- monitoring line: is the checker running? ----
    const monitoring = interval
      ? `<span class="ig-chip ok">Active</span> Every sealed batch is checked against the blockchain every ${interval} s. Last check ${r ? `${hhmmss(r.checkedAt)} (${since(r.checkedAt)})` : "not yet"}${next ? `, next in ${secsUntil(next)} s` : ""}.`
      : `<span class="ig-chip">Manual</span> Automatic checks are off (VERIFY_INTERVAL_SECONDS=0). Use Verify against blockchain.`;

    if (!r) {
      body.innerHTML = `<div class="ig-status"><div class="ig-line"><span class="ig-k">Monitoring</span><span>${monitoring}</span></div></div>
        <div class="empty-state"><img src="favicon.svg" alt="" width="56" /><span>No check has run yet.</span></div>`;
      return;
    }

    const findings = typeof findingsFrom === "function" ? findingsFrom(r) : [];
    const lineBatches = r.batches.filter((b) => !b.heartbeat);
    const heartbeats = r.batches.length - lineBatches.length;
    const verified = lineBatches.filter((b) => b.status === "intact").length;
    const tampered = lineBatches.length - verified;
    const gaps = r.gaps.length;
    const bad = findings.length > 0;
    if (bad && !detected) detected = { at: r.checkedAt };
    if (!bad) detected = null;

    // ---- integrity line: are the logs intact? Never green while anything is wrong. ----
    const integrity = !lineBatches.length
      ? `<span class="ig-chip">Nothing sealed yet</span>`
      : bad
        ? (() => {
            const lineFindings = findings.length - gaps; // changed, deleted, inserted or damaged lines, rewritten records
            const chips = [
              tampered ? `<span class="ig-chip bad">${tampered} batch${tampered === 1 ? "" : "es"} tampered</span>` : lineFindings ? `<span class="ig-chip bad">${lineFindings} finding${lineFindings === 1 ? "" : "s"}</span>` : "",
              gaps ? `<span class="ig-chip warn">${gaps} missing period${gaps === 1 ? "" : "s"}</span>` : "",
            ].join(" ");
            const what = lineFindings
              ? "The log no longer matches what was sealed on the blockchain."
              : "Every sealed line still matches, but sealing stopped for a while: events from that time may be missing.";
            return `${chips} ${what} First found ${hhmmss(detected.at)}.`;
          })()
        : `<span class="ig-chip ok">All batches verified</span> Every sealed line matches its on-chain checksum.${latest.lastCleanAt ? ` Last clean check ${hhmmss(latest.lastCleanAt)}.` : ""}`;

    const findingRows = findings
      .map((f) => `<tr${f.seq !== null ? ` data-seq="${f.seq}" class="jump" title="Show line ${f.seq} in the log"` : ""}><td><span class="sev ${f.severity.toLowerCase()}">${e(f.severity)}</span></td><td>${e(f.type)}</td><td class="mono">${e(f.where)}</td><td class="muted">${e(f.detail)}</td></tr>`)
      .join("");

    const batchRows = lineBatches
      .slice()
      .reverse()
      .map((b) => {
        const lines = b.firstSeq === b.lastSeq ? `${b.firstSeq}` : `${b.firstSeq}–${b.lastSeq}`;
        const changed = b.lines.filter((l) => l.status !== "intact").map((l) => `${l.seq} ${l.status}`);
        const result = b.status === "intact" ? `<span class="ok-text">Verified</span>` : b.status === "tampered" ? `<span class="bad-text">Lines changed</span>` : `<span class="bad-text">Record rewritten</span>`;
        return `<tr class="${b.status === "intact" ? "" : "bad-row"}"><td>v${b.version}</td><td class="nowrap">${lines}</td><td>${hhmmss(b.sealedAt)}</td>
          <td class="mono" title="${e(b.chainChecksum)}">${e(cut(String(b.chainChecksum).toLowerCase()))}</td>
          <td>${b.registryMatchesChain ? `<span class="ok-text">matches</span>` : `<span class="bad-text">differs</span>`}</td>
          <td>${b.chainLinkOk ? `<span class="ok-text">holds</span>` : `<span class="bad-text">broken</span>`}</td>
          <td>${result}${changed.length ? `<br><span class="muted small">${e(changed.join(", "))}</span>` : ""}</td></tr>`;
      })
      .join("");

    const gapRows = r.gaps
      .map((g) => `<tr><td>${hhmmss(g.from)}</td><td>${g.to ? hhmmss(g.to) : "now"}</td><td>${g.seconds} s</td><td class="muted">after batch v${g.afterVersion}</td></tr>`)
      .join("");

    body.innerHTML = `
      <div class="ig-status">
        <div class="ig-line"><span class="ig-k">Monitoring</span><span>${monitoring}</span></div>
        <div class="ig-line"><span class="ig-k">Integrity</span><span>${integrity}</span></div>
      </div>

      ${findings.length ? `<h3 class="ig-h">Findings</h3>
      <table class="findings"><thead><tr><th>Severity</th><th>Finding</th><th>Where</th><th>Detail</th></tr></thead><tbody>${findingRows}</tbody></table>
      <p class="muted small">Click a line finding to show it in the security log.</p>` : ""}

      <h3 class="ig-h">Every batch, checked against the blockchain</h3>
      <table class="ig-table"><thead><tr><th>TAR</th><th>Lines</th><th>Sealed</th><th>On-chain checksum</th><th>Stored record</th><th>Chain link</th><th>Result</th></tr></thead><tbody>${batchRows || `<tr><td colspan="7" class="muted">No batches yet.</td></tr>`}</tbody></table>
      <p class="muted small">${heartbeats ? `Plus ${heartbeats} empty heartbeat seal${heartbeats === 1 ? "" : "s"}, sealed while nothing was logged. ` : ""}${r.unsealedLines ? `${r.unsealedLines} newest line${r.unsealedLines === 1 ? " is" : "s are"} waiting for the next seal.` : ""}</p>

      <h3 class="ig-h">Missing periods</h3>
      ${gaps ? `<table class="ig-table"><thead><tr><th>From</th><th>To</th><th>Length</th><th></th></tr></thead><tbody>${gapRows}</tbody></table>` : `<p class="muted small">None. Sealing ran without interruption, measured with the block timestamps of the anchors.</p>`}

      <h3 class="ig-h">Verify it yourself</h3>
      <div class="ig-verify">
        <p class="small">None of this needs to trust LogSeal or the Registry: the checksums are read from the TAR contract on the blockchain.</p>
        <div class="ig-kv"><span>Log stream TAR</span><span class="mono">${e(r.streamTarId ?? "–")}</span></div>
        <div class="ig-kv"><span>Chain</span><span class="mono">eip155:${e(status.chain?.chainId ?? "?")}</span></div>
        <div class="ig-kv"><span>Command line</span><span class="mono">npm run verify</span></div>
        <div class="ig-links">
          ${status.streamExplorerUrl ? `<a href="${e(status.streamExplorerUrl)}" target="_blank" rel="noopener">TAR contract</a>` : ""}
          <a href="verify.html" target="_blank" rel="noopener">Check a proof file</a>
          <a href="/api/audit-report" target="_blank" rel="noopener">Audit report</a>
        </div>
      </div>`;
  }

  // Render every second while the Integrity page is shown.
  setInterval(() => {
    const page = el("page-integrity");
    if (page && page.classList.contains("active") && ensureHost()) render();
  }, 1000);
  window.openIntegrity = () => (typeof showPage === "function" ? showPage("integrity", true) : null);
})();
