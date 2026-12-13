// Integrity page details, below the page's chart: every batch with its on-chain
// checksum, missing periods (only when there are any), and how to verify
// without trusting LogSeal. The page's integrity strip already shows the status
// and opens the findings, so they are not repeated here.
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

  function ensureHost() {
    const page = el("page-integrity");
    if (!page) return null;
    let host = el("integrity-details");
    if (!host) {
      host = document.createElement("div");
      host.id = "integrity-details";
      host.setAttribute("aria-label", "Integrity details");
      host.innerHTML = `<div id="integrity-body"></div>`;
      page.appendChild(host);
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
      body.innerHTML = `<section class="panel"><p class="muted">Could not load the integrity data (${e(err.message)}). Restart LogSeal if it runs older code.</p></section>`;
      return;
    }
    const r = latest.report;
    const interval = status.verifyIntervalSeconds;
    const next = latest.nextCheckAt;
    const schedule = interval ? `Checked every ${interval} s${next ? ` · next in ${secsUntil(next)} s` : ""}` : "Automatic checks off";
    if (!r) {
      body.innerHTML = `<section class="panel"><div class="panel-head"><h2>Batches</h2><span class="muted small">${schedule}</span></div>
        <div class="empty-state"><img src="favicon.svg" alt="" width="56" /><span>No check has run yet.</span></div></section>`;
      return;
    }

    const lineBatches = r.batches.filter((b) => !b.heartbeat);
    const result = (b) => {
      if (b.status === "intact") return `<span class="ok-text">Verified</span>`;
      if (b.status === "record-altered") return `<span class="bad-text">Record rewritten</span>`;
      const changed = b.lines.filter((l) => l.status !== "intact").map((l) => l.seq);
      return `<span class="bad-text">Lines changed${changed.length ? `: ${changed.join(", ")}` : ""}</span>`;
    };
    const rows = lineBatches
      .slice()
      .reverse()
      .map((b) => `<tr><td>v${b.version}</td><td>${b.firstSeq === b.lastSeq ? b.firstSeq : `${b.firstSeq}–${b.lastSeq}`}</td><td>${hhmmss(b.sealedAt)}</td>
        <td class="mono" title="${e(b.chainChecksum)}">${e(cut(String(b.chainChecksum).toLowerCase()))}</td><td>${result(b)}</td></tr>`)
      .join("");
    const gaps = r.gaps
      .map((g) => `<tr><td>${hhmmss(g.from)}</td><td>${g.to ? hhmmss(g.to) : "now"}</td><td>${g.seconds} s</td></tr>`)
      .join("");

    body.innerHTML = `
      <section class="panel">
        <div class="panel-head"><h2>Batches</h2><span class="muted small">${schedule}</span></div>
        <div class="table-wrap ig-wrap"><table>
          <thead><tr><th>TAR</th><th>Lines</th><th>Sealed</th><th>On-chain checksum</th><th>Result</th></tr></thead>
          <tbody>${rows || `<tr><td colspan="5" class="muted">No batches yet.</td></tr>`}</tbody>
        </table></div>
      </section>
      ${r.gaps.length ? `<section class="panel">
        <div class="panel-head"><h2>Missing periods</h2><span class="muted small">No seal: logging was stopped</span></div>
        <table><thead><tr><th>From</th><th>To</th><th>Length</th></tr></thead><tbody>${gaps}</tbody></table>
      </section>` : ""}
      <section class="panel">
        <div class="panel-head"><h2>Verify it yourself</h2></div>
        <p class="muted small ig-note">The checksums come from the TAR contract on the blockchain, so no one has to trust LogSeal.</p>
        <div class="mono small ig-tar">${e(r.streamTarId ?? "–")}</div>
        <div class="ig-links">
          ${status.streamExplorerUrl ? `<a href="${e(status.streamExplorerUrl)}" target="_blank" rel="noopener">TAR contract</a>` : ""}
          <a href="verify.html" target="_blank" rel="noopener">Check a proof file</a>
          <a href="/api/audit-report" target="_blank" rel="noopener">Audit report</a>
        </div>
      </section>`;
  }

  // Render every second while the Integrity page is shown.
  setInterval(() => {
    const page = el("page-integrity");
    if (page && page.classList.contains("active") && ensureHost()) render();
  }, 1000);
  window.openIntegrity = () => (typeof showPage === "function" ? showPage("integrity", true) : null);
})();
