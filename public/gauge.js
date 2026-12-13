// Integrity gauge on the Integrity page: a semicircle with one segment per
// sealed batch (green verified, red tampered, grey not checked yet) and a
// count in the middle. Deliberately no percentage: one tampered batch is an
// incident, and gets its own red segment. Uses app.js globals: report, showBatchDetails.
(() => {
  const SVGNS = "http://www.w3.org/2000/svg";
  const MAX_SEGMENTS = 40;
  const cx = 130, cy = 120, R = 104, T = 18; // centre, outer radius, ring thickness

  const pt = (r, deg) => [cx + r * Math.cos((deg * Math.PI) / 180), cy - r * Math.sin((deg * Math.PI) / 180)];
  // Ring segment from angle a0 to a1 (degrees, 180 = left, 0 = right).
  const arc = (a0, a1) => {
    const [x0, y0] = pt(R, a0), [x1, y1] = pt(R, a1), [x2, y2] = pt(R - T, a1), [x3, y3] = pt(R - T, a0);
    return `M${x0},${y0} A${R},${R} 0 0 1 ${x1},${y1} L${x2},${y2} A${R - T},${R - T} 0 0 0 ${x3},${y3} Z`;
  };

  function ensurePanel() {
    if (document.getElementById("integrity-gauge")) return document.getElementById("integrity-gauge");
    const page = document.getElementById("page-integrity");
    const chart = page?.querySelector(".chart-panel");
    if (!page || !chart) return null;
    // One row: the gauge on the left, the page's chart on the right.
    const row = document.createElement("div");
    row.className = "ig-row";
    chart.parentNode.insertBefore(row, chart);
    const panel = document.createElement("section");
    panel.className = "panel gauge-panel";
    panel.setAttribute("aria-labelledby", "gauge-title");
    panel.innerHTML = `<div class="panel-head"><h2 id="gauge-title">Batches verified</h2></div><div id="integrity-gauge"></div>`;
    row.append(panel, chart);
    panel.addEventListener("click", (e) => {
      const seg = e.target.closest("[data-version]");
      if (seg && typeof showBatchDetails === "function") showBatchDetails(seg.dataset.version);
    });
    return document.getElementById("integrity-gauge");
  }

  function render() {
    const host = ensurePanel();
    if (!host) return;
    const batches = (typeof report !== "undefined" && report ? report.batches : []).filter((b) => !b.heartbeat);
    if (!batches.length) {
      host.innerHTML = `<div class="empty-state"><img src="favicon.svg" alt="" width="48" /><span>Nothing sealed yet.</span></div>`;
      return;
    }
    const shown = batches.slice(-MAX_SEGMENTS);
    const earlier = batches.slice(0, -MAX_SEGMENTS);
    const earlierBad = earlier.filter((b) => b.status !== "intact").length;
    const verified = batches.filter((b) => b.status === "intact").length;
    const tampered = batches.length - verified;
    const gap = shown.length > 1 ? Math.min(2.5, 60 / shown.length) : 0; // degrees between segments
    const span = (180 - gap * (shown.length - 1)) / shown.length;
    const segs = shown
      .map((b, i) => {
        const a0 = 180 - i * (span + gap);
        const state = b.status === "intact" ? "ok" : "bad";
        const lines = b.firstSeq === b.lastSeq ? `line ${b.firstSeq}` : `lines ${b.firstSeq}–${b.lastSeq}`;
        const what = b.status === "intact" ? "verified" : b.status === "tampered" ? "lines changed" : "record rewritten";
        return `<path class="gseg ${state}" d="${arc(a0, a0 - span)}" data-version="${b.version}"><title>v${b.version} · ${lines} · ${what}</title></path>`;
      })
      .join("");
    host.innerHTML = `
      <svg viewBox="0 0 260 140" class="gauge" role="img" aria-label="${verified} of ${batches.length} batches verified${tampered ? `, ${tampered} tampered` : ""}">
        ${segs}
        <text x="${cx}" y="${cy - 22}" text-anchor="middle" class="gnum">${verified} / ${batches.length}</text>
        <text x="${cx}" y="${cy - 2}" text-anchor="middle" class="gsub ${tampered ? "bad" : ""}">${tampered ? `${tampered} tampered` : "verified"}</text>
      </svg>
      <div class="gauge-legend"><span><i class="ok"></i>Verified</span><span><i class="bad"></i>Tampered</span></div>
      ${earlier.length ? `<div class="gauge-note">and ${earlier.length} earlier batch${earlier.length === 1 ? "" : "es"}, ${earlierBad ? `${earlierBad} tampered` : "all verified"}</div>` : ""}`;
  }

  setInterval(() => {
    const page = document.getElementById("page-integrity");
    if (page && page.classList.contains("active")) render();
  }, 1000);
})();
