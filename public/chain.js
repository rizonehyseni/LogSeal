// Sealed batches as a chain of seals: each batch is a seal, locked to the one
// before it by the checksum it carries. Replaces the list drawn by app.js;
// kept in its own file. Uses app.js globals: report, esc, short, time, isFresh.
(() => {
  let selected = null; // version shown in the detail box; null = the newest
  const MAX_SEALS = 10;

  function stateOf(b) {
    if (!b) return { cls: "pending", text: "Not verified yet" };
    if (b.status === "intact") return { cls: "ok", text: "Matches chain" };
    if (b.status === "tampered") {
      const changed = b.lines.filter((l) => l.status !== "intact").map((l) => l.seq);
      return { cls: "bad", text: changed.length ? `Lines changed: ${changed.join(", ")}` : "Lines changed" };
    }
    return { cls: "bad", text: "Stored record rewritten" };
  }

  // Line batches, with runs of heartbeats between them folded into one dot.
  function items(seals) {
    const out = [];
    for (const s of seals) {
      const hb = s.heartbeat || s.count === 0;
      const last = out.at(-1);
      if (hb && last?.hb) {
        last.list.push(s);
        continue;
      }
      out.push(hb ? { hb: true, list: [s] } : { hb: false, s });
    }
    // Show the newest seals; drop leading heartbeats that lost their batch.
    let shown = 0;
    let from = out.length;
    while (from > 0 && shown < MAX_SEALS) {
      from -= 1;
      if (!out[from].hb) shown += 1;
    }
    return { list: out.slice(from), hidden: out.slice(0, from).filter((i) => !i.hb).length };
  }

  window.renderSeals = function renderSeals(seals) {
    const host = document.getElementById("seals");
    if (!host) return;
    const byVersion = new Map((report?.batches ?? []).map((b) => [b.version, b]));
    const lineSeals = seals.filter((s) => !(s.heartbeat || s.count === 0));
    if (!lineSeals.length) {
      host.innerHTML = `<li class="empty-li"><div class="empty-state"><img src="favicon.svg" alt="" width="64" /><span>Nothing sealed yet.</span></div></li>`;
      return;
    }
    const { list, hidden } = items(seals);
    const current = lineSeals.find((s) => s.version === selected) ?? lineSeals.at(-1);
    let prevBatch = null; // the last line batch drawn, to place broken links
    const parts = [];
    list.forEach((it, i) => {
      if (i > 0) {
        // The link into this item breaks when the batch before was rewritten,
        // or when this batch no longer names the checksum of the one before.
        const target = it.hb ? null : byVersion.get(it.s.version);
        const broken = (prevBatch && prevBatch.status === "record-altered") || (target && !target.chainLinkOk && target.status !== "record-altered");
        parts.push(`<span class="clink${broken ? " broken" : ""}" title="${broken ? "Link broken: this record no longer fits the chain on the blockchain" : "Linked by checksum"}" aria-hidden="true"></span>`);
      }
      if (it.hb) {
        const anyBad = it.list.some((s) => byVersion.get(s.version) && byVersion.get(s.version).status !== "intact");
        const verified = it.list.every((s) => byVersion.has(s.version));
        parts.push(`<span class="cbeat ${anyBad ? "bad" : verified ? "ok" : ""}" title="${it.list.length === 1 ? "Heartbeat: sealed while nothing was logged" : `${it.list.length} heartbeats: sealed while nothing was logged`}">${it.list.length > 1 ? `<i>${it.list.length}</i>` : ""}</span>`);
        return;
      }
      const s = it.s;
      const b = byVersion.get(s.version);
      const st = stateOf(b);
      prevBatch = b ?? null;
      const lines = s.firstSeq === s.lastSeq ? `${s.firstSeq}` : `${s.firstSeq}–${s.lastSeq}`;
      parts.push(`<button class="cseal ${st.cls}${s.version === current.version ? " sel" : ""}${isFresh(s.version) ? " fresh" : ""}" data-version="${s.version}" title="Batch v${s.version}, lines ${lines}: ${esc(st.text)}">
        <img src="favicon.svg" alt="" /><span class="cv">v${s.version}</span><span class="cl">${lines}</span></button>`);
    });
    const b = byVersion.get(current.version);
    const st = stateOf(b);
    const lines = current.firstSeq === current.lastSeq ? `line ${current.firstSeq}` : `lines ${current.firstSeq}–${current.lastSeq}`;
    const stored = b && !b.registryMatchesChain && b.registryChecksum ? `<div><span>Stored copy</span><span class="mono bad-text">${esc(short(String(b.registryChecksum).toLowerCase(), 14))}</span></div>` : "";
    host.innerHTML = `<li class="chain-li">
      ${hidden ? `<div class="chain-more">${hidden} earlier batch${hidden === 1 ? "" : "es"} not shown</div>` : ""}
      <div class="chain">${parts.join("")}</div>
      <div class="chain-detail">
        <div class="cd-head"><strong>v${current.version} · ${lines}</strong><span class="cd-state ${st.cls}">${esc(st.text)}</span></div>
        <div class="cd-rows">
          <div><span>On chain</span><span class="mono" title="${esc(current.checksum)}">${esc(short(current.checksum.toLowerCase(), 14))}</span></div>
          ${stored}
          <div><span>Sealed</span><span>${current.sealedAt ? time(current.sealedAt) : "–"}</span></div>
        </div>
        ${current.explorerUrl ? `<a class="small" href="${esc(current.explorerUrl)}" target="_blank" rel="noopener">TAR contract</a>` : ""}
      </div></li>`;
  };

  document.addEventListener("click", (e) => {
    const seal = e.target.closest("#seals .cseal");
    if (!seal) return;
    selected = Number(seal.dataset.version);
    if (typeof refresh === "function") refresh();
  });
})();
