// Log sources panel: where events come from, whether each is still sending,
// and a short wizard to connect a new one. Self-contained, so it can be opened
// from the header link or a sidebar with window.openSources().
(() => {
  const el = (id) => document.getElementById(id);
  const esc = (v) => String(v ?? "").replace(/[&<>"']/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" })[c]);
  const ago = (iso) => {
    if (!iso) return "never";
    const s = Math.max(0, Math.round((Date.now() - Date.parse(iso)) / 1000));
    return s < 2 ? "just now" : s < 120 ? `${s} s ago` : s < 7200 ? `${Math.round(s / 60)} min ago` : `${Math.round(s / 3600)} h ago`;
  };
  const call = async (path, opts = {}) => {
    const res = await fetch(`/api${path}`, { ...opts, headers: { "content-type": "application/json", ...(opts.headers ?? {}) } });
    const body = await res.json().catch(() => ({}));
    if (!res.ok) throw new Error(body.error ?? `${res.status}`);
    return body;
  };

  const TYPES = {
    sentinel: { label: "Microsoft Sentinel", kind: "push" },
    splunk: { label: "Splunk", kind: "push" },
    elastic: { label: "Elastic", kind: "push" },
    json: { label: "Other JSON source", kind: "push" },
    "ssh-file": { label: "SSH log file", kind: "agent" },
    journald: { label: "systemd journal (SSH)", kind: "agent" },
    simulator: { label: "Demo traffic", kind: "demo" },
  };
  // Neutral icons by source type, not vendor logos (those are trademarks).
  // Lucide icons, ISC License: https://lucide.dev
  const ICON_PATHS = {
    file: '<path d="M15 2H6a2 2 0 0 0-2 2v16a2 2 0 0 0 2 2h12a2 2 0 0 0 2-2V7Z"/><path d="M14 2v4a2 2 0 0 0 2 2h4"/><path d="M16 13H8"/><path d="M16 17H8"/><path d="M10 9H8"/>',
    terminal: '<polyline points="4 17 10 11 4 5"/><line x1="12" x2="20" y1="19" y2="19"/>',
    shield: '<path d="M20 13c0 5-3.5 7.5-7.66 8.95a1 1 0 0 1-.67-.01C7.5 20.5 4 18 4 13V6a1 1 0 0 1 1-1c2 0 4.5-1.2 6.24-2.72a1.17 1.17 0 0 1 1.52 0C14.51 3.81 17 5 19 5a1 1 0 0 1 1 1z"/>',
    braces: '<path d="M8 3H7a2 2 0 0 0-2 2v5a2 2 0 0 1-2 2 2 2 0 0 1 2 2v5c0 1.1.9 2 2 2h1"/><path d="M16 21h1a2 2 0 0 0 2-2v-5c0-1.1.9-2 2-2a2 2 0 0 1-2-2V5a2 2 0 0 0-2-2h-1"/>',
    play: '<polygon points="6 3 20 12 6 21 6 3"/>',
  };
  const ICON_FOR = { "ssh-file": "file", journald: "terminal", sentinel: "shield", splunk: "shield", elastic: "shield", json: "braces", simulator: "play" };
  const icon = (type) =>
    `<svg class="src-icon" viewBox="0 0 24 24" aria-hidden="true">${ICON_PATHS[ICON_FOR[type] ?? "braces"]}</svg>`;

  const STATUS = {
    connected: ["ok", "Connected"],
    listening: ["ok", "Listening"],
    delayed: ["warn", "Delayed"],
    disconnected: ["bad", "Disconnected"],
    waiting: ["", "Waiting for first event"],
    idle: ["", "Idle"],
  };
  const now = () => new Date().toISOString().replace(/\.\d+Z$/, "Z");
  // A harmless test event in each platform's own field names.
  const SAMPLE = {
    sentinel: () => ({ OperationName: "LogSeal test event", UserPrincipalName: "logseal-test@example.com", IPAddress: "127.0.0.1", TimeGenerated: now() }),
    splunk: () => ({ action: "logseal_test", user: "logseal-test", src_ip: "127.0.0.1", _time: now() }),
    elastic: () => ({ "@timestamp": now(), event: { action: "logseal-test" }, user: { name: "logseal-test" }, source: { ip: "127.0.0.1" } }),
    json: () => ({ event_type: "logseal_test", username: "logseal-test", source_ip: "127.0.0.1", timestamp: now() }),
  };
  const HOWTO = {
    sentinel: "In production, forward the selected tables (for example SigninLogs or SecurityEvent) with a Logic App or an Event Hubs consumer that posts each event to this endpoint.",
    splunk: "In production, forward the selected events with an alert action or a HEC-to-HTTP forwarder that posts each event to this endpoint.",
    elastic: "In production, send the selected events with Logstash's http output or an Elastic connector that posts each event to this endpoint.",
    json: "Any system that can send an HTTP POST with JSON works: one event, a list, or {\"events\": [...]}. Field names such as event_type, username, source_ip and timestamp are recognised.",
  };

  let timer = null;
  let tokenRequired = false;
  let wizard = null; // { step, type, name, added, result }

  function ensurePanel() {
    if (el("sources-panel")) return;
    const panel = document.createElement("aside");
    panel.id = "sources-panel";
    panel.className = "drawer wide";
    panel.setAttribute("role", "dialog");
    panel.setAttribute("aria-labelledby", "logsources-title");
    panel.hidden = true;
    panel.innerHTML = `
      <div class="panel-head"><h2 id="logsources-title">Log sources</h2><button class="quiet small" id="sources-close" aria-label="Close log sources">Close</button></div>
      <div id="sources-body"></div>`;
    document.body.appendChild(panel);
    el("sources-close").onclick = closeSources;
    panel.addEventListener("click", onClick);
    // Keep the endpoint shown in step 2 in step with the name being typed.
    panel.addEventListener("input", (e) => {
      if (e.target.id !== "src-name" || !wizard) return;
      wizard.name = e.target.value.trim().toLowerCase();
      const pre = el("src-url");
      if (pre) pre.textContent = pre.textContent.replace(/source=[^\s]*/, `source=${encodeURIComponent(wizard.name)}`);
    });
    // Another panel opening closes this one, as the others do with each other.
    const others = new MutationObserver(() => {
      if ([...document.querySelectorAll(".drawer")].some((d) => d !== panel && !d.hidden)) closeSources();
    });
    document.querySelectorAll(".drawer").forEach((d) => d !== panel && others.observe(d, { attributes: true, attributeFilter: ["hidden"] }));
  }

  async function render() {
    const body = el("sources-body");
    if (!body) return;
    let data;
    try {
      data = await call("/sources");
    } catch (err) {
      body.innerHTML = `<p class="muted">Could not load the sources: ${esc(err.message)}. Restart LogSeal if it runs older code.</p>`;
      return;
    }
    tokenRequired = data.ingestTokenRequired;
    const health = data.health ?? {};
    const sealStatus = health.sealStatus ?? "unknown";
    const sealTone = sealStatus === "healthy" ? "ok" : ["retrying", "pending"].includes(sealStatus) ? "warn" : "bad";
    const healthPanel = `<div class="src-health">
      <span><strong>Pending seals</strong> ${Number(health.pendingEvents ?? 0)}${health.oldestPendingAt ? ` · oldest ${esc(ago(health.oldestPendingAt))}` : ""}</span>
      <span><strong>Last event</strong> ${esc(ago(health.lastReceivedAt))}</span>
      <span><strong>Last seal</strong> ${esc(ago(health.lastSealAt))}</span>
      <span><strong>Sealing</strong> <i class="src-status ${sealTone}">${esc(sealStatus)}</i></span>
      ${health.lastSealError ? `<p class="bad-text small">${esc(health.lastSealError)}${health.retryInMs ? ` · retry in ${esc(Math.ceil(health.retryInMs / 1000))} s` : ""}</p>` : ""}
    </div>`;
    const rows = data.sources
      .slice()
      .sort((a, b) => (b.lastEventAt ?? "").localeCompare(a.lastEventAt ?? ""))
      .map((s) => {
        const [tone, label] = STATUS[s.status] ?? ["", s.status];
        return `<tr><td><div class="src-name">${icon(s.type)}<div><strong>${esc(s.name)}</strong><br><span class="muted small">${esc(TYPES[s.type]?.label ?? s.type)}</span></div></div></td>
          <td><span class="src-status ${tone}">${esc(label)}</span></td>
          <td>${esc(ago(s.lastEventAt))}</td><td class="num">${s.events}</td>
          <td class="num ${s.rejectedEvents ? "bad-text" : ""}">${Number(s.rejectedEvents ?? 0)}</td>
          <td class="src-error" title="${esc(s.lastRejectedAt ?? "")}">${s.lastError ? esc(s.lastError) : "—"}</td></tr>`;
      })
      .join("");
    body.innerHTML = `
      ${healthPanel}
      ${rows
        ? `<table class="src-table"><thead><tr><th>Source</th><th>Status</th><th>Last event</th><th class="num">Events</th><th class="num">Rejected</th><th>Last error</th></tr></thead><tbody>${rows}</tbody></table>`
        : `<div class="empty-state"><img src="favicon.svg" alt="" width="56" /><span>No sources yet.</span></div>`}
      <div class="src-actions">${wizard ? "" : `<button class="primary small" data-src="start">Add log source</button>`}</div>
      ${wizard ? renderWizard() : ""}`;
  }

  function renderWizard() {
    const w = wizard;
    if (w.step === 1) {
      return `<div class="wizard"><div class="wizard-h">Add a log source <span class="muted small">step 1 of 3</span></div>
        <p class="muted small">Where do the events come from?</p>
        <div class="src-types">${Object.entries(TYPES)
          .filter(([, t]) => t.kind !== "demo")
          .map(([k, t]) => `<button class="src-type" data-src="type" data-type="${k}">${icon(k)}${esc(t.label)}</button>`)
          .join("")}</div>
        <button class="quiet small" data-src="cancel">Cancel</button></div>`;
    }
    const t = TYPES[w.type];
    if (t.kind === "agent") {
      const cmd = w.type === "journald" ? "LOG_SOURCE=journald npm start" : "LOG_SOURCE=/var/log/auth.log npm start";
      return `<div class="wizard"><div class="wizard-h">${esc(t.label)} <span class="muted small">step 2 of 2</span></div>
        <p class="small">LogSeal reads SSH logins straight from the server, next to any SIEM that receives the same logs. Restart LogSeal with:</p>
        <pre>${esc(cmd)}</pre>
        <p class="muted small">${w.type === "journald" ? "Your user needs to be in the systemd-journal group." : "Your user needs read access to the file, for example through the adm group."} The source then appears here as Listening.</p>
        <button class="quiet small" data-src="back">Back</button> <button class="small" data-src="cancel">Done</button></div>`;
    }
    const url = `${location.origin}/api/ingest?source=${encodeURIComponent(w.name)}`;
    const sample = JSON.stringify(SAMPLE[w.type](), null, 2);
    if (w.step === 2) {
      return `<div class="wizard"><div class="wizard-h">${esc(t.label)} <span class="muted small">step 2 of 3</span></div>
        <label class="small" for="src-name">Source name, shown in the log and in this table</label>
        <input id="src-name" class="src-input" value="${esc(w.name)}" maxlength="40" spellcheck="false" />
        <p class="small">Events are sent to:</p>
        <pre id="src-url">POST ${esc(url)}
Content-Type: application/json${tokenRequired ? "\nAuthorization: Bearer <INGEST_TOKEN>" : ""}</pre>
        <p class="small">Example event in ${esc(t.label)}'s field names:</p>
        <pre>${esc(sample)}</pre>
        <p class="muted small">${esc(HOWTO[w.type])}</p>
        ${w.error ? `<p class="bad-text small">${esc(w.error)}</p>` : ""}
        <button class="quiet small" data-src="back">Back</button> <button class="primary small" data-src="add">Add source</button></div>`;
    }
    return `<div class="wizard"><div class="wizard-h">${esc(t.label)}: ${esc(w.name)} <span class="muted small">step 3 of 3</span></div>
      <p class="small">The source is added and waits for its first event. Send a test event to check the connection end to end:</p>
      ${tokenRequired ? `<label class="small" for="src-token">Ingest token (not stored)</label><input id="src-token" class="src-input" type="password" autocomplete="off" />` : ""}
      ${w.result ? `<p class="small ${w.result.ok ? "ok-text" : "bad-text"}">${esc(w.result.text)}</p>` : ""}
      <button class="primary small" data-src="test">Send test event</button> <button class="small" data-src="cancel">Done</button></div>`;
  }

  async function onClick(e) {
    const b = e.target.closest("[data-src]");
    if (!b) return;
    const act = b.dataset.src;
    if (act === "start") wizard = { step: 1 };
    if (act === "cancel") wizard = null;
    if (act === "back") wizard = { step: 1 };
    if (act === "type") wizard = { step: 2, type: b.dataset.type, name: b.dataset.type === "json" ? "app-events" : b.dataset.type };
    if (act === "add") {
      wizard.name = el("src-name").value.trim().toLowerCase();
      try {
        const s = await call("/sources", { method: "POST", body: JSON.stringify({ name: wizard.name, type: wizard.type }) });
        wizard = { ...wizard, name: s.name, step: 3, error: null };
      } catch (err) {
        wizard.error = err.message;
      }
    }
    if (act === "test") {
      const token = el("src-token")?.value ?? "";
      try {
        const r = await call(`/ingest?source=${encodeURIComponent(wizard.name)}`, {
          method: "POST",
          body: JSON.stringify(SAMPLE[wizard.type]()),
          headers: token ? { authorization: `Bearer ${token}` } : {},
        });
        const seq = r.accepted?.[0]?.seq ?? r.duplicates?.[0]?.seq;
        wizard.result = seq ? { ok: true, text: `Received and logged as line ${seq}; it is sealed with the next batch. The source now shows as Connected.` } : { ok: false, text: r.rejected?.[0]?.error ?? "Not accepted." };
      } catch (err) {
        wizard.result = { ok: false, text: err.message };
      }
    }
    render();
  }

  function openSources() {
    ensurePanel();
    document.querySelectorAll(".drawer").forEach((d) => d.id !== "sources-panel" && !d.hidden && d.querySelector("[id$='-close']")?.click());
    el("sources-panel").hidden = false;
    render();
    clearInterval(timer);
    timer = setInterval(() => !wizard || wizard.step !== 2 ? render() : null, 2000); // keep the name field stable while typing
  }
  function closeSources() {
    const p = el("sources-panel");
    if (p) p.hidden = true;
    clearInterval(timer);
    wizard = null;
  }

  document.addEventListener("keydown", (e) => {
    if (e.key === "Escape" && el("sources-panel") && !el("sources-panel").hidden) closeSources();
  });

  // Header link, next to Audit report. A sidebar can call window.openSources().
  const right = document.querySelector(".top-right");
  if (right && !el("sources-link")) {
    const a = document.createElement("a");
    a.href = "#";
    a.id = "sources-link";
    a.textContent = "Log sources";
    a.onclick = (e) => {
      e.preventDefault();
      openSources();
    };
    right.insertBefore(a, right.querySelector("a"));
  }
  window.openSources = openSources;
})();
