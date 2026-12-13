import express, { type NextFunction, type Request, type Response } from "express";
import { timingSafeEqual } from "node:crypto";
import path from "node:path";
import QRCode from "qrcode";
import { resetDetector, verifyAlert } from "./alerts.js";
import * as bcbcti from "./bcbcti.js";
import * as evidence from "./evidence.js";
import { chainId, explorerAddressUrl, onChainVersionCount } from "./chain.js";
import { config } from "./config.js";
import { clear, leafOf, readAll } from "./logstore.js";
import { registry } from "./registry.js";
import { ensureProfile, lastSealedSeq, sealIfDue, sealingHealth, sealingPaused, sealPending, setSealingPaused } from "./sealer.js";
import { startIngest } from "./ingest.js";
import { auditHtml, buildAudit } from "./audit.js";
import { recordEvent } from "./events.js";
import { normalizeEvent } from "./normalize.js";
import { addSource, cleanSourceName, listSources, noteSourceRejections, registerConfiguredSources, resetSourceCounts, SOURCE_TYPES, type SourceType } from "./sources.js";
import { checkNow, lastCleanCheck, latestReport, nextCheckAt, resetMonitor, startMonitor } from "./monitor.js";
import { forgeRecords, hideTracks, runAttack, startTraffic, stopTraffic, trafficRunning } from "./simulate.js";
import { recoverNextSequence, resetStream, save, state } from "./state.js";
import { checkLineProof, proofFor } from "./verifier.js";

recoverNextSequence();

const app = express();
app.use(express.json());
app.use(express.static(path.resolve("public")));

const wrap =
  (fn: (req: Request, res: Response) => Promise<unknown>) => (req: Request, res: Response, next: NextFunction) =>
    fn(req, res).catch(next);

app.get(
  "/api/status",
  wrap(async (_req, res) => {
    const [registryUp, chain, bcbctiUp] = await Promise.all([registry.ping(), chainId(), bcbcti.ping()]);
    res.json({
      registry: { url: config.registryUrl, up: registryUp },
      chain: { rpc: config.chainRpc, chainId: chain, explorer: config.explorerUrl },
      bcbcti: { url: config.bcbctiUrl, enabled: config.bcbctiEnabled, up: bcbctiUp },
      stream: config.streamName,
      batchSize: config.batchSize,
      profileTarId: state.profileTarId,
      streamTarId: state.streamTarId,
      streamExplorerUrl: state.streamTarId ? explorerAddressUrl(state.streamTarId) : null,
      trafficRunning: trafficRunning(),
      controlsEnabled: config.demoControls,
      demoControls: config.demoControls,
      verifyIntervalSeconds: config.verifyIntervalMs / 1000,
      webhook: Boolean(config.webhookUrl),
      logSource: config.logSource,
      loggingStopped: sealingPaused(),
      sealIntervalSeconds: config.sealIntervalMs / 1000,
    });
  }),
);

app.get("/api/logs", (_req, res) => {
  const sealedThrough = lastSealedSeq();
  res.json(
    readAll()
      .map((e) => ({
        ...e,
        // Preserve physical order: sorting by sequence would hide reordering.
        leaf: leafOf(e),
        version: state.seals.find((s) => e.seq >= s.firstSeq && e.seq <= s.lastSeq)?.version ?? null,
        sealed: e.seq <= sealedThrough,
      })),
  );
});

app.get("/api/seals", (_req, res) => {
  res.json(
    state.seals.map(({ payload: _payload, ...s }) => ({
      ...s,
      explorerUrl: state.streamTarId ? explorerAddressUrl(state.streamTarId) : null,
    })),
  );
});

app.get("/api/alerts", (_req, res) => {
  res.json(state.alerts.map((a) => ({ ...a, explorerUrl: a.tarId ? explorerAddressUrl(a.tarId) : null })));
});

// SIEM input layer: events from Microsoft Sentinel, Splunk, Elastic or any JSON
// source. One event, a list, or {"events": [...]}. Each is normalised and goes
// through the same engine as the SSH reader: detection, batching, sealing.
const loopback = ["127.0.0.1", "::1", "localhost"].includes(config.host);
// Events already received, by delivery key: a SIEM that resends an event gets
// the line it already has. Bounded; the oldest keys are forgotten first.
const DELIVERED_MAX = 50_000;
const delivered = new Map<string, number>(
  readAll()
    .filter((entry) => typeof entry.deliveryKey === "string" && entry.deliveryKey.length > 0)
    .slice(-DELIVERED_MAX)
    .map((entry) => [entry.deliveryKey!, entry.seq]),
);
function ingestAllowed(req: Request): boolean {
  if (!config.ingestToken) return loopback;
  const given = Buffer.from((req.get("authorization") ?? "").replace(/^Bearer\s+/i, ""));
  const want = Buffer.from(config.ingestToken);
  return given.length === want.length && timingSafeEqual(given, want);
}
app.post("/api/ingest", (req, res) => {
  if (!ingestAllowed(req)) {
    return res.status(config.ingestToken ? 401 : 403).json({
      error: config.ingestToken ? "Missing or wrong token (Authorization: Bearer <INGEST_TOKEN>)." : "Set INGEST_TOKEN to accept events while LogSeal listens on the network.",
    });
  }
  const body = req.body as unknown;
  const events = Array.isArray(body) ? body : Array.isArray((body as { events?: unknown })?.events) ? (body as { events: unknown[] }).events : [body];
  if (events.length > 500) return res.status(413).json({ error: "At most 500 events per request." });
  const source = cleanSourceName(String(req.query.source ?? req.get("x-logseal-source") ?? "siem"));
  if (!source) return res.status(400).json({ error: "Source names use letters, digits, dot, dash or underscore (up to 40)." });
  const accepted: { index: number; seq: number; late?: true }[] = [];
  const duplicates: { index: number; seq: number }[] = [];
  const rejected: { index: number; error: string }[] = [];
  const sourceErrors: string[] = [];
  events.forEach((raw, index) => {
    const n = normalizeEvent(raw, source);
    if ("error" in n) {
      sourceErrors.push(n.error);
      return void rejected.push({ index, error: n.error });
    }
    const seen = n.key ? delivered.get(n.key) : undefined;
    if (seen !== undefined) return void duplicates.push({ index, seq: seen });
    const entry = recordEvent(n.entry, { detect: !n.late, source: { name: source }, deliveryKey: n.key });
    if (!entry) return void rejected.push({ index, error: "logging is stopped" });
    if (n.key) {
      delivered.set(n.key, entry.seq);
      if (delivered.size > DELIVERED_MAX) delivered.delete(delivered.keys().next().value!);
    }
    accepted.push(n.late ? { index, seq: entry.seq, late: true } : { index, seq: entry.seq });
  });
  noteSourceRejections(source, sourceErrors);
  res.status(accepted.length || duplicates.length ? 202 : 400).json({ accepted, duplicates, rejected });
});

// Log sources: each source, its type, status and last event.
app.get("/api/sources", (_req, res) => {
  const entries = readAll();
  const pending = entries.filter((entry) => entry.seq > lastSealedSeq());
  const pendingEvents = pending.length;
  const sealing = sealingHealth();
  res.json({
    sources: listSources(trafficRunning()),
    ingestTokenRequired: Boolean(config.ingestToken),
    health: {
      pendingEvents,
      oldestPendingAt: pending.reduce<string | null>((oldest, entry) => !oldest || entry.ts < oldest ? entry.ts : oldest, null),
      lastReceivedAt: entries.at(-1)?.ts ?? null,
      lastSealAt: state.seals.at(-1)?.sealedAt ?? null,
      sealStatus: sealing.consecutiveSealFailures
        ? (sealing.retryInMs ? "retrying" : "degraded")
        : pendingEvents ? "pending" : "healthy",
      ...sealing,
    },
  });
});
// Adds a source from the dashboard's wizard; it waits for its first event.
app.post("/api/sources", (req, res) => {
  const name = cleanSourceName(String(req.body?.name ?? ""));
  const type = String(req.body?.type ?? "") as SourceType;
  if (!name) return res.status(400).json({ error: "Use letters, digits, dot, dash or underscore (up to 40)." });
  if (!SOURCE_TYPES.includes(type) || type === "simulator") return res.status(400).json({ error: "Unknown source type." });
  res.status(201).json(addSource(name, type));
});

// Risk signals with no alert for their IP (signals of an alert are on the alert).
app.get("/api/signals", (_req, res) => res.json(state.signals ?? []));

app.post("/api/verify", wrap(async (_req, res) => res.json(await checkNow())));
// Result of the latest check, manual or automatic.
// Audit report from a fresh, read-only check: HTML to print, or ?format=json.
app.get(
  "/api/audit-report",
  wrap(async (req, res) => {
    const audit = await buildAudit(await checkNow());
    if (req.query.format === "json") return res.attachment("logseal-audit-report.json").json(audit);
    res.type("html").send(auditHtml(audit));
  }),
);
app.get("/api/verify/latest", (_req, res) => res.json({ report: latestReport(), lastCleanAt: lastCleanCheck(), nextCheckAt: nextCheckAt() }));

app.get(
  "/api/proof/:seq",
  wrap(async (req, res) => {
    const proof = await proofFor(Number(req.params.seq));
    res.json({ proof, check: await checkLineProof(proof) });
  }),
);

// Self-contained proof file for an auditor; check it with `npm run verify-proof <file>`.
app.get(
  "/api/proof/:seq/download",
  wrap(async (req, res) => {
    const proof = await proofFor(Number(req.params.seq));
    res.attachment(`logseal-line-${proof.entry.seq}.proof.json`).json(proof);
  }),
);

app.post("/api/alerts/:id/verify", wrap(async (req, res) => res.json(await verifyAlert(String(req.params.id)))));

// Incident evidence package, captured when the alert was registered.
// Check it with `npm run verify-evidence -- <file>` or on /verify.html.
app.get("/api/alerts/:id/evidence", (req, res) => {
  const pkg = evidence.load(String(req.params.id));
  if (!pkg) return res.status(404).json({ error: "No evidence package for this alert" });
  const ip = String(pkg.alert.indicator.name ?? "alert").split(" ").pop();
  res.attachment(`logseal-evidence-${ip}.json`).json(pkg);
});

// Demo controls change or erase data, so they can be switched off.
const demoOnly = (_req: Request, res: Response, next: NextFunction) =>
  config.demoControls ? next() : res.status(403).json({ error: "Demo controls are disabled (DEMO_CONTROLS=false)." });

app.post("/api/traffic", demoOnly, (req, res) => {
  if (req.body?.on) startTraffic();
  else stopTraffic();
  res.json({ trafficRunning: trafficRunning() });
});

app.post(
  "/api/seal",
  wrap(async (_req, res) => {
    await sealPending(true);
    res.json({ sealedThrough: lastSealedSeq() });
  }),
);

app.post("/api/attack", demoOnly, (_req, res) => {
  void runAttack().catch((err) => console.error("Attack simulation failed:", err));
  res.status(202).json({ started: true });
});

app.post(
  "/api/tamper",
  demoOnly,
  wrap(async (req, res) => {
    const mode = req.body?.mode;
    // The intruder comes back after the lines were sealed: the demo seals any
    // pending lines first, so it does not depend on the 30-second timer.
    if (mode === "hide-tracks") {
      await sealPending(true);
      return res.json(hideTracks());
    }
    if (mode === "forge-records") return res.json(forgeRecords());
    res.status(400).json({ error: "mode must be hide-tracks or forge-records" });
  }),
);

// Demo: the intruder stops the logging agent, so nothing is logged or sealed.
app.post("/api/logging", demoOnly, (req, res) => {
  const on = Boolean(req.body?.on);
  if (!on) stopTraffic();
  setSealingPaused(!on);
  res.json({ loggingStopped: sealingPaused() });
});

app.post("/api/reset", demoOnly, (_req, res) => {
  stopTraffic();
  setSealingPaused(false);
  clear();
  resetStream();
  resetDetector();
  resetMonitor();
  delivered.clear();
  resetSourceCounts();
  res.json({ reset: true });
});

app.get(
  "/api/qr",
  wrap(async (req, res) => {
    const url = String(req.query.url ?? "");
    if (!/^https?:\/\//.test(url)) return res.status(400).end();
    res.type("image/svg+xml").send(await QRCode.toString(url, { type: "svg", margin: 1 }));
  }),
);

app.use((err: Error, _req: Request, res: Response, _next: NextFunction) => {
  console.error(err);
  res.status(500).json({ error: err.message });
});

const server = app.listen(config.port, config.host, async () => {
  console.log(`LogSeal on http://${config.host}:${config.port}`);
  console.log(`Registry ${config.registryUrl} | chain ${config.chainRpc} | BCBCTI ${config.bcbctiUrl}`);
  try {
    await forgetUnknownTars();
    const id = await ensureProfile();
    console.log(`TAR profile: ${id}`);
  } catch (err) {
    const e = err as Error & { cause?: { code?: string; message?: string } };
    const reason = e.cause?.code ?? e.cause?.message ?? e.message;
    console.error(`Cannot reach the Registry at ${config.registryUrl} (${reason}).`);
    console.error("Check that `docker compose ps` shows registry-api running, then restart LogSeal.");
  }
  setInterval(() => void sealIfDue().catch((err) => console.error("Timed seal failed:", err.message)), 5000);
  registerConfiguredSources();
  startIngest();
  startMonitor();
});

server.on("error", (err: NodeJS.ErrnoException) => {
  if (err.code === "EADDRINUSE") {
    console.error(`Port ${config.port} is already in use, probably by LogSeal started in another terminal.`);
    if (process.platform === "win32") {
      console.error(`Find the listener with: Get-NetTCPConnection -LocalPort ${config.port} -State Listen`);
      console.error("Or start this copy on another port in PowerShell: $env:PORT='3001'; npm start");
    } else {
      console.error(`Stop the other server with Ctrl+C, or start this one on another port: PORT=3001 npm start`);
    }
    process.exit(1);
  }
  throw err;
});

/**
 * LogSeal's state names TARs from an earlier run. If the Registry or the chain
 * no longer has them (for example after the Docker stack was recreated),
 * start a new stream instead of failing on every write.
 */
async function forgetUnknownTars(): Promise<void> {
  const exists = async (tarId: string) => {
    try {
      await registry.latest(tarId);
      await onChainVersionCount(tarId);
      return true;
    } catch (err) {
      if ((err as Error).message.includes("failed: 404") || (err as { code?: string }).code === "BAD_DATA") return false;
      throw err;
    }
  };
  if (state.streamTarId && !(await exists(state.streamTarId))) {
    console.warn(`Stream TAR ${state.streamTarId} is not in this Registry or chain. Starting a new log stream.`);
    clear();
    resetStream();
    resetDetector();
  }
  if (state.profileTarId && !(await exists(state.profileTarId))) {
    state.profileTarId = null;
    save();
  }
}
