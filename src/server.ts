import express, { type NextFunction, type Request, type Response } from "express";
import path from "node:path";
import QRCode from "qrcode";
import { resetDetector, verifyAlert } from "./alerts.js";
import * as bcbcti from "./bcbcti.js";
import { chainId, explorerAddressUrl } from "./chain.js";
import { config } from "./config.js";
import { clear, leafOf, readAll } from "./logstore.js";
import { registry } from "./registry.js";
import { ensureProfile, lastSealedSeq, sealPending } from "./sealer.js";
import { forgeRecords, hideTracks, runAttack, startTraffic, stopTraffic, trafficRunning } from "./simulate.js";
import { resetStream, state } from "./state.js";
import { proofFor, verifyAll } from "./verifier.js";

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
    });
  }),
);

app.get("/api/logs", (_req, res) => {
  const sealedThrough = lastSealedSeq();
  res.json(
    readAll()
      .sort((a, b) => a.seq - b.seq)
      .map((e) => ({
        ...e,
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

app.post("/api/verify", wrap(async (_req, res) => res.json(await verifyAll())));

app.get("/api/proof/:seq", wrap(async (req, res) => res.json(await proofFor(Number(req.params.seq)))));

app.post("/api/alerts/:id/verify", wrap(async (req, res) => res.json(await verifyAlert(String(req.params.id)))));

app.post("/api/traffic", (req, res) => {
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

app.post("/api/attack", (_req, res) => {
  void runAttack().catch((err) => console.error("Attack simulation failed:", err));
  res.status(202).json({ started: true });
});

app.post("/api/tamper", (req, res) => {
  const mode = req.body?.mode;
  if (mode === "hide-tracks") return res.json(hideTracks());
  if (mode === "forge-records") return res.json(forgeRecords());
  res.status(400).json({ error: "mode must be hide-tracks or forge-records" });
});

app.post("/api/reset", (_req, res) => {
  stopTraffic();
  clear();
  resetStream();
  resetDetector();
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

app.listen(config.port, async () => {
  console.log(`LogSeal on http://localhost:${config.port}`);
  console.log(`Registry ${config.registryUrl} | chain ${config.chainRpc} | BCBCTI ${config.bcbctiUrl}`);
  try {
    const id = await ensureProfile();
    console.log(`TAR profile: ${id}`);
  } catch (err) {
    console.error(`Registry not reachable yet (${(err as Error).message}). Start the Docker stack, then reload.`);
  }
});
