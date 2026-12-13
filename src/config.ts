import os from "node:os";
import path from "node:path";

const env = process.env;

export const config = {
  port: Number(env.PORT ?? 3000),
  // Only this machine can reach the dashboard unless HOST is set (e.g. 0.0.0.0).
  host: env.HOST ?? "127.0.0.1",
  // Attack, tamper and reset buttons. Set DEMO_CONTROLS=false to remove them.
  demoControls: (env.DEMO_CONTROLS ?? "true") !== "false",
  // Compellio Registry API (DCAP.Web). The BCBCTI compose file exposes it on 6060.
  registryUrl: (env.REGISTRY_URL ?? "http://127.0.0.1:6060").replace(/\/$/, ""),
  // JSON-RPC endpoint of the chain the Registry writes to. Used to read checksums
  // straight from each TAR's smart contract, without trusting the Registry.
  chainRpc: env.CHAIN_RPC ?? "http://127.0.0.1:8545",
  // Block explorer base URL, used for links in the dashboard (Otterscan locally).
  explorerUrl: (env.EXPLORER_URL ?? "http://127.0.0.1:5100").replace(/\/$/, ""),
  // BCBCTI TAXII 2.1 server.
  bcbctiUrl: (env.BCBCTI_URL ?? "http://127.0.0.1:8080/api").replace(/\/$/, ""),
  bcbctiCollection: env.BCBCTI_COLLECTION ?? "default",
  bcbctiEnabled: (env.BCBCTI_ENABLED ?? "true") !== "false",
  // A batch is sealed when it has this many lines...
  batchSize: Number(env.BATCH_SIZE ?? 8),
  // ...or when its oldest line has waited this long, so new lines are never
  // unprotected for more than this. 0 turns the timer off.
  sealIntervalMs: Number(env.SEAL_INTERVAL_SECONDS ?? 30) * 1000,
  // The sealer also seals an empty heartbeat batch when no lines arrived for a
  // seal interval. A longer gap between two anchors on the chain than
  // 2 x interval + this grace means sealing (and so logging) was stopped.
  gapGraceMs: Number(env.GAP_GRACE_SECONDS ?? 15) * 1000,
  // The server re-checks the stream against the chain this often. 0 turns it off.
  verifyIntervalMs: Number(env.VERIFY_INTERVAL_SECONDS ?? 15) * 1000,
  // Token for POST /api/ingest (events from a SIEM or log pipeline). Unset: the
  // endpoint works only while LogSeal listens on this machine alone.
  ingestToken: env.INGEST_TOKEN || null,
  // Integrity findings and threat alerts are POSTed here as JSON (Slack or
  // Teams incoming webhook, SIEM HTTP collector). Unset: no webhook.
  webhookUrl: env.ALERT_WEBHOOK_URL || null,
  // Shared indicators expire after this many days (STIX valid_until), so
  // partners stop acting on an old IP.
  indicatorValidDays: Number(env.INDICATOR_VALID_DAYS ?? 30),
  // Working hours for the off-hours login signal, local time of the server,
  // e.g. "6-22". A successful login outside them is a risk signal.
  workHours: (env.WORK_HOURS ?? "6-22").split("-").map(Number) as [number, number],
  // Brute-force rule: this many failed logins from one IP within the window.
  bruteForceThreshold: Number(env.BRUTE_FORCE_THRESHOLD ?? 5),
  bruteForceWindowMs: Number(env.BRUTE_FORCE_WINDOW_SECONDS ?? 60) * 1000,
  dataDir: path.resolve(env.DATA_DIR ?? "data"),
  // Name of the sealed log stream, written into every batch. Real SSH logs are
  // named after this machine; the simulator alone is "demo/auth.log".
  streamName: env.STREAM_NAME ?? (env.LOG_SOURCE ? `${os.hostname()}/ssh` : "demo/auth.log"),
  // Real SSH logins: a log file sshd writes to (e.g. /var/log/auth.log), or
  // "journald" for the systemd journal. Unset: simulated events only.
  logSource: env.LOG_SOURCE || null,
  // Registry data folder, used only by the "Rewrite stored records" attack demo.
  registryDataDir: env.REGISTRY_DATA_DIR ?? path.resolve("data", "registry"),
};

export const paths = {
  logFile: path.join(config.dataDir, "logs", "auth.log"),
  stateFile: path.join(config.dataDir, "state.json"),
};
