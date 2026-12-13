import fs from "node:fs";
import path from "node:path";
import { paths } from "./config.js";

export interface SealRecord {
  version: number; // TAR version (1-based, as in the Registry API)
  firstSeq: number;
  lastSeq: number;
  count: number;
  heartbeat?: boolean;
  checksum: string; // as returned by the Registry
  sealedAt: string;
  payload: SealPayload; // local copy, kept only for display; verification reads the Registry and the chain
}

export interface SealPayload {
  "@context": string;
  "@type": "SealedLogBatch";
  stream: string;
  batch: number;
  firstSeq: number;
  lastSeq: number;
  count: number;
  leafAlgorithm: "sha256-jcs";
  seqs: number[]; // sequence number of each sealed line, in the order of leaves
  leaves: string[];
  previousChecksum: string | null;
  sealedAt: string;
  heartbeat?: boolean; // empty batch: sealing was running, nothing was logged
}

/** Position of a line's fingerprint in a sealed batch, or -1 if the batch did not seal it. */
export function leafIndex(payload: Pick<SealPayload, "seqs" | "firstSeq" | "leaves">, seq: number): number {
  if (Array.isArray(payload.seqs)) return payload.seqs.indexOf(seq);
  const i = seq - payload.firstSeq; // batches sealed before seqs were recorded
  return i >= 0 && i < payload.leaves.length ? i : -1;
}

export interface EvidenceLine {
  seq: number;
  version: number;
  leaf: string;
}

// A risk signal from the correlation rules: always tied to one sealed log line.
export interface RiskSignal {
  kind: "login-after-brute-force" | "privileged-after-login" | "off-hours-login";
  seq: number;
  at: string;
  ip: string;
  user?: string;
  text: string;
}

export interface AlertRecord {
  id: string; // STIX indicator id
  ip: string;
  createdAt: string;
  indicator: Record<string, unknown>;
  evidence: EvidenceLine[];
  status: "pending" | "registered" | "failed" | "disabled";
  statusId?: string;
  tarId?: string;
  tarVersion?: number;
  evidencePackage?: boolean; // captured to data/evidence/<id>.json
  severity?: "high" | "critical"; // critical once the brute force succeeded
  signals?: RiskSignal[];
  error?: string;
}

export interface AppState {
  profileTarId: string | null;
  streamTarId: string | null;
  nextSeq: number;
  seals: SealRecord[];
  alerts: AlertRecord[];
  signals?: RiskSignal[]; // signals with no alert for their IP (e.g. an off-hours login)
  sources?: import("./sources.js").SourceRecord[]; // log sources and when each last sent an event
}

const empty = (): AppState => ({ profileTarId: null, streamTarId: null, nextSeq: 1, seals: [], alerts: [] });

export let state: AppState = load();

function load(): AppState {
  let text: string;
  try {
    text = fs.readFileSync(paths.stateFile, "utf8");
  } catch (err) {
    if ((err as NodeJS.ErrnoException).code === "ENOENT") return empty();
    throw new Error(`Cannot read LogSeal state at ${paths.stateFile}; refusing to start with empty state.`, { cause: err });
  }

  let parsed: unknown;
  try {
    parsed = JSON.parse(text);
  } catch (err) {
    throw new Error(`LogSeal state at ${paths.stateFile} is not valid JSON; preserve the file and restore it from backup.`, { cause: err });
  }
  if (!parsed || typeof parsed !== "object" || Array.isArray(parsed)) {
    throw new Error(`LogSeal state at ${paths.stateFile} is not a state object; refusing to replace it.`);
  }

  const loaded = { ...empty(), ...(parsed as Partial<AppState>) };
  if (!Number.isSafeInteger(loaded.nextSeq) || loaded.nextSeq < 1 || !Array.isArray(loaded.seals) || !Array.isArray(loaded.alerts)) {
    throw new Error(`LogSeal state at ${paths.stateFile} has invalid sequence, seals, or alerts; refusing to start with empty state.`);
  }
  if ((loaded.profileTarId !== null && typeof loaded.profileTarId !== "string") ||
      (loaded.streamTarId !== null && typeof loaded.streamTarId !== "string") ||
      (loaded.sources !== undefined && !Array.isArray(loaded.sources)) ||
      (loaded.signals !== undefined && !Array.isArray(loaded.signals))) {
    throw new Error(`LogSeal state at ${paths.stateFile} has invalid fields; refusing to start with empty state.`);
  }
  return loaded;
}

export function save(): void {
  fs.mkdirSync(path.dirname(paths.stateFile), { recursive: true });
  const tmp = `${paths.stateFile}.tmp-${process.pid}`;
  let fd: number | undefined;
  try {
    fd = fs.openSync(tmp, "w");
    fs.writeFileSync(fd, JSON.stringify(state, null, 2));
    fs.fsyncSync(fd);
    fs.closeSync(fd);
    fd = undefined;
    fs.renameSync(tmp, paths.stateFile);
  } catch (err) {
    if (fd !== undefined) fs.closeSync(fd);
    fs.rmSync(tmp, { force: true });
    throw err;
  }
}

/** Starts a new stream: keeps the profile TAR, forgets logs, seals and alerts. */
export function resetStream(): void {
  state = { ...empty(), profileTarId: state.profileTarId, sources: state.sources }; // sources are setup, not log data
  save();
}
