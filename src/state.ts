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
  heartbeat?: boolean;
  leafAlgorithm: "sha256-jcs";
  seqs: number[]; // sequence number of each sealed line, in the order of leaves
  leaves: string[];
  previousChecksum: string | null;
  sealedAt: string;
  heartbeat?: true; // empty batch: sealing was running, nothing was logged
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
  error?: string;
}

export interface AppState {
  profileTarId: string | null;
  streamTarId: string | null;
  nextSeq: number;
  seals: SealRecord[];
  alerts: AlertRecord[];
}

const empty = (): AppState => ({ profileTarId: null, streamTarId: null, nextSeq: 1, seals: [], alerts: [] });

export let state: AppState = load();

function load(): AppState {
  try {
    return { ...empty(), ...JSON.parse(fs.readFileSync(paths.stateFile, "utf8")) };
  } catch {
    return empty();
  }
}

export function save(): void {
  fs.mkdirSync(path.dirname(paths.stateFile), { recursive: true });
  const tmp = paths.stateFile + ".tmp";
  fs.writeFileSync(tmp, JSON.stringify(state, null, 2));
  fs.renameSync(tmp, paths.stateFile);
}

/** Starts a new stream: keeps the profile TAR, forgets logs, seals and alerts. */
export function resetStream(): void {
  state = { ...empty(), profileTarId: state.profileTarId };
  save();
}
