import { onChainChecksum, onChainVersionCount } from "./chain.js";
import { checksumOf, sameChecksum, sha256Hex } from "./hash.js";
import { leafOf, readAll, type LogEntry } from "./logstore.js";
import { registry } from "./registry.js";
import { state, type SealPayload } from "./state.js";

export type LineStatus = "intact" | "modified" | "deleted" | "inserted";

export interface LineResult {
  seq: number;
  status: LineStatus;
  sealedLeaf?: string;
  currentLeaf?: string;
}

export interface BatchResult {
  version: number;
  firstSeq: number | null;
  lastSeq: number | null;
  chainChecksum: string;
  registryChecksum: string | null;
  // The Registry's stored copy of the batch hashes to the on-chain checksum.
  registryMatchesChain: boolean;
  // previousChecksum in this batch equals the on-chain checksum of the batch before.
  chainLinkOk: boolean;
  status: "intact" | "tampered" | "record-altered";
  lines: LineResult[];
}

export interface VerifyReport {
  streamTarId: string | null;
  checkedAt: string;
  onChainVersions: number;
  batches: BatchResult[];
  unsealedLines: number;
  summary: { intact: number; tampered: number; modified: number; deleted: number; inserted: number };
}

export async function verifyAll(): Promise<VerifyReport> {
  const tarId = state.streamTarId;
  const report: VerifyReport = {
    streamTarId: tarId,
    checkedAt: new Date().toISOString(),
    onChainVersions: 0,
    batches: [],
    unsealedLines: 0,
    summary: { intact: 0, tampered: 0, modified: 0, deleted: 0, inserted: 0 },
  };
  const entries = readAll();
  if (!tarId) {
    report.unsealedLines = entries.length;
    return report;
  }

  // The contract, not the Registry or our own state, says how many batches exist.
  report.onChainVersions = await onChainVersionCount(tarId);
  let previousChainChecksum: string | null = null;
  let lastSealedSeq = 0;

  for (let v = 1; v <= report.onChainVersions; v++) {
    const result = await verifyBatch(tarId, v, entries, previousChainChecksum);
    report.batches.push(result);
    previousChainChecksum = result.chainChecksum;
    if (result.lastSeq) lastSealedSeq = Math.max(lastSealedSeq, result.lastSeq);
  }

  report.unsealedLines = entries.filter((e) => e.seq > lastSealedSeq).length;
  for (const b of report.batches) {
    if (b.status === "intact") report.summary.intact++;
    else report.summary.tampered++;
    for (const l of b.lines) {
      if (l.status === "modified") report.summary.modified++;
      if (l.status === "deleted") report.summary.deleted++;
      if (l.status === "inserted") report.summary.inserted++;
    }
  }
  return report;
}

async function verifyBatch(
  tarId: string,
  version: number,
  entries: LogEntry[],
  previousChainChecksum: string | null,
): Promise<BatchResult> {
  const chainChecksum = await onChainChecksum(tarId, version);

  // 1. Is the Registry's stored record the one that was anchored?
  let payload: SealPayload | null = null;
  let registryChecksum: string | null = null;
  try {
    const raw = await registry.rawVersion(tarId, version);
    registryChecksum = "0x" + sha256Hex(raw);
    payload = JSON.parse(raw) as SealPayload;
  } catch {
    registryChecksum = null;
  }
  const registryMatchesChain = registryChecksum !== null && sameChecksum(registryChecksum, chainChecksum);

  // If the Registry copy was altered, a backup copy is only usable if it, too,
  // hashes to the on-chain checksum. Nothing is trusted without the chain.
  if (!registryMatchesChain) {
    const local = state.seals.find((s) => s.version === version)?.payload ?? null;
    payload = local && sameChecksum(checksumOf(local), chainChecksum) ? local : null;
  }

  if (!payload) {
    // No trustworthy copy is left. The line range is taken from LogSeal's own
    // records for display only; the result is "record-altered" either way.
    const known = state.seals.find((s) => s.version === version);
    return {
      version,
      firstSeq: known?.firstSeq ?? null,
      lastSeq: known?.lastSeq ?? null,
      chainChecksum,
      registryChecksum,
      registryMatchesChain,
      chainLinkOk: false,
      status: "record-altered",
      lines: [],
    };
  }

  const chainLinkOk =
    version === 1
      ? payload.previousChecksum === null
      : previousChainChecksum !== null &&
        payload.previousChecksum !== null &&
        sameChecksum(payload.previousChecksum, previousChainChecksum);

  // 2. Does every log line on disk match its sealed fingerprint?
  const lines: LineResult[] = [];
  const inRange = entries.filter((e) => e.seq >= payload!.firstSeq && e.seq <= payload!.lastSeq);
  const seen = new Set<number>();
  payload.leaves.forEach((sealedLeaf, i) => {
    const seq = payload!.firstSeq + i;
    const matches = inRange.filter((e) => e.seq === seq);
    if (matches.length === 0) {
      lines.push({ seq, status: "deleted", sealedLeaf });
      return;
    }
    seen.add(seq);
    const currentLeaf = leafOf(matches[0]);
    lines.push({ seq, status: currentLeaf === sealedLeaf ? "intact" : "modified", sealedLeaf, currentLeaf });
    // Duplicated sequence numbers are extra lines nobody sealed.
    for (const extra of matches.slice(1)) lines.push({ seq: extra.seq, status: "inserted", currentLeaf: leafOf(extra) });
  });

  const clean = lines.every((l) => l.status === "intact");
  return {
    version,
    firstSeq: payload.firstSeq,
    lastSeq: payload.lastSeq,
    chainChecksum,
    registryChecksum,
    registryMatchesChain,
    chainLinkOk,
    status: !registryMatchesChain ? "record-altered" : clean && chainLinkOk ? "intact" : "tampered",
    lines,
  };
}

/**
 * Proof for one log line, for an auditor: the line itself, the sealed batch it
 * belongs to, and the on-chain checksum that batch must hash to. Other lines
 * of the batch are only present as salted fingerprints.
 */
export async function proofFor(seq: number) {
  const tarId = state.streamTarId;
  if (!tarId) throw new Error("Nothing sealed yet");
  const entry = readAll().find((e) => e.seq === seq);
  if (!entry) throw new Error(`Line ${seq} not found`);
  const seal = state.seals.find((s) => seq >= s.firstSeq && seq <= s.lastSeq);
  if (!seal) throw new Error(`Line ${seq} is not sealed yet`);

  const raw = await registry.rawVersion(tarId, seal.version);
  const payload = JSON.parse(raw) as SealPayload;
  const batchChecksum = "0x" + sha256Hex(raw);
  const chainChecksum = await onChainChecksum(tarId, seal.version);
  const leaf = leafOf(entry);
  const index = seq - payload.firstSeq;
  return {
    entry,
    tarId,
    version: seal.version,
    leaf,
    sealedLeaf: payload.leaves[index],
    lineMatches: payload.leaves[index] === leaf,
    batchChecksum,
    chainChecksum,
    batchMatchesChain: sameChecksum(batchChecksum, chainChecksum),
    otherLinesDisclosed: 0,
  };
}
