import { anchorTimes, chainId, onChainChecksum, onChainVersionCount } from "./chain.js";
import { config } from "./config.js";
import { checksumOf, sameChecksum, sha256Hex } from "./hash.js";
import { leafOf, readAll, readFile, type LogEntry, type UnreadableLine } from "./logstore.js";
import { parseTarId, registry } from "./registry.js";
import { leafIndex, state, type SealPayload } from "./state.js";

export type LineStatus = "intact" | "modified" | "deleted" | "inserted" | "reordered";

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
  heartbeat: boolean; // empty batch sealed while nothing was logged
  sealedAt: string | null; // from the verified record
  lines: LineResult[];
  // Lines in this batch's part of the file that are not valid log entries.
  unreadable: UnreadableLine[];
}

export interface VerifyReport {
  streamTarId: string | null;
  checkedAt: string;
  onChainVersions: number;
  batches: BatchResult[];
  unsealedLines: number;
  unreadableLines: UnreadableLine[];
  // Periods with no seal at all: sealing, and so logging, was stopped.
  gaps: SealGap[];
  summary: {
    intact: number;
    tampered: number;
    modified: number;
    deleted: number;
    inserted: number;
    reordered: number;
    unreadable: number;
    gaps: number;
  };
}

export interface SealGap {
  afterVersion: number;
  beforeVersion: number | null; // null: no seal since, up to now
  from: string;
  to: string | null;
  seconds: number;
  clock: "chain" | "sealer"; // chain: block timestamps of the anchors
}

async function mapConcurrent<T, R>(items: T[], limit: number, task: (item: T, index: number) => Promise<R>): Promise<R[]> {
  const results = new Array<R>(items.length);
  let next = 0;
  await Promise.all(Array.from({ length: Math.min(limit, items.length) }, async () => {
    for (;;) {
      const index = next++;
      if (index >= items.length) return;
      results[index] = await task(items[index]!, index);
    }
  }));
  return results;
}

export async function verifyAll(): Promise<VerifyReport> {
  const tarId = state.streamTarId;
  const report: VerifyReport = {
    streamTarId: tarId,
    checkedAt: new Date().toISOString(),
    onChainVersions: 0,
    batches: [],
    unsealedLines: 0,
    unreadableLines: [],
    gaps: [],
    summary: { intact: 0, tampered: 0, modified: 0, deleted: 0, inserted: 0, reordered: 0, unreadable: 0, gaps: 0 },
  };
  const { entries, unreadable } = readFile();
  report.unreadableLines = unreadable;
  report.summary.unreadable = unreadable.length;
  if (!tarId) {
    report.unsealedLines = entries.length;
    return report;
  }

  // Lines are written in sequence order, so a line that appears after a line
  // with a higher sequence number was moved.
  const reordered = new Set<number>();
  let highest = 0;
  for (const e of entries) {
    if (e.seq < highest) reordered.add(e.seq);
    highest = Math.max(highest, e.seq);
  }

  // The contract, not the Registry or our own state, says how many batches exist.
  report.onChainVersions = await onChainVersionCount(tarId);
  const versions = Array.from({ length: report.onChainVersions }, (_, i) => i + 1);
  // Read independent checksums and Registry records concurrently while keeping
  // results in version order for the chain-link checks.
  const chainChecksums = await mapConcurrent(versions, 12, (v) => onChainChecksum(tarId, v));
  report.batches = await mapConcurrent(versions, 12, (v, i) =>
    verifyBatch(tarId, v, entries, i === 0 ? null : chainChecksums[i - 1]!, reordered, unreadable, chainChecksums[i]!),
  );
  const lastSealedSeq = report.batches.reduce((last, batch) => Math.max(last, batch.lastSeq ?? 0), 0);

  report.unsealedLines = entries.filter((e) => e.seq > lastSealedSeq).length;
  report.gaps = await findGaps(tarId, report.batches);
  report.summary.gaps = report.gaps.length;
  for (const b of report.batches) {
    if (b.status === "intact") report.summary.intact++;
    else report.summary.tampered++;
    for (const l of b.lines) {
      if (l.status === "modified") report.summary.modified++;
      if (l.status === "deleted") report.summary.deleted++;
      if (l.status === "inserted") report.summary.inserted++;
      if (l.status === "reordered") report.summary.reordered++;
    }
  }
  report.summary.tampered += report.gaps.length;
  return report;
}

async function verifyBatch(
  tarId: string,
  version: number,
  entries: LogEntry[],
  previousChainChecksum: string | null,
  reordered: Set<number>,
  unreadableAll: UnreadableLine[],
  chainChecksum: string,
): Promise<BatchResult> {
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
    const unreadable = known ? unreadableIn(unreadableAll, known.firstSeq, known.lastSeq) : [];
    return {
      version,
      firstSeq: known?.firstSeq ?? null,
      lastSeq: known?.lastSeq ?? null,
      chainChecksum,
      registryChecksum,
      registryMatchesChain,
      chainLinkOk: false,
      status: "record-altered",
      heartbeat: false,
      sealedAt: null,
      lines: [],
      unreadable,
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
  const inRange = payload.heartbeat
    ? []
    : entries.filter((e) => e.seq >= payload!.firstSeq && e.seq <= payload!.lastSeq);
  const seqs = payload.seqs ?? payload.leaves.map((_, i) => payload!.firstSeq + i);
  const seen = new Set<number>();
  payload.leaves.forEach((sealedLeaf, i) => {
    const seq = seqs[i];
    const matches = inRange.filter((e) => e.seq === seq);
    if (matches.length === 0) {
      lines.push({ seq, status: "deleted", sealedLeaf });
      return;
    }
    seen.add(seq);
    const currentLeaf = leafOf(matches[0]);
    const status: LineStatus =
      currentLeaf !== sealedLeaf ? "modified" : reordered.has(seq) ? "reordered" : "intact";
    lines.push({ seq, status, sealedLeaf, currentLeaf });
    // Duplicated sequence numbers are extra lines nobody sealed.
    for (const extra of matches.slice(1)) lines.push({ seq: extra.seq, status: "inserted", currentLeaf: leafOf(extra) });
  });
  // Lines inside the batch's range whose sequence number it never sealed.
  for (const e of inRange) if (!seqs.includes(e.seq)) lines.push({ seq: e.seq, status: "inserted", currentLeaf: leafOf(e) });

  const unreadable = payload.heartbeat ? [] : unreadableIn(unreadableAll, payload.firstSeq, payload.lastSeq);
  const clean = lines.every((l) => l.status === "intact") && unreadable.length === 0;
  return {
    version,
    firstSeq: payload.firstSeq,
    lastSeq: payload.lastSeq,
    chainChecksum,
    registryChecksum,
    registryMatchesChain,
    chainLinkOk,
    status: !registryMatchesChain ? "record-altered" : clean && chainLinkOk ? "intact" : "tampered",
    heartbeat: payload.heartbeat === true,
    sealedAt: payload.sealedAt ?? null,
    lines,
    unreadable,
  };
}

/**
 * The sealer anchors something at least every seal interval: lines, or an
 * empty heartbeat. Two anchors further apart than 2 x interval + grace mean
 * sealing stopped in between. Between anchors the chain's block timestamps
 * are used, so batches added later with invented times cannot fill a gap.
 */
async function findGaps(tarId: string, batches: BatchResult[]): Promise<SealGap[]> {
  if (config.sealIntervalMs <= 0 || batches.length === 0) return [];
  const limit = 2 * config.sealIntervalMs + config.gapGraceMs;
  const gaps: SealGap[] = [];
  // One clock for all anchors: the chain's, unless it is missing any of them.
  const fromChain = await anchorTimes(tarId);
  const chainTimes = fromChain && batches.every((b) => fromChain.has(b.version)) ? fromChain : null;
  const timeOf = (b: BatchResult) => (chainTimes ? chainTimes.get(b.version)! : b.sealedAt ? Date.parse(b.sealedAt) : null);
  for (let i = 1; i < batches.length; i++) {
    const a = timeOf(batches[i - 1]);
    const b = timeOf(batches[i]);
    if (a === null || b === null || b - a <= limit) continue;
    gaps.push({
      afterVersion: batches[i - 1].version,
      beforeVersion: batches[i].version,
      from: new Date(a).toISOString(),
      to: new Date(b).toISOString(),
      seconds: Math.round((b - a) / 1000),
      clock: chainTimes ? "chain" : "sealer",
    });
  }
  // Still stopped: compare the last verified seal time with now on this machine.
  const last = batches.at(-1)!;
  if (last.sealedAt && Date.now() - Date.parse(last.sealedAt) > limit) {
    gaps.push({
      afterVersion: last.version,
      beforeVersion: null,
      from: last.sealedAt,
      to: null,
      seconds: Math.round((Date.now() - Date.parse(last.sealedAt)) / 1000),
      clock: "sealer",
    });
  }
  return gaps;
}

/** Damaged lines that sit where this batch's lines are in the file. */
function unreadableIn(all: UnreadableLine[], firstSeq: number, lastSeq: number): UnreadableLine[] {
  return all.filter((u) => (u.afterSeq ?? 0) >= firstSeq - 1 && (u.afterSeq ?? 0) < lastSeq);
}

/**
 * A self-contained proof that one log line was sealed: the line, the exact
 * batch record the Registry anchored, and the TAR it belongs to. Anyone can
 * check it with access to the chain alone (see checkLineProof).
 */
export interface LineProof {
  format: "logseal-line-proof/v1";
  tarId: string;
  version: number;
  entry: LogEntry;
  // The batch record exactly as stored and hashed by the Registry.
  batchRecord: string;
}

export async function proofFor(seq: number): Promise<LineProof> {
  const tarId = state.streamTarId;
  if (!tarId) throw new Error("Nothing sealed yet");
  const entry = readAll().find((e) => e.seq === seq);
  if (!entry) throw new Error(`Line ${seq} is not in the log file. If it was sealed, verification reports it as deleted.`);
  const seal = state.seals.find((s) => seq >= s.firstSeq && seq <= s.lastSeq);
  if (!seal) throw new Error(`Line ${seq} is not sealed yet`);
  const batchRecord = await registry.rawVersion(tarId, seal.version);
  return { format: "logseal-line-proof/v1", tarId, version: seal.version, entry, batchRecord };
}

/** Checks a line proof against the chain only. No Registry or LogSeal server needed. */
export async function checkLineProof(proof: LineProof) {
  const payload = JSON.parse(proof.batchRecord) as SealPayload;
  const leaf = leafOf(proof.entry);
  const index = leafIndex(payload, proof.entry.seq);
  const sealedLeaf = index >= 0 ? payload.leaves[index] : null;
  const batchChecksum = "0x" + sha256Hex(proof.batchRecord);
  const chainChecksum = await onChainChecksum(proof.tarId, proof.version);
  const actualChainId = await chainId();
  const expectedChainId = parseTarId(proof.tarId).chainId;
  return {
    seq: proof.entry.seq,
    tarId: proof.tarId,
    version: proof.version,
    leaf,
    sealedLeaf,
    lineMatches: sealedLeaf === leaf,
    batchChecksum,
    chainChecksum,
    batchMatchesChain: sameChecksum(batchChecksum, chainChecksum),
    rightNetwork: actualChainId === expectedChainId,
    actualChainId,
    expectedChainId,
    // Other lines of the batch appear only as salted fingerprints.
    otherLinesDisclosed: 0,
  };
}
