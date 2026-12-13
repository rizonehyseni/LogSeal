import { config } from "./config.js";
import { leafOf, readAll } from "./logstore.js";
import { registry } from "./registry.js";
import { save, state, type SealPayload, type SealRecord } from "./state.js";

// TAR Profile for sealed log batches: a JSON-LD context that tells readers how
// to interpret LogSeal records. Registered once; every batch points to it in @context.
const PROFILE = {
  "@context": {
    "@version": 1.1,
    xsd: "http://www.w3.org/2001/XMLSchema#",
    logseal: "https://logseal.example/ns#",
    SealedLogBatch: "logseal:SealedLogBatch",
    stream: { "@id": "logseal:stream", "@type": "xsd:string" },
    batch: { "@id": "logseal:batch", "@type": "xsd:integer" },
    firstSeq: { "@id": "logseal:firstSeq", "@type": "xsd:integer" },
    lastSeq: { "@id": "logseal:lastSeq", "@type": "xsd:integer" },
    count: { "@id": "logseal:count", "@type": "xsd:integer" },
    leafAlgorithm: { "@id": "logseal:leafAlgorithm", "@type": "xsd:string" },
    seqs: { "@id": "logseal:seqs", "@container": "@list" },
    leaves: { "@id": "logseal:leaves", "@container": "@list" },
    previousChecksum: { "@id": "logseal:previousChecksum", "@type": "xsd:string" },
    sealedAt: { "@id": "logseal:sealedAt", "@type": "xsd:dateTime" },
    heartbeat: { "@id": "logseal:heartbeat", "@type": "xsd:boolean" },
  },
  "@id": "https://logseal.example/profiles/sealed-log-batch/v1",
};

const startedAt = Date.now();
let consecutiveSealFailures = 0;
let nextSealRetryAt = 0;
let lastSealError: string | null = null;
let lastSealFailureAt: string | null = null;

export function sealingHealth() {
  return {
    lastSealError,
    lastSealFailureAt,
    nextSealRetryAt: nextSealRetryAt ? new Date(nextSealRetryAt).toISOString() : null,
    retryInMs: Math.max(0, nextSealRetryAt - Date.now()),
    consecutiveSealFailures,
  };
}

function noteSealSuccess(): void {
  consecutiveSealFailures = 0;
  nextSealRetryAt = 0;
  lastSealError = null;
  lastSealFailureAt = null;
}

function noteSealFailure(err: unknown): void {
  consecutiveSealFailures += 1;
  const base = Math.min(60_000, 1_000 * 2 ** Math.min(consecutiveSealFailures - 1, 6));
  nextSealRetryAt = Date.now() + Math.floor(base * (0.75 + Math.random() * 0.25));
  lastSealFailureAt = new Date().toISOString();
  lastSealError = err instanceof Error ? err.message.slice(0, 240) : String(err).slice(0, 240);
  console.error(`Sealing failed; retry scheduled in ${nextSealRetryAt - Date.now()} ms: ${lastSealError}`);
}

function trackedSeal<T extends SealRecord | null>(operation: Promise<T>): Promise<T> {
  return operation.then(
    (record) => {
      if (record) noteSealSuccess();
      return record;
    },
    (err) => {
      noteSealFailure(err);
      throw err;
    },
  );
}

export async function ensureProfile(): Promise<string> {
  if (state.profileTarId) return state.profileTarId;
  const tar = await registry.create(PROFILE);
  state.profileTarId = tar.id;
  save();
  return tar.id;
}

export function lastSealedSeq(): number {
  return state.seals.at(-1)?.lastSeq ?? 0;
}

// Demo switch: an intruder who stops the logging agent stops sealing too.
let paused = false;
export const sealingPaused = () => paused;
export function setSealingPaused(value: boolean): void {
  paused = value;
}

/**
 * Called every few seconds by the server. Seals a partial batch once its
 * oldest line has waited a seal interval. With nothing to seal, it seals an
 * empty heartbeat batch once a seal interval has passed since the last seal,
 * so a stop in sealing shows as a gap in the anchor times on the chain.
 */
export async function sealIfDue(now = Date.now()): Promise<void> {
  if (config.sealIntervalMs <= 0 || paused) return;
  if (nextSealRetryAt > now) return;
  const unsealed = readAll().filter((e) => e.seq > lastSealedSeq());
  const oldest = unsealed
    .reduce<number | null>((min, e) => {
      const t = Date.parse(e.ts);
      return min === null || t < min ? t : min;
    }, null);
  if (oldest !== null && now - oldest >= config.sealIntervalMs) {
    await sealPending(true);
    return;
  }
  const lastSealAt = state.seals.at(-1)?.sealedAt;
  const lastSealTime = lastSealAt ? Date.parse(lastSealAt) : startedAt;
  if (unsealed.length || now - lastSealTime < config.sealIntervalMs) return;
  if (sealing) {
    await sealing;
    return sealIfDue(now);
  }
  sealing = trackedSeal(sealBatch([], true)).finally(() => { sealing = null; });
  await sealing;
}

let sealing: Promise<SealRecord | null> | null = null;

/**
 * Seals every complete batch of unsealed lines. With `force`, also seals a
 * partial batch (used before sending an alert, so its evidence is on-chain).
 */
export function sealPending(force = false): Promise<SealRecord | null> {
  if (!force && nextSealRetryAt > Date.now()) return Promise.resolve(null);
  // One sealing run at a time; callers share the run in progress.
  if (sealing) return sealing.then(() => sealPending(force));
  sealing = trackedSeal(run(force)).finally(() => {
    sealing = null;
  });
  return sealing;
}

async function run(force: boolean): Promise<SealRecord | null> {
  let last: SealRecord | null = null;
  for (;;) {
    const unsealed = readAll().filter((e) => e.seq > lastSealedSeq()).sort((a, b) => a.seq - b.seq);
    if (unsealed.length === 0) return last;
    if (unsealed.length < config.batchSize && !force) return last;
    last = await sealBatch(unsealed.slice(0, config.batchSize));
  }
}

async function sealBatch(entries: ReturnType<typeof readAll>, heartbeat = false): Promise<SealRecord> {
  const profileTarId = await ensureProfile();
  const previous = state.seals.at(-1) ?? null;
  const isHeartbeat = heartbeat || entries.length === 0;
  const payload: SealPayload = {
    "@context": profileTarId,
    "@type": "SealedLogBatch",
    stream: config.streamName,
    batch: (previous?.version ?? 0) + 1,
    // A heartbeat covers no lines; it repeats the last sealed sequence number
    // and the verifier skips its range.
    firstSeq: isHeartbeat ? lastSealedSeq() : entries[0].seq,
    lastSeq: isHeartbeat ? lastSealedSeq() : entries.at(-1)!.seq,
    count: entries.length,
    leafAlgorithm: "sha256-jcs",
    // Sequence numbers are stored, not assumed consecutive: a line lost before
    // sealing must not shift the fingerprints of the lines after it.
    seqs: entries.map((e) => e.seq),
    leaves: entries.map(leafOf),
    // Hash chain: each batch names the checksum of the one before it.
    previousChecksum: previous ? previous.checksum.toLowerCase() : null,
    sealedAt: new Date().toISOString(),
    ...(isHeartbeat ? { heartbeat: true as const } : {}),
  };

  // One TAR per log stream; each batch is a new version of it.
  const tar = state.streamTarId
    ? await registry.update(state.streamTarId, payload)
    : await registry.create(payload);
  state.streamTarId = tar.id;

  const record: SealRecord = {
    version: tar.version,
    firstSeq: payload.firstSeq,
    lastSeq: payload.lastSeq,
    count: payload.count,
    ...(isHeartbeat ? { heartbeat: true } : {}),
    checksum: tar.checksum,
    sealedAt: payload.sealedAt,
    payload,
  };
  state.seals.push(record);
  save();
  return record;
}
