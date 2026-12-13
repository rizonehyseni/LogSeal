import { config } from "./config.js";
import { notify } from "./notify.js";
import { state } from "./state.js";
import { verifyAll, type VerifyReport } from "./verifier.js";

// Continuous monitoring: the server re-checks the whole stream against the
// chain on a timer, so tampering is found without anyone pressing Verify.

export interface Issue {
  key: string; // stable across checks, to notify each issue once
  text: string;
}

let latest: VerifyReport | null = null;
let running: Promise<VerifyReport> | null = null;
let generation = 0; // bumped on reset, so a check started before it is dropped
let known = new Set<string>();
let lastClean: string | null = null; // last check that found nothing wrong

export const latestReport = () => latest;
export const lastCleanCheck = () => lastClean;
let lastTick: number | null = null; // when the automatic check's timer last fired
/** When the next automatic check runs, or null when automatic checks are off. */
export const nextCheckAt = () => (config.verifyIntervalMs && lastTick ? new Date(lastTick + config.verifyIntervalMs).toISOString() : null);

/** Everything wrong in a report, one entry per issue. */
export function issuesOf(r: VerifyReport): Issue[] {
  const out: Issue[] = [];
  for (const b of r.batches) {
    if (b.status === "record-altered") {
      out.push({ key: `v${b.version}:record`, text: `Stored record of batch v${b.version} rewritten` });
      continue;
    }
    for (const l of b.lines) {
      if (l.status !== "intact") out.push({ key: `v${b.version}:${l.seq}:${l.status}`, text: `Line ${l.seq} ${l.status} (batch v${b.version})` });
    }
    for (const u of b.unreadable) out.push({ key: `v${b.version}:pos${u.position}:unreadable`, text: `Damaged line at file line ${u.position} (batch v${b.version})` });
    if (!b.chainLinkOk) out.push({ key: `v${b.version}:link`, text: `Chain link broken at batch v${b.version}` });
  }
  for (const g of r.gaps) out.push({ key: `gap:${g.afterVersion}`, text: `No seal for ${g.seconds} s after batch v${g.afterVersion}: logging may have been stopped` });
  return out;
}

async function run(): Promise<VerifyReport> {
  const gen = generation;
  const report = await verifyAll();
  if (gen !== generation) return report; // stream was reset meanwhile
  latest = report;
  const issues = issuesOf(report);
  if (!issues.length && report.batches.length) lastClean = report.checkedAt;
  const fresh = issues.filter((i) => !known.has(i.key));
  known = new Set(issues.map((i) => i.key));
  if (fresh.length) {
    await notify({
      type: "integrity.violation",
      text: `LogSeal: ${fresh.length} new integrity finding${fresh.length === 1 ? "" : "s"} on ${config.streamName}. ${fresh.map((i) => i.text).join("; ")}`,
      streamTarId: report.streamTarId,
      checkedAt: report.checkedAt,
      onChainVersions: report.onChainVersions,
      findings: fresh.map((i) => i.text),
    });
  }
  return report;
}

/** Runs a check now. A check already in progress finishes first, so the result is never older than the call. */
export async function checkNow(): Promise<VerifyReport> {
  while (running) await running.catch(() => undefined);
  running = run().finally(() => (running = null));
  return running;
}

export function resetMonitor(): void {
  generation++;
  latest = null;
  lastClean = null;
  known = new Set();
}

export function startMonitor(): void {
  if (!config.verifyIntervalMs) return;
  lastTick = Date.now();
  setInterval(() => {
    lastTick = Date.now();
    if (!state.streamTarId || running) return;
    void checkNow().catch((err) => console.error("Automatic check failed:", err.message));
  }, config.verifyIntervalMs);
}
