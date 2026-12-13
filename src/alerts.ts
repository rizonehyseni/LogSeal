import { randomUUID } from "node:crypto";
import * as bcbcti from "./bcbcti.js";
import * as evidencePackage from "./evidence.js";
import { config } from "./config.js";
import { leafOf, readAll, type LogEntry } from "./logstore.js";
import { exclusive } from "./registry.js";
import { sealPending } from "./sealer.js";
import { save, state, type AlertRecord, type EvidenceLine } from "./state.js";
import { notify } from "./notify.js";
import { checkLineProof, proofFor } from "./verifier.js";

const failures = new Map<string, number[]>(); // ip -> timestamps of failed logins
const alerted = new Set<string>();

export function resetDetector(): void {
  failures.clear();
  alerted.clear();
}

/** Brute-force rule: N failed logins from one IP within the window. */
export function observe(entry: LogEntry): void {
  if (entry.event !== "auth.login" || entry.outcome !== "failure") return;
  const now = Date.parse(entry.ts);
  const recent = (failures.get(entry.ip) ?? []).filter((t) => now - t <= config.bruteForceWindowMs);
  recent.push(now);
  failures.set(entry.ip, recent);
  if (recent.length >= config.bruteForceThreshold && !alerted.has(entry.ip)) {
    alerted.add(entry.ip);
    void raise(entry.ip, now, entry.seq).catch((err) => {
      // Let the next failed login from this IP try again.
      alerted.delete(entry.ip);
      console.error("Alert failed:", err);
    });
  }
}

async function raise(ip: string, now: number, triggerSeq: number): Promise<void> {
  // The evidence must be on-chain before the alert points to it. A failing
  // timed seal can share this run, so retry once before giving up.
  await sealPending(true).catch(() => sealPending(true));

  // Only the failures up to the one that crossed the threshold: they are all
  // sealed now. Later lines may still be waiting for the next seal.
  const evidenceEntries = readAll().filter(
    (e) =>
      e.ip === ip &&
      e.event === "auth.login" &&
      e.outcome === "failure" &&
      e.seq <= triggerSeq &&
      now - Date.parse(e.ts) <= config.bruteForceWindowMs,
  );
  const evidence: EvidenceLine[] = evidenceEntries.map((e) => ({
    seq: e.seq,
    leaf: leafOf(e),
    version: state.seals.find((s) => e.seq >= s.firstSeq && e.seq <= s.lastSeq)?.version ?? 0,
  }));

  const created = new Date().toISOString();
  const indicator = {
    type: "indicator",
    spec_version: "2.1",
    id: `indicator--${randomUUID()}`,
    created,
    modified: created,
    name: `Brute-force login source ${ip}`,
    description: `${evidence.length} failed logins within ${config.bruteForceWindowMs / 1000}s against ${config.streamName}.`,
    indicator_types: ["malicious-activity"],
    labels: ["brute-force"],
    pattern: `[${ip.includes(":") ? "ipv6-addr" : "ipv4-addr"}:value = '${ip}']`,
    pattern_type: "stix",
    valid_from: created,
    // Expires, so partners do not keep blocking an address that may be reassigned.
    valid_until: new Date(Date.parse(created) + config.indicatorValidDays * 86_400_000).toISOString(),
    // More failed logins in the window, more confidence (0-100 scale, capped at 95).
    confidence: Math.min(95, 50 + evidence.length * 5),
    kill_chain_phases: [{ kill_chain_name: "mitre-attack", phase_name: "credential-access" }],
    external_references: [
      { source_name: "mitre-attack", external_id: "T1110.001", url: "https://attack.mitre.org/techniques/T1110/001/" },
    ],
    // Points to the sealed log lines that back the alert. A partner can check
    // each one against the chain, without receiving any other log line.
    x_logseal_evidence: {
      stream_tar_id: state.streamTarId,
      leaf_algorithm: "sha256-jcs",
      lines: evidence,
    },
  };

  const alert: AlertRecord = { id: indicator.id, ip, createdAt: created, indicator, evidence, status: "pending" };
  state.alerts.push(alert);
  save();

  if (!config.bcbctiEnabled) {
    alert.status = "disabled";
    save();
    return;
  }

  try {
    // BCBCTI writes to the same Registry, which accepts one registration at a
    // time: hold our own writes until BCBCTI has finished.
    await exclusive(async () => {
      alert.statusId = await bcbcti.submit([indicator]);
      save();
      await bcbcti.waitForComplete(alert.statusId);
    });
    const { tarId, version } = await bcbcti.tarFor(indicator.id);
    alert.tarId = tarId;
    alert.tarVersion = version;
    alert.status = "registered";
    save();
    void notify({
      type: "threat.alert",
      text: `LogSeal: ${indicator.name}. ${indicator.description} Shared via BCBCTI as ${tarId}.`,
      ip,
      indicator,
      tarId,
      tarVersion: version,
      evidenceLines: evidence.map((e) => e.seq),
    });
    // Keep the evidence as it is now: the package stays checkable even if the
    // log lines are edited or deleted later.
    try {
      await evidencePackage.capture(alert, state.streamTarId!);
      alert.evidencePackage = true;
    } catch (err) {
      console.error("Evidence package not captured:", (err as Error).message);
    }
  } catch (err) {
    alert.status = "failed";
    alert.error = (err as Error).message;
  }
  save();
}

/** What a partner sees and checks: the alert's TAR, and each evidence line's seal. */
export async function verifyAlert(id: string) {
  const alert = state.alerts.find((a) => a.id === id);
  if (!alert) throw new Error("Unknown alert");
  if (!alert.tarId || !alert.tarVersion) throw new Error("Alert is not registered yet");
  const stix = await bcbcti.verifyStixObject(alert.indicator, alert.tarId, alert.tarVersion);
  const evidence = [];
  for (const line of alert.evidence) {
    try {
      const proof = await proofFor(line.seq);
      const p = await checkLineProof(proof);
      evidence.push({
        seq: line.seq,
        version: p.version,
        entry: proof.entry,
        sealed: p.lineMatches && p.batchMatchesChain && p.sealedLeaf === line.leaf,
        chainChecksum: p.chainChecksum,
      });
    } catch (err) {
      evidence.push({ seq: line.seq, version: line.version, sealed: false, error: (err as Error).message });
    }
  }
  return { alertId: id, stix, evidence, allEvidenceSealed: evidence.every((e) => e.sealed) };
}
