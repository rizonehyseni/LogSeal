import { createHash } from "node:crypto";
import fs from "node:fs";
import path from "node:path";
import { onChainChecksum } from "./chain.js";
import { config } from "./config.js";
import { jcs, sameChecksum, sha256Hex } from "./hash.js";
import { leafOf, readAll, type LogEntry } from "./logstore.js";
import { registry } from "./registry.js";
import { leafIndex, type AlertRecord, type SealPayload } from "./state.js";

/**
 * Everything an auditor or investigator needs to check an incident on their
 * own: the alert as shared through BCBCTI, the original evidence lines, and
 * the exact batch records they were sealed in. Every part is checked against
 * the chain; nothing in the package has to be trusted.
 */
export interface EvidencePackage {
  format: "logseal-evidence/v1";
  capturedAt: string;
  stream: string;
  alert: {
    indicator: Record<string, unknown>; // STIX 2.1 indicator, as submitted to BCBCTI
    tarId: string;
    version: number;
    record: string; // the alert's TAR payload exactly as stored by the Registry
  };
  streamTarId: string;
  batches: Record<string, string>; // version -> batch record exactly as stored by the Registry
  lines: { version: number; entry: LogEntry }[];
}

const dir = () => path.join(config.dataDir, "evidence");
const fileFor = (alertId: string) => path.join(dir(), `${alertId}.json`);

/** Captures the package right after the alert is registered, while the evidence lines are fresh. */
export async function capture(alert: AlertRecord, streamTarId: string): Promise<EvidencePackage> {
  if (!alert.tarId || !alert.tarVersion) throw new Error("Alert is not registered yet");
  const all = readAll();
  const lines: EvidencePackage["lines"] = [];
  const batches: Record<string, string> = {};
  for (const ev of alert.evidence) {
    const entry = all.find((e) => e.seq === ev.seq && leafOf(e) === ev.leaf);
    if (!entry) throw new Error(`Evidence line ${ev.seq} changed before it could be captured`);
    lines.push({ version: ev.version, entry });
    batches[ev.version] ??= await registry.rawVersion(streamTarId, ev.version);
  }
  const pkg: EvidencePackage = {
    format: "logseal-evidence/v1",
    capturedAt: new Date().toISOString(),
    stream: config.streamName,
    alert: {
      indicator: alert.indicator,
      tarId: alert.tarId,
      version: alert.tarVersion,
      record: await registry.rawVersion(alert.tarId, alert.tarVersion),
    },
    streamTarId,
    batches,
    lines,
  };
  fs.mkdirSync(dir(), { recursive: true });
  fs.writeFileSync(fileFor(alert.id), JSON.stringify(pkg, null, 2));
  return pkg;
}

export function load(alertId: string): EvidencePackage | null {
  try {
    return JSON.parse(fs.readFileSync(fileFor(alertId), "utf8")) as EvidencePackage;
  } catch {
    return null;
  }
}

export interface EvidenceCheck {
  alertRecordMatchesChain: boolean;
  indicatorMatchesAlertRecord: boolean;
  lines: { seq: number; version: number; lineMatches: boolean; batchMatchesChain: boolean; listedInAlert: boolean }[];
  allPassed: boolean;
}

/** Checks a package against the chain only. */
export async function check(pkg: EvidencePackage): Promise<EvidenceCheck> {
  // 1. The alert record is the one anchored on-chain, and it carries the indicator's hash.
  const alertChain = await onChainChecksum(pkg.alert.tarId, pkg.alert.version);
  const alertRecordMatchesChain = sameChecksum("0x" + sha256Hex(pkg.alert.record), alertChain);
  const record = JSON.parse(pkg.alert.record) as {
    bundle?: { objects?: { type: string; hashes?: Record<string, string> }[] };
  };
  const anchored = record.bundle?.objects?.find((o) => o.type === "artifact")?.hashes?.["SHA-256"];
  const indicatorHash = createHash("sha256").update(jcs(pkg.alert.indicator), "utf8").digest("base64");
  const indicatorMatchesAlertRecord = anchored === indicatorHash;

  // 2. Each line is in a sealed batch, and the alert itself names that line.
  const listed = ((pkg.alert.indicator.x_logseal_evidence as { lines?: { seq: number; leaf: string }[] })?.lines ?? []);
  const batchOk = new Map<number, boolean>();
  const lines: EvidenceCheck["lines"] = [];
  for (const { version, entry } of pkg.lines) {
    const raw = pkg.batches[version];
    if (!batchOk.has(version)) {
      batchOk.set(version, !!raw && sameChecksum("0x" + sha256Hex(raw), await onChainChecksum(pkg.streamTarId, version)));
    }
    const payload = raw ? (JSON.parse(raw) as SealPayload) : null;
    const leaf = leafOf(entry);
    lines.push({
      seq: entry.seq,
      version,
      lineMatches: !!payload && payload.leaves[leafIndex(payload, entry.seq)] === leaf,
      batchMatchesChain: batchOk.get(version)!,
      listedInAlert: listed.some((l) => l.seq === entry.seq && l.leaf === leaf),
    });
  }

  const allPassed =
    alertRecordMatchesChain &&
    indicatorMatchesAlertRecord &&
    lines.length > 0 &&
    lines.every((l) => l.lineMatches && l.batchMatchesChain && l.listedInAlert);
  return { alertRecordMatchesChain, indicatorMatchesAlertRecord, lines, allPassed };
}
