import fs from "node:fs";
import path from "node:path";
import { observe } from "./alerts.js";
import { config } from "./config.js";
import { checksumOf } from "./hash.js";
import { append, leafOf, readAll, writeAll, type LogEntry } from "./logstore.js";
import { sealPending } from "./sealer.js";
import { save, state } from "./state.js";

// Simulated source of security events for the demo. Everything downstream of
// the log file (sealing, verification, alerts) is real.

const staff = [
  { user: "arta.k", ip: "10.0.4.21" },
  { user: "driton.b", ip: "10.0.4.37" },
  { user: "elira.m", ip: "10.0.5.12" },
  { user: "luan.h", ip: "10.0.5.48" },
];
const routine = [
  { event: "auth.login", outcome: "success" as const },
  { event: "file.read", outcome: "info" as const, detail: "contracts/2026-Q4.pdf" },
  { event: "file.read", outcome: "info" as const, detail: "reports/sla-november.xlsx" },
  { event: "auth.logout", outcome: "info" as const },
  { event: "auth.mfa", outcome: "success" as const },
];

export const ATTACKER_IP = "203.0.113.66";

function write(fields: Omit<LogEntry, "seq" | "ts" | "nonce">): LogEntry {
  const entry = append(fields);
  observe(entry);
  void sealPending().catch((err) => console.error("Sealing failed:", err));
  return entry;
}

let timer: NodeJS.Timeout | null = null;

export function trafficRunning(): boolean {
  return timer !== null;
}

export function startTraffic(intervalMs = 900): void {
  if (timer) return;
  timer = setInterval(() => {
    const who = staff[Math.floor(Math.random() * staff.length)];
    const what = routine[Math.floor(Math.random() * routine.length)];
    write({ ...what, ...who });
  }, intervalMs);
}

export function stopTraffic(): void {
  if (timer) clearInterval(timer);
  timer = null;
}

const sleep = (ms: number) => new Promise((r) => setTimeout(r, ms));

/** Brute force against the admin account, a successful login, then misuse. */
export async function runAttack(): Promise<void> {
  for (let i = 0; i < config.bruteForceThreshold + 1; i++) {
    write({ event: "auth.login", outcome: "failure", user: "admin", ip: ATTACKER_IP, detail: "invalid password" });
    await sleep(350);
  }
  write({ event: "auth.login", outcome: "success", user: "admin", ip: ATTACKER_IP });
  await sleep(350);
  write({ event: "admin.export", outcome: "success", user: "admin", ip: ATTACKER_IP, detail: "customers.csv (12,480 rows)" });
  await sleep(350);
  write({ event: "admin.user.create", outcome: "success", user: "admin", ip: ATTACKER_IP, detail: "created user svc-backup with role owner" });
}

/**
 * What an intruder does next: make the successful login look internal and
 * remove the backdoor account creation from the log file.
 */
export function hideTracks(): { modified: number[]; deleted: number[] } {
  const entries = readAll();
  const modified: number[] = [];
  const deleted: number[] = [];
  const kept = entries.filter((e) => {
    if (e.ip === ATTACKER_IP && e.event === "admin.user.create") {
      deleted.push(e.seq);
      return false;
    }
    return true;
  });
  for (const e of kept) {
    if (e.ip === ATTACKER_IP && e.outcome === "success") {
      e.ip = "10.0.4.21";
      e.user = e.event === "auth.login" ? "arta.k" : e.user;
      modified.push(e.seq);
    }
  }
  writeAll(kept);
  return { modified, deleted };
}

/**
 * An intruder with admin rights on the servers also rewrites the stored
 * records so they match the edited log: LogSeal's own copy and, when
 * REGISTRY_DATA_DIR points at the Registry's data folder, the Registry's copy.
 * The on-chain checksums cannot be rewritten, which is what catches it.
 */
export function forgeRecords(): { forgedVersions: number[]; registryCopyForged: boolean } {
  const entries = readAll();
  const forgedVersions: number[] = [];
  let registryCopyForged = false;
  const registryDir = process.env.REGISTRY_DATA_DIR;
  const receipts = registryDir ? readReceipts(registryDir) : [];

  for (const seal of state.seals) {
    const lines = entries.filter((e) => e.seq >= seal.firstSeq && e.seq <= seal.lastSeq).sort((a, b) => a.seq - b.seq);
    const leaves = lines.map(leafOf);
    if (JSON.stringify(leaves) === JSON.stringify(seal.payload.leaves)) continue;
    // Renumber is not needed: the forger keeps the range and rewrites the fingerprints.
    seal.payload = { ...seal.payload, leaves, count: leaves.length, lastSeq: lines.at(-1)?.seq ?? seal.lastSeq };
    seal.checksum = checksumOf(seal.payload);
    forgedVersions.push(seal.version);

    const receipt = receipts.find((r) => r.tarId === state.streamTarId && r.version === seal.version);
    if (registryDir && receipt) {
      fs.writeFileSync(path.join(registryDir, `${receipt.receipt}.json`), JSON.stringify(seal.payload));
      registryCopyForged = true;
    }
  }
  save();
  return { forgedVersions, registryCopyForged };
}

function readReceipts(dir: string) {
  const file = path.join(dir, "TARReceipts.csv");
  if (!fs.existsSync(file)) return [];
  return fs
    .readFileSync(file, "utf8")
    .split("\n")
    .filter(Boolean)
    .map((l) => l.split(";"))
    .map(([tarId, receipt, , version]) => ({ tarId, receipt, version: Number(version) }));
}
