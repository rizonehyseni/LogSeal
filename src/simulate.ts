import fs from "node:fs";
import path from "node:path";
import { recordEvent } from "./events.js";
import { config } from "./config.js";
import { leafOf, readAll, writeAll } from "./logstore.js";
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

const write = (fields: Parameters<typeof recordEvent>[0]) => recordEvent(fields, { source: { name: "simulator", type: "simulator" } });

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
  // The simulated attacker, and any source a real alert named (e.g. an SSH attack).
  const attackers = new Set([ATTACKER_IP, ...state.alerts.map((a) => a.ip)]);
  const entries = readAll();
  const modified: number[] = [];
  const deleted: number[] = [];
  const kept = entries.filter((e) => {
    if (attackers.has(e.ip) && e.event === "admin.user.create") {
      deleted.push(e.seq);
      return false;
    }
    return true;
  });
  for (const e of kept) {
    if (attackers.has(e.ip) && e.outcome === "success") {
      e.ip = "10.0.4.21";
      e.user = e.event === "auth.login" ? "arta.k" : e.user;
      modified.push(e.seq);
    }
  }
  // An attack with no successful login (e.g. failed SSH guesses only): the
  // intruder removes the first failed attempt instead.
  if (modified.length === 0 && deleted.length === 0) {
    const first = kept.findIndex((e) => attackers.has(e.ip) && e.outcome === "failure");
    if (first !== -1) deleted.push(...kept.splice(first, 1).map((e) => e.seq));
  }
  // Real application logs may not contain the demo attacker IP or an alert
  // yet. Keep the control useful for a tamper demonstration by editing the
  // latest available record's detail without inventing or replacing its IP.
  if (modified.length === 0 && deleted.length === 0 && kept.length > 0) {
    const latest = kept.at(-1)!;
    latest.detail = latest.detail ? `${latest.detail} [edited]` : "[edited by demo attack]";
    modified.push(latest.seq);
  }
  writeAll(kept);
  return { modified, deleted };
}

/**
 * An intruder with admin rights on the servers also rewrites the stored
 * records so they match the edited log: LogSeal's own copy and, when
 * the Registry's data folder is reachable (REGISTRY_DATA_DIR), the Registry's copy.
 * The on-chain checksums cannot be rewritten, which is what catches it.
 */
export function forgeRecords(): { forgedVersions: number[]; registryCopyForged: boolean } {
  const entries = readAll();
  const forgedVersions: number[] = [];
  let registryCopyForged = false;
  const registryDir = config.registryDataDir;
  const receipts = registryDir ? readReceipts(registryDir) : [];

  for (const seal of state.seals) {
    const lines = entries.filter((e) => e.seq >= seal.firstSeq && e.seq <= seal.lastSeq).sort((a, b) => a.seq - b.seq);
    const leaves = lines.map(leafOf);
    if (JSON.stringify(leaves) === JSON.stringify(seal.payload.leaves)) continue;
    // Renumber is not needed: the forger keeps the range and rewrites the fingerprints.
    seal.payload = {
      ...seal.payload,
      seqs: lines.map((e) => e.seq),
      leaves,
      count: leaves.length,
      lastSeq: lines.at(-1)?.seq ?? seal.lastSeq,
    };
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
