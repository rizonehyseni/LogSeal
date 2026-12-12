import fs from "node:fs";
import path from "node:path";
import { paths } from "./config.js";
import { jcs, nonce, sha256Hex } from "./hash.js";
import { save, state } from "./state.js";

export interface LogEntry {
  seq: number;
  ts: string;
  event: string;
  outcome: "success" | "failure" | "info";
  user: string;
  ip: string;
  detail?: string;
  // Random salt: a sealed fingerprint reveals nothing about the line, even for
  // predictable log content.
  nonce: string;
}

/** Fingerprint of one log line: SHA-256 of its JCS form. */
export function leafOf(entry: LogEntry): string {
  return sha256Hex(jcs(entry));
}

export function append(fields: Omit<LogEntry, "seq" | "ts" | "nonce">): LogEntry {
  const entry: LogEntry = { seq: state.nextSeq, ts: new Date().toISOString(), ...fields, nonce: nonce() };
  state.nextSeq += 1;
  fs.mkdirSync(path.dirname(paths.logFile), { recursive: true });
  fs.appendFileSync(paths.logFile, JSON.stringify(entry) + "\n");
  save();
  return entry;
}

/** Reads the log file as it is on disk now, including any edits made to it. */
export function readAll(): LogEntry[] {
  if (!fs.existsSync(paths.logFile)) return [];
  return fs
    .readFileSync(paths.logFile, "utf8")
    .split("\n")
    .filter((l) => l.trim().length > 0)
    .map((l) => JSON.parse(l) as LogEntry);
}

export function writeAll(entries: LogEntry[]): void {
  fs.mkdirSync(path.dirname(paths.logFile), { recursive: true });
  fs.writeFileSync(paths.logFile, entries.map((e) => JSON.stringify(e) + "\n").join(""));
}

export function clear(): void {
  fs.rmSync(paths.logFile, { force: true });
}
