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
  // "host" means the forwarder used its own IP because Windows recorded no
  // remote source address. It must not be presented as an attacker IP.
  ipSource?: "host";
  detail?: string;
  // Hash of the source-scoped delivery id/fingerprint. Keeping it on the
  // durable line lets the ingest endpoint recognise retries after a restart.
  deliveryKey?: string;
  // Random salt: a sealed fingerprint reveals nothing about the line, even for
  // predictable log content.
  nonce: string;
}

/** Fingerprint of one log line: SHA-256 of its JCS form. */
export function leafOf(entry: LogEntry): string {
  return sha256Hex(jcs(entry));
}

export function append(fields: Omit<LogEntry, "seq" | "ts" | "nonce">, persistState = true): LogEntry {
  const entry: LogEntry = { seq: state.nextSeq, ts: new Date().toISOString(), ...fields, nonce: nonce() };
  state.nextSeq += 1;
  fs.mkdirSync(path.dirname(paths.logFile), { recursive: true });
  const line = Buffer.from(JSON.stringify(entry) + "\n", "utf8");
  const fd = fs.openSync(paths.logFile, "a");
  try {
    let offset = 0;
    while (offset < line.length) {
      const written = fs.writeSync(fd, line, offset, line.length - offset);
      if (written === 0) throw new Error("Could not finish writing the log entry.");
      offset += written;
    }
    fs.fsyncSync(fd);
  } finally {
    fs.closeSync(fd);
  }
  if (persistState) save();
  return entry;
}

export interface UnreadableLine {
  position: number; // 1-based line number in the file
  afterSeq: number | null; // sequence number of the last readable line before it
  preview: string;
}

/**
 * Reads the log file as it is on disk now, including any edits made to it.
 * Lines that are not valid log entries are returned separately instead of
 * failing the read: a damaged line is evidence, not an error.
 */
export function readFile(): { entries: LogEntry[]; unreadable: UnreadableLine[] } {
  const entries: LogEntry[] = [];
  const unreadable: UnreadableLine[] = [];
  if (!fs.existsSync(paths.logFile)) return { entries, unreadable };
  const lines = fs.readFileSync(paths.logFile, "utf8").split("\n");
  lines.forEach((line, i) => {
    if (line.trim().length === 0) return;
    try {
      const parsed = JSON.parse(line);
      if (parsed && typeof parsed === "object" && Number.isInteger(parsed.seq)) {
        entries.push(parsed as LogEntry);
        return;
      }
    } catch {
      // fall through
    }
    unreadable.push({ position: i + 1, afterSeq: entries.at(-1)?.seq ?? null, preview: line.slice(0, 80) });
  });
  return { entries, unreadable };
}

/** Readable entries in file order. */
export function readAll(): LogEntry[] {
  return readFile().entries;
}

export function writeAll(entries: LogEntry[]): void {
  fs.mkdirSync(path.dirname(paths.logFile), { recursive: true });
  fs.writeFileSync(paths.logFile, entries.map((e) => JSON.stringify(e) + "\n").join(""));
}

export function clear(): void {
  fs.rmSync(paths.logFile, { force: true });
}
