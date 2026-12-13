import { spawn } from "node:child_process";
import fs from "node:fs";
import { config } from "./config.js";
import { recordEvent } from "./events.js";
import { sshSource } from "./sources.js";
import type { LogEntry } from "./logstore.js";

// Reads real SSH login events and feeds them into LogSeal, next to the
// simulator. LOG_SOURCE is either a log file that sshd writes to (Debian and
// Ubuntu: /var/log/auth.log) or "journald" to follow the systemd journal.

type Fields = Omit<LogEntry, "seq" | "ts" | "nonce">;

// sshd messages, with or without the syslog prefix ("... sshd[123]: ").
const SSH_LOGIN =
  /(Failed|Accepted) (password|publickey|keyboard-interactive\/pam|none) for (invalid user )?(\S+) from (\S+) port \d+/;

/** Turns one sshd log line into a LogSeal event, or null if it is not a login attempt. */
export function parseSshLine(line: string): Fields | null {
  const m = SSH_LOGIN.exec(line);
  if (!m) return null;
  const [, result, method, invalid, user, ip] = m;
  return {
    event: "auth.login",
    outcome: result === "Accepted" ? "success" : "failure",
    user,
    ip,
    detail: `ssh ${method}${invalid ? ", unknown user" : ""}: ${line.slice(m.index).trim()}`.slice(0, 200),
  };
}

function handle(line: string): void {
  const fields = parseSshLine(line);
  if (fields) recordEvent(fields, { source: sshSource() ?? undefined });
}

/** Follows a file from its current end, like tail -F (handles truncation and rotation). */
function followFile(file: string, intervalMs = 1000): () => void {
  let offset: number | null = null;
  let inode: number | null = null;
  let rest = "";
  let warned = false;
  let busy = false;
  const tick = async () => {
    if (busy) return;
    busy = true;
    try {
      const { size, ino } = await fs.promises.stat(file);
      if (offset === null) {
        offset = size; // first look: only new lines count
      } else if (ino !== inode || size < offset) {
        offset = 0; // rotated or truncated: read the new file from the start
        rest = "";
      }
      inode = ino;
      if (size > offset) {
        const handleFd = await fs.promises.open(file, "r");
        const buf = Buffer.alloc(size - offset);
        await handleFd.read(buf, 0, buf.length, offset);
        await handleFd.close();
        offset = size;
        const lines = (rest + buf.toString("utf8")).split("\n");
        rest = lines.pop() ?? "";
        lines.forEach(handle);
      }
      warned = false;
    } catch (err) {
      if (!warned) console.error(`Cannot read LOG_SOURCE ${file}: ${(err as Error).message}`);
      warned = true;
    } finally {
      busy = false;
    }
  };
  void tick();
  const timer = setInterval(tick, intervalMs);
  return () => clearInterval(timer);
}

/** Follows sshd in the systemd journal (new entries only). */
function followJournal(): () => void {
  const child = spawn("journalctl", ["--follow", "--lines=0", "--output=cat", "-u", "ssh", "-u", "sshd"], {
    stdio: ["ignore", "pipe", "pipe"],
  });
  let rest = "";
  child.stdout.on("data", (chunk: Buffer) => {
    const lines = (rest + chunk.toString("utf8")).split("\n");
    rest = lines.pop() ?? "";
    lines.forEach(handle);
  });
  child.stderr.on("data", (chunk: Buffer) => console.error(`journalctl: ${chunk.toString().trim()}`));
  child.on("error", (err) => console.error(`Cannot run journalctl: ${err.message}`));
  return () => child.kill();
}

/** Starts reading LOG_SOURCE if it is set. Returns a function that stops it. */
export function startIngest(): (() => void) | null {
  const source = config.logSource;
  if (!source) return null;
  console.log(`Reading SSH logins from ${source}`);
  return source === "journald" ? followJournal() : followFile(source);
}
