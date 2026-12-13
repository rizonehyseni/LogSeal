import { config } from "./config.js";
import { save, state } from "./state.js";

// Log sources: where events come from, and whether each is still sending.
// Only real sources appear: the SSH reader, the simulator, and every source
// name that posts to /api/ingest or was added in the dashboard's wizard.

export type SourceType = "ssh-file" | "journald" | "simulator" | "sentinel" | "splunk" | "elastic" | "json";

export interface SourceRecord {
  name: string;
  type: SourceType;
  addedAt: string;
  lastEventAt: string | null;
  events: number;
  rejectedEvents?: number;
  lastRejectedAt?: string | null;
  lastError?: string | null;
}

export const SOURCE_TYPES: SourceType[] = ["ssh-file", "journald", "simulator", "sentinel", "splunk", "elastic", "json"];

const list = (): SourceRecord[] => (state.sources ??= []);

export function cleanSourceName(name: string): string | null {
  const n = name.trim().toLowerCase().replace(/\s+/g, "-");
  return /^[a-z0-9][a-z0-9._-]{0,39}$/.test(n) ? n : null;
}

function guessType(name: string): SourceType {
  return (["sentinel", "splunk", "elastic"] as SourceType[]).find((t) => name.includes(t)) ?? "json";
}

/** Adds a source, or returns the existing one with that name. */
export function addSource(name: string, type?: SourceType): SourceRecord {
  let s = list().find((x) => x.name === name);
  if (!s) {
    s = { name, type: type ?? guessType(name), addedAt: new Date().toISOString(), lastEventAt: null, events: 0, rejectedEvents: 0, lastRejectedAt: null, lastError: null };
    list().push(s);
    save();
  }
  return s;
}

/** Called for every event that reaches the log. */
export function touchSource(name: string, type?: SourceType): void {
  const s = addSource(name, type);
  s.lastEventAt = new Date().toISOString();
  s.events += 1;
  // Saved with the log state on the next write; no extra disk write per event.
}

/** Keep payload validation failures visible for operators and source owners. */
export function noteSourceRejections(name: string, messages: string[]): void {
  if (!messages.length) return;
  const source = addSource(name);
  source.rejectedEvents = (source.rejectedEvents ?? 0) + messages.length;
  source.lastRejectedAt = new Date().toISOString();
  source.lastError = messages.at(-1)!.replace(/[\u0000-\u001f\u007f]/g, " ").slice(0, 200);
  save();
}

/** The SSH source configured with LOG_SOURCE, shown even before its first event. */
export function sshSource(): { name: string; type: SourceType } | null {
  if (!config.logSource) return null;
  return config.logSource === "journald" ? { name: "ssh-journal", type: "journald" } : { name: "ssh-log", type: "ssh-file" };
}

export function registerConfiguredSources(): void {
  const ssh = sshSource();
  if (ssh) addSource(ssh.name, ssh.type);
}

export type SourceStatus = "connected" | "delayed" | "disconnected" | "waiting" | "listening" | "idle";

/**
 * Pushed sources (SIEM feeds) are judged by the age of their last event. The
 * SSH reader follows a file, so a quiet hour is normal: it is "listening" while
 * LogSeal runs. The simulator is "idle" when its traffic is off.
 */
export function statusOf(s: SourceRecord, now: number, trafficOn: boolean): SourceStatus {
  if (s.type === "ssh-file" || s.type === "journald") return sshSource()?.name === s.name ? "listening" : "disconnected";
  if (s.type === "simulator") return trafficOn ? "connected" : "idle";
  if (!s.lastEventAt) return "waiting";
  const age = now - Date.parse(s.lastEventAt);
  return age <= 2 * 60_000 ? "connected" : age <= 10 * 60_000 ? "delayed" : "disconnected";
}

export function listSources(trafficOn: boolean) {
  const now = Date.now();
  return list().map((s) => ({ ...s, status: statusOf(s, now, trafficOn) }));
}

/** After a reset: keep the sources, forget their counts. */
export function resetSourceCounts(): void {
  for (const s of list()) {
    s.lastEventAt = null;
    s.events = 0;
    s.rejectedEvents = 0;
    s.lastRejectedAt = null;
    s.lastError = null;
  }
}
