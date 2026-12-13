import { observe } from "./alerts.js";
import { append, type LogEntry } from "./logstore.js";
import { sealPending } from "./sealer.js";

/**
 * The single entry point for new log events, from the simulator or a real log
 * source: append to the log, run the detector, seal any full batch.
 */
export function recordEvent(fields: Omit<LogEntry, "seq" | "ts" | "nonce">): LogEntry {
  const entry = append(fields);
  observe(entry);
  void sealPending().catch((err) => console.error("Sealing failed:", err));
  return entry;
}
