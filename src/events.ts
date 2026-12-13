import { observe } from "./alerts.js";
import { append, type LogEntry } from "./logstore.js";
import { sealingPaused, sealPending } from "./sealer.js";

/**
 * The single entry point for new log events, from the simulator or a real log
 * source: append to the log, run the detector, seal any full batch.
 */
export function recordEvent(fields: Omit<LogEntry, "seq" | "ts" | "nonce">): LogEntry | null {
  // The demo's stop-logging control models the whole agent being stopped. Drop
  // events from in-flight attacks or a configured SSH source while it is off.
  if (sealingPaused()) return null;
  const entry = append(fields);
  observe(entry);
  void sealPending().catch((err) => console.error("Sealing failed:", err));
  return entry;
}
