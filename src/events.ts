import { observe } from "./alerts.js";
import { append, type LogEntry } from "./logstore.js";
import { sealingPaused, sealPending } from "./sealer.js";
import { touchSource, type SourceType } from "./sources.js";
import { save } from "./state.js";

/**
 * The single entry point for new log events, from the simulator or a real log
 * source: append to the log, run the detector, seal any full batch.
 */
export function recordEvent(
  fields: Omit<LogEntry, "seq" | "ts" | "nonce">,
  opts: { detect?: boolean; source?: { name: string; type?: SourceType }; deliveryKey?: string | null } = {},
): LogEntry | null {
  // The demo's stop-logging control models the whole agent being stopped. Drop
  // events from in-flight attacks or a configured SSH source while it is off.
  if (sealingPaused()) return null;
  const entry = append({ ...fields, ...(opts.deliveryKey ? { deliveryKey: opts.deliveryKey } : {}) }, false);
  if (opts.source) touchSource(opts.source.name, opts.source.type);
  save();
  // Late events (e.g. a backlog re-sent after an outage) are sealed, but not run
  // through live detection: they would look like an attack happening now.
  if (opts.detect !== false) observe(entry);
  void sealPending().catch((err) => console.error("Sealing failed:", err));
  return entry;
}
