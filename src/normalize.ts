import { createHash } from "node:crypto";
import type { LogEntry } from "./logstore.js";

// Normalizer for events from a SIEM or log pipeline (Microsoft Sentinel,
// Splunk, Elastic, or plain JSON). Maps their field names to LogSeal's log
// entry, so the existing engine seals, verifies and analyses them unchanged.

export type NormalizedEvent = Omit<LogEntry, "seq" | "ts" | "nonce">;

// Field names in the order they are tried. Dotted names also match nested
// objects, as Elastic Common Schema sends them ({"user": {"name": ...}}).
const FIELDS = {
  event: ["event_type", "eventType", "event.action", "action", "EventID", "EventId", "event_id", "Activity", "OperationName", "event"],
  outcome: ["outcome", "event.outcome", "Result", "status"],
  user: ["username", "user.name", "user_name", "TargetUserName", "UserPrincipalName", "Account", "AccountName", "user"],
  ip: ["source_ip", "source.ip", "source.address", "src_ip", "src.addr", "client.ip", "client.address", "clientAddress", "remoteAddress", "remote_addr", "ipAddress", "IpAddress", "IPAddress", "ClientIP", "ClientAddress", "SourceNetworkAddress", "CallerIpAddress", "host.ip", "network.client.ip", "src", "ip"],
  time: ["timestamp", "TimeGenerated", "@timestamp", "_time", "time", "EventTime"],
  detail: ["message", "detail", "description", "Description", "_raw"],
  // The event's own identifier, for deduplication. Not "EventID": in Windows
  // logs that is the event type (4625), shared by every failed logon.
  id: ["event.id", "event_id", "eventId", "EventRecordID", "SystemEventID", "_id", "_cd", "id", "uuid"],
};

const LATE_MS = 10 * 60_000; // older than this: sealed, but not run through live detection

// Known event names and Windows security event ids, mapped to LogSeal events.
const EVENTS: [RegExp, string, NormalizedEvent["outcome"]][] = [
  [/^(4625|failed[_ .-]?login|login[_ .-]?fail(ed|ure)?|logon[_ .-]?fail(ed|ure)?|authentication[_ .-]?fail(ed|ure)|user[_ .-]?login[_ .-]?failed)$/i, "auth.login", "failure"],
  [/^(4624|login|logon|successful[_ .-]?login|login[_ .-]?success(ful)?|logon[_ .-]?success|authentication[_ .-]?success|user[_ .-]?login|sign[_ .-]?in( activity)?)$/i, "auth.login", "success"],
  [/^(4634|4647|logout|logoff|sign[_ .-]?out)$/i, "auth.logout", "success"],
  [/^(4720|user[_ .-]?created?|create[_ .-]?user|account[_ .-]?created?|iam\.user\.create|add[_ .-]?user)$/i, "admin.user.create", "success"],
  [/^(data[_ .-]?export|export|bulk[_ .-]?download|file[_ .-]?export)$/i, "admin.export", "success"],
];

function pick(raw: Record<string, unknown>, names: string[]): string | undefined {
  for (const name of names) {
    let value: unknown = raw[name];
    if (value === undefined && name.includes(".")) {
      value = name.split(".").reduce<unknown>((o, k) => (o && typeof o === "object" ? (o as Record<string, unknown>)[k] : undefined), raw);
    }
    if (value !== undefined && value !== null && value !== "" && typeof value !== "object") return String(value);
  }
  return undefined;
}

const clean = (s: string, max: number) => s.replace(/[\u0000-\u001f\u007f]/g, " ").trim().slice(0, max);

function outcomeOf(text: string | undefined): NormalizedEvent["outcome"] | undefined {
  if (!text) return undefined;
  if (/^(fail(ed|ure)?|denied|error|blocked)$/i.test(text)) return "failure";
  if (/^(success(ful)?|succeeded|ok|allowed)$/i.test(text)) return "success";
  return undefined;
}

// Microsoft Sentinel sign-in logs: ResultType "0" is success, any other code a failure.
function sentinelResult(r: Record<string, unknown>): NormalizedEvent["outcome"] | undefined {
  const v = r.ResultType;
  if (v === undefined || v === null || v === "") return undefined;
  return String(v) === "0" ? "success" : "failure";
}

/** One SIEM event to a LogSeal log entry, or an error saying what is missing. */
export interface Normalized {
  entry: NormalizedEvent;
  // Same key = same event delivered twice. Null when the event has neither an
  // id nor a time: two identical failed logins may then be two real events.
  key: string | null;
  late: boolean; // original time more than 10 minutes before arrival
}

export function normalizeEvent(raw: unknown, source = "siem", now = Date.now()): Normalized | { error: string } {
  if (!raw || typeof raw !== "object" || Array.isArray(raw)) return { error: "an event must be a JSON object" };
  const r = raw as Record<string, unknown>;
  const name = pick(r, FIELDS.event);
  if (!name) return { error: `no event type (one of ${FIELDS.event.slice(0, 4).join(", ")}, ...)` };
  const user = pick(r, FIELDS.user);
  if (!user) return { error: `no user (one of ${FIELDS.user.slice(0, 4).join(", ")}, ...)` };

  const known = EVENTS.find(([pattern]) => pattern.test(name.trim()));
  const event = known ? known[1] : `siem.${clean(name, 60).toLowerCase().replace(/[^a-z0-9._-]+/g, "_")}`;
  const outcome = sentinelResult(r) ?? outcomeOf(pick(r, FIELDS.outcome)) ?? (known ? known[2] : "info");
  const time = pick(r, FIELDS.time);
  const message = pick(r, FIELDS.detail);
  const rawIp = pick(r, FIELDS.ip);
  const ip = rawIp && !["-", "unknown", "n/a", "none"].includes(rawIp.trim().toLowerCase()) ? clean(rawIp, 64) : "unknown";
  const ipSource = source === "windows-security" && pick(r, ["ip_source"])?.toLowerCase() === "host" ? "host" as const : undefined;
  const eventTime = time ? Date.parse(time) : NaN;
  const late = Number.isFinite(eventTime) && now - eventTime > LATE_MS;
  const detail = [`via ${clean(source, 30)}`, time ? `event time ${clean(time, 40)}` : "", late ? "late" : "", message ? clean(message, 200) : ""].filter(Boolean).join(", ");
  const id = pick(r, FIELDS.id);
  const identity = id
    ? `id\0${id}`
    : time
      ? `fp\0${createHash("sha256").update(JSON.stringify([name, user, pick(r, FIELDS.ip) ?? "", time, message ?? "", pick(r, FIELDS.outcome) ?? "", r.ResultType ?? ""])).digest("hex")}`
      : null;
  // Persist only a digest, not a vendor event id or other source identifier.
  const key = identity ? createHash("sha256").update(source).update("\0").update(identity).digest("hex") : null;

  return {
    key,
    late,
    entry: {
      event,
      outcome,
      user: clean(user, 80),
      ip,
      ...(ipSource ? { ipSource } : {}),
      detail,
    },
  };
}
