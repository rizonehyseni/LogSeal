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
  ip: ["source_ip", "source.ip", "src_ip", "client.ip", "IpAddress", "IPAddress", "ClientIP", "CallerIpAddress", "src", "ip"],
  time: ["timestamp", "TimeGenerated", "@timestamp", "_time", "time", "EventTime"],
  detail: ["message", "detail", "description", "Description", "_raw"],
};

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
export function normalizeEvent(raw: unknown, source = "siem"): { entry: NormalizedEvent } | { error: string } {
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
  const detail = [`via ${clean(source, 30)}`, time ? `event time ${clean(time, 40)}` : "", message ? clean(message, 200) : ""].filter(Boolean).join(", ");

  return {
    entry: {
      event,
      outcome,
      user: clean(user, 80),
      ip: clean(pick(r, FIELDS.ip) ?? "unknown", 64),
      detail,
    },
  };
}
