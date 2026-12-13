// SIEM input layer: events from Sentinel, Splunk and Elastic map to LogSeal entries.
// Pure functions, no Registry needed. Run with: npm test
import assert from "node:assert/strict";
import { describe, test } from "node:test";
import { normalizeEvent } from "../src/normalize.js";

const ok = (raw: unknown, source?: string) => {
  const n = normalizeEvent(raw, source);
  assert.ok("entry" in n, "error" in n ? n.error : "");
  return n.entry;
};

describe("SIEM event normalizer", () => {
  test("Microsoft Sentinel example event", () => {
    const e = ok({ event_type: "failed_login", username: "admin", source_ip: "192.168.1.50", timestamp: "2026-12-13T10:30:00Z" }, "sentinel");
    assert.equal(e.event, "auth.login");
    assert.equal(e.outcome, "failure");
    assert.equal(e.user, "admin");
    assert.equal(e.ip, "192.168.1.50");
    assert.equal(e.detail, "via sentinel, event time 2026-12-13T10:30:00Z");
  });

  test("Sentinel sign-in log: ResultType 0 is success, any other code a failure", () => {
    const base = { OperationName: "Sign-in activity", UserPrincipalName: "arta.k@example.com", IPAddress: "10.0.4.21", TimeGenerated: "2026-12-13T10:31:00Z" };
    assert.equal(ok({ ...base, ResultType: "50126" }).event, "auth.login");
    assert.equal(ok({ ...base, ResultType: "50126" }).outcome, "failure");
    assert.equal(ok({ ...base, ResultType: 0 }).outcome, "success");
  });

  test("Elastic Common Schema with nested fields", () => {
    const e = ok({ "@timestamp": "2026-12-13T10:32:00Z", event: { action: "user-login", outcome: "failure" }, user: { name: "admin" }, source: { ip: "203.0.113.66" } }, "elastic");
    assert.equal(e.event, "auth.login");
    assert.equal(e.outcome, "failure");
    assert.equal(e.user, "admin");
    assert.equal(e.ip, "203.0.113.66");
  });

  test("Windows security event ids from Splunk", () => {
    assert.deepEqual(
      [ok({ EventID: 4625, Account: "admin", src_ip: "203.0.113.66" }), ok({ EventID: "4720", Account: "admin", src_ip: "203.0.113.66" })].map((e) => [e.event, e.outcome]),
      [["auth.login", "failure"], ["admin.user.create", "success"]],
    );
  });

  test("unknown events are kept, prefixed siem., with outcome info", () => {
    const e = ok({ action: "Firewall Rule Changed", user: "ops", message: "allow 0.0.0.0/0" });
    assert.equal(e.event, "siem.firewall_rule_changed");
    assert.equal(e.outcome, "info");
    assert.equal(e.ip, "unknown");
    assert.match(e.detail ?? "", /allow 0\.0\.0\.0\/0/);
  });

  test("an event without a user or type is rejected with a reason", () => {
    assert.match(String((normalizeEvent({ event_type: "failed_login" }) as { error: string }).error), /no user/);
    assert.match(String((normalizeEvent({ username: "admin" }) as { error: string }).error), /no event type/);
    assert.ok("error" in normalizeEvent([1, 2]));
  });
});
