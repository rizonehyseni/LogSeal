// Automatic checks and webhook notifications, against the real Registry API and chain.
// Skipped when the Registry is not reachable. Run with: npm test
import assert from "node:assert/strict";
import fs from "node:fs";
import http from "node:http";
import os from "node:os";
import path from "node:path";
import { after, describe, test } from "node:test";

// A local webhook receiver that records every POST body.
const received: Record<string, unknown>[] = [];
const hook = http.createServer((req, res) => {
  let body = "";
  req.on("data", (d) => (body += d));
  req.on("end", () => {
    received.push(JSON.parse(body));
    res.end("ok");
  });
});
await new Promise<void>((resolve) => hook.listen(0, "127.0.0.1", resolve));
const port = (hook.address() as { port: number }).port;

const dataDir = fs.mkdtempSync(path.join(os.tmpdir(), "logseal-monitor-"));
process.env.DATA_DIR = dataDir;
process.env.REGISTRY_DATA_DIR = path.join(dataDir, "no-registry-access");
process.env.BATCH_SIZE = "4";
process.env.SEAL_INTERVAL_SECONDS = "0";
process.env.BCBCTI_ENABLED = "false";
process.env.ALERT_WEBHOOK_URL = `http://127.0.0.1:${port}/hook`;

const { registry } = await import("../src/registry.js");
const logstore = await import("../src/logstore.js");
const { sealPending } = await import("../src/sealer.js");
const { checkNow } = await import("../src/monitor.js");

const up = await registry.ping();
after(() => hook.close());

describe("automatic checks", { skip: up ? false : "Registry API not reachable" }, () => {
  test("a new finding is sent to the webhook once", async () => {
    for (let i = 0; i < 4; i++) {
      logstore.append({ event: "auth.login", outcome: "success", user: `u${i}`, ip: "10.0.0.1", detail: "" });
    }
    await sealPending();

    await checkNow();
    assert.equal(received.length, 0, "an intact stream sends nothing");

    const entries = logstore.readAll();
    entries[1] = { ...entries[1], user: "someone-else" };
    logstore.writeAll(entries);

    await checkNow();
    assert.equal(received.length, 1);
    const event = received[0];
    assert.equal(event.type, "integrity.violation");
    assert.deepEqual(event.findings, ["Line 2 modified (batch v1)"]);
    assert.match(String(event.text), /1 new integrity finding/);

    await checkNow();
    assert.equal(received.length, 1, "the same finding is not sent again");
  });
});
