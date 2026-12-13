// Heartbeats and sealing gaps, against the real Registry API and chain.
// Skipped when the Registry is not reachable. Run with: npm test
import assert from "node:assert/strict";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { describe, test } from "node:test";

const dataDir = fs.mkdtempSync(path.join(os.tmpdir(), "logseal-heartbeat-"));
process.env.DATA_DIR = dataDir;
process.env.REGISTRY_DATA_DIR = path.join(dataDir, "no-registry-access");
process.env.BATCH_SIZE = "4";
process.env.SEAL_INTERVAL_SECONDS = "3"; // gap limit: 2 x 3 s + 6 s grace = 12 s,
process.env.GAP_GRACE_SECONDS = "6"; // room for slow Registry writes
process.env.BCBCTI_ENABLED = "false";

const { registry } = await import("../src/registry.js");
const logstore = await import("../src/logstore.js");
const { sealPending, sealIfDue, setSealingPaused } = await import("../src/sealer.js");
const stateModule = await import("../src/state.js");
const { verifyAll } = await import("../src/verifier.js");

const registryUp = await registry.ping();
const opts = { skip: registryUp ? false : "Registry API not reachable: run docker compose up -d" };
const sleep = (ms: number) => new Promise((r) => setTimeout(r, ms));

describe("heartbeats and sealing gaps", opts, () => {
  test("an idle stream seals heartbeats, and a stop in sealing shows as a gap", async () => {
    logstore.clear();
    stateModule.resetStream();
    logstore.append({ event: "auth.login", outcome: "success", user: "a", ip: "10.0.0.1" });
    await sealPending(true);

    // Nothing logged for one interval: a heartbeat is sealed.
    await sleep(3200);
    await sealIfDue();
    const heartbeat = stateModule.state.seals.at(-1)!;
    assert.equal(heartbeat.count, 0);
    assert.equal(heartbeat.payload.heartbeat, true);
    let r = await verifyAll();
    assert.equal(r.summary.gaps, 0, "regular heartbeats leave no gap");
    assert.equal(r.summary.tampered, 0);

    // Sealing stops for longer than the limit: still stopped now...
    setSealingPaused(true);
    await sleep(15000);
    await sealIfDue(); // paused: seals nothing
    r = await verifyAll();
    assert.equal(r.gaps.length, 1);
    assert.equal(r.gaps[0].beforeVersion, null, "reported as ongoing");

    // ...and after restarting, the gap stays visible between two anchors.
    setSealingPaused(false);
    await sealIfDue();
    r = await verifyAll();
    assert.equal(r.gaps.length, 1);
    assert.equal(r.gaps[0].afterVersion, heartbeat.version);
    assert.equal(r.gaps[0].beforeVersion, heartbeat.version + 1);
    assert.ok(r.gaps[0].seconds >= 12);
  });
});
