// Integration tests: they run against the real Registry API and chain from
// `docker compose up -d`, and are skipped when the Registry is not reachable.
// Run with: npm test
import assert from "node:assert/strict";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { before, describe, test } from "node:test";

// Isolated data folder and small batches; set before the app modules load.
const dataDir = fs.mkdtempSync(path.join(os.tmpdir(), "logseal-test-"));
process.env.DATA_DIR = dataDir;
process.env.BATCH_SIZE = "4";
process.env.SEAL_INTERVAL_SECONDS = "0";
process.env.BCBCTI_ENABLED = "false";
// Never the real Registry folder: forgeRecords() writes into it.
process.env.REGISTRY_DATA_DIR = path.join(dataDir, "no-registry-access");

const { registry } = await import("../src/registry.js");
const logstore = await import("../src/logstore.js");
const { sealIfDue, sealPending } = await import("../src/sealer.js");
const { config } = await import("../src/config.js");
const { resetStream } = await import("../src/state.js");
const { verifyAll, proofFor, checkLineProof } = await import("../src/verifier.js");
const { forgeRecords } = await import("../src/simulate.js");
const { observe, resetDetector } = await import("../src/alerts.js");
// Not destructured: resetStream() replaces the state object.
const stateModule = await import("../src/state.js");

const registryUp = await registry.ping();
const opts = { skip: registryUp ? false : "Registry API not reachable: run docker compose up -d" };

/** New stream with `n` lines, all sealed (batches of 4). */
async function sealedStream(n: number) {
  logstore.clear();
  resetStream();
  for (let i = 0; i < n; i++) {
    logstore.append({ event: "auth.login", outcome: i % 3 ? "success" : "failure", user: `user${i}`, ip: `10.0.0.${i}` });
  }
  await sealPending(true);
}

const lines = () => logstore.readAll();
const statusOf = (r: Awaited<ReturnType<typeof verifyAll>>, seq: number) =>
  r.batches.flatMap((b) => b.lines).find((l) => l.seq === seq)?.status;

describe("verification against the chain", opts, () => {
  before(async () => {
    await sealedStream(8);
  });

  test("an untouched log verifies as intact", async () => {
    await sealedStream(8);
    const r = await verifyAll();
    assert.equal(r.onChainVersions, 2);
    assert.equal(r.summary.intact, 2);
    assert.equal(r.summary.tampered, 0);
  });

  test("a modified line is found at its exact position", async () => {
    await sealedStream(8);
    const all = lines();
    all[5].ip = "203.0.113.9";
    logstore.writeAll(all);
    const r = await verifyAll();
    assert.equal(statusOf(r, 6), "modified");
    assert.equal(r.summary.modified, 1);
    assert.deepEqual(r.batches.map((b) => b.status), ["intact", "tampered"]);
  });

  test("a deleted line is reported as deleted", async () => {
    await sealedStream(8);
    logstore.writeAll(lines().filter((e) => e.seq !== 2));
    const r = await verifyAll();
    assert.equal(statusOf(r, 2), "deleted");
    assert.equal(r.summary.deleted, 1);
  });

  test("an inserted line is reported as inserted", async () => {
    await sealedStream(8);
    const all = lines();
    all.splice(3, 0, { ...all[2], user: "ghost" });
    logstore.writeAll(all);
    const r = await verifyAll();
    assert.equal(r.summary.inserted, 1);
  });

  test("a line moved out of order is reported as reordered", async () => {
    await sealedStream(8);
    const all = lines();
    [all[1], all[2]] = [all[2], all[1]];
    logstore.writeAll(all);
    const r = await verifyAll();
    assert.equal(r.summary.reordered, 1);
    assert.equal(r.batches[0].status, "tampered");
  });

  test("a damaged line is reported instead of failing verification", async () => {
    await sealedStream(8);
    const file = path.join(dataDir, "logs", "auth.log");
    const raw = fs.readFileSync(file, "utf8").split("\n");
    raw[4] = raw[4].slice(0, 20);
    fs.writeFileSync(file, raw.join("\n"));
    const r = await verifyAll();
    assert.equal(r.summary.unreadable, 1);
    assert.equal(statusOf(r, 5), "deleted");
    assert.equal(r.batches[1].status, "tampered");
  });

  test("forging LogSeal's own copy of a record does not hide an edit", async () => {
    await sealedStream(8);
    const all = lines();
    all[0].user = "someone-else";
    logstore.writeAll(all);
    forgeRecords();
    const r = await verifyAll();
    // The Registry's copy still matches the chain, so the edit is still found.
    assert.equal(statusOf(r, 1), "modified");
  });

  test("a line lost before sealing does not shift the lines after it", async () => {
    logstore.clear();
    resetStream();
    for (let i = 0; i < 6; i++) logstore.append({ event: "file.read", outcome: "info", user: `u${i}`, ip: "10.0.0.1" });
    // Line 3 is lost before the batch is sealed.
    logstore.writeAll(lines().filter((e) => e.seq !== 3));
    await sealPending(true);
    const r = await verifyAll();
    assert.equal(r.summary.tampered, 0);
    assert.equal(r.summary.modified, 0);
    assert.equal(statusOf(r, 4), "intact");
    assert.equal(statusOf(r, 6), "intact");
  });

  test("an empty heartbeat is sealed without misclassifying the last real line", async () => {
    config.sealIntervalMs = 2_000;
    try {
      logstore.clear();
      resetStream();
      await sealIfDue(Date.now() + 3_000);
      const initialHeartbeat = stateModule.state.seals.at(-1)!;
      assert.equal(initialHeartbeat.heartbeat, true, "an idle stream starts its heartbeat sequence");
      assert.equal(initialHeartbeat.count, 0);

      await sealedStream(1);
      const last = stateModule.state.seals.at(-1)!;
      last.sealedAt = new Date(Date.now() - 3_000).toISOString();
      await sealIfDue();
      const heartbeat = stateModule.state.seals.at(-1)!;
      assert.equal(heartbeat.heartbeat, true);
      assert.equal(heartbeat.count, 0);
      assert.equal(heartbeat.firstSeq, 1);
      assert.equal(heartbeat.lastSeq, 1);
      const report = await verifyAll();
      assert.equal(statusOf(report, 1), "intact");
      assert.equal(report.summary.tampered, 0);
    } finally {
      config.sealIntervalMs = 0;
    }
  });

  test("alert evidence only names lines that are already sealed", async () => {
    logstore.clear();
    resetStream();
    resetDetector();
    for (let i = 0; i < 7; i++) {
      observe(logstore.append({ event: "auth.login", outcome: "failure", user: "admin", ip: "198.51.100.7" }));
    }
    // Sealing takes one Registry write per batch; allow for a slow chain.
    for (let i = 0; i < 600 && stateModule.state.alerts[0]?.status !== "disabled"; i++) await new Promise((r) => setTimeout(r, 100));
    const alert = stateModule.state.alerts[0];
    assert.ok(alert, "an alert was raised");
    assert.ok(alert.evidence.length >= 5);
    assert.ok(alert.evidence.every((e) => e.version > 0), "every evidence line is in a sealed batch");
  });

  test("a line proof checks out against the chain, and fails if edited", async () => {
    await sealedStream(8);
    const proof = await proofFor(3);
    const ok = await checkLineProof(proof);
    assert.ok(ok.lineMatches && ok.batchMatchesChain);

    const edited = { ...proof, entry: { ...proof.entry, ip: "10.9.9.9" } };
    const bad = await checkLineProof(edited);
    assert.equal(bad.lineMatches, false);

    const forgedBatch = { ...proof, batchRecord: proof.batchRecord.replace(/"count":4/, '"count":5') };
    const bad2 = await checkLineProof(forgedBatch);
    assert.equal(bad2.batchMatchesChain, false);
  });
});
