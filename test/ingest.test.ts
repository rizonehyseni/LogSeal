// Real SSH log source: parsing sshd lines and following a log file.
// Needs no Registry: batches never fill and no alert is raised.
import assert from "node:assert/strict";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { describe, test } from "node:test";

const dataDir = fs.mkdtempSync(path.join(os.tmpdir(), "logseal-ingest-"));
const authLog = path.join(dataDir, "auth.log");
fs.writeFileSync(authLog, "Dec 13 09:00:00 host sshd[1]: Failed password for root from 198.51.100.1 port 1 ssh2\n");
process.env.DATA_DIR = dataDir;
process.env.REGISTRY_DATA_DIR = path.join(dataDir, "no-registry-access");
process.env.LOG_SOURCE = authLog;
process.env.BATCH_SIZE = "100";
process.env.SEAL_INTERVAL_SECONDS = "0";
process.env.BCBCTI_ENABLED = "false";

const { parseSshLine, startIngest } = await import("../src/ingest.js");
const logstore = await import("../src/logstore.js");

const sleep = (ms: number) => new Promise((r) => setTimeout(r, ms));

describe("SSH log source", () => {
  test("parses failed and accepted sshd logins", () => {
    const failed = parseSshLine(
      "Dec 13 01:10:22 rizone sshd[12345]: Failed password for invalid user admin from 127.0.0.1 port 53422 ssh2",
    );
    assert.equal(failed?.event, "auth.login");
    assert.equal(failed?.outcome, "failure");
    assert.equal(failed?.user, "admin");
    assert.equal(failed?.ip, "127.0.0.1");
    assert.match(failed!.detail!, /unknown user/);

    const accepted = parseSshLine("Accepted publickey for rizone from ::1 port 40112 ssh2: ED25519 SHA256:abc");
    assert.equal(accepted?.outcome, "success");
    assert.equal(accepted?.user, "rizone");
    assert.equal(accepted?.ip, "::1");

    const newer = parseSshLine("2026-12-13T09:00:01+01:00 host sshd-session[9]: Failed password for rizone from 10.1.2.3 port 5 ssh2");
    assert.equal(newer?.ip, "10.1.2.3");

    assert.equal(parseSshLine("Dec 13 01:10:22 rizone CRON[1]: pam_unix(cron:session): session opened"), null);
    assert.equal(parseSshLine("sshd[1]: Connection closed by 127.0.0.1 port 53422"), null);
  });

  test("follows new lines from the end of the file, and after rotation", async () => {
    logstore.clear();
    const stop = startIngest()!;
    try {
      await sleep(1500); // the existing line is history, not a new event
      assert.equal(logstore.readAll().length, 0);

      fs.appendFileSync(authLog, "Dec 13 09:01:00 host sshd[2]: Failed password for admin from 198.51.100.7 port 2 ssh2\n");
      fs.appendFileSync(authLog, "Dec 13 09:01:01 host sshd[2]: Accepted password for admin from 198.51.100.7 port 3 ssh2\n");
      fs.appendFileSync(authLog, "Dec 13 09:01:02 host sshd[2]: Received disconnect from 198.51.100.7 port 3\n");
      await sleep(2500);
      let lines = logstore.readAll();
      assert.deepEqual(lines.map((l) => [l.outcome, l.ip]), [["failure", "198.51.100.7"], ["success", "198.51.100.7"]]);

      // Rotation: the file is replaced by a new, shorter one.
      fs.writeFileSync(authLog, "Dec 13 09:02:00 host sshd[3]: Failed password for bob from 198.51.100.9 port 4 ssh2\n");
      await sleep(2500);
      lines = logstore.readAll();
      assert.equal(lines.length, 3);
      assert.equal(lines[2].user, "bob");
    } finally {
      stop();
    }
  });
});
