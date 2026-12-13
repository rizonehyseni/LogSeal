// Checks an incident evidence package against the chain. Needs only CHAIN_RPC.
// Usage: npm run verify-evidence -- logseal-evidence-203.0.113.66.json
import fs from "node:fs";
import { check, type EvidencePackage } from "../evidence.js";

const file = process.argv[2];
if (!file) {
  console.error("Usage: npm run verify-evidence -- <package.json>");
  process.exit(2);
}
const pkg = JSON.parse(fs.readFileSync(file, "utf8")) as EvidencePackage;
if (pkg.format !== "logseal-evidence/v1") {
  console.error("Not a LogSeal evidence package.");
  process.exit(2);
}
const r = await check(pkg);
const mark = (ok: boolean) => (ok ? "OK  " : "FAIL");
console.log(`${pkg.alert.indicator.name}`);
console.log(`Alert TAR ${pkg.alert.tarId} v${pkg.alert.version}, captured ${pkg.capturedAt}\n`);
console.log(`${mark(r.alertRecordMatchesChain)} alert record matches its on-chain checksum`);
console.log(`${mark(r.indicatorMatchesAlertRecord)} indicator matches the hash anchored by BCBCTI`);
console.log(`${mark(r.rightNetwork)} RPC chain matches both TAR IDs`);
console.log(`${mark(r.streamMatchesAlert)} alert names the supplied log stream TAR`);
console.log(`${mark(r.evidenceSetMatchesAlert)} package contains exactly the alert's evidence lines`);
for (const l of r.lines) {
  const ok = l.lineMatches && l.batchMatchesChain && l.listedInAlert;
  const why = [!l.lineMatches && "line differs from its seal", !l.batchMatchesChain && "batch not on chain", !l.listedInAlert && "not named in the alert"]
    .filter(Boolean)
    .join(", ");
  console.log(`${mark(ok)} line ${l.seq} sealed in batch v${l.version}${why ? ` (${why})` : ""}`);
}
console.log(r.allPassed ? "\nEvidence checks out." : "\nEvidence does NOT check out.");
process.exit(r.allPassed ? 0 : 1);
