// Verifies the current log file against the blockchain, without the dashboard.
// Usage: npm run verify
import { verifyAll } from "../verifier.js";

const report = await verifyAll();
if (!report.streamTarId) {
  console.log("Nothing sealed yet.");
  process.exit(0);
}

console.log(`Stream TAR ${report.streamTarId}`);
console.log(`On-chain versions: ${report.onChainVersions}\n`);
for (const b of report.batches) {
  const range = b.firstSeq === null ? "unknown lines" : `lines ${b.firstSeq}-${b.lastSeq}`;
  console.log(`v${b.version}  ${range.padEnd(14)}  ${b.status.toUpperCase()}`);
  if (b.status === "record-altered") {
    console.log(`     stored record ${b.registryChecksum ?? "missing"}`);
    console.log(`     on-chain      ${b.chainChecksum}`);
  }
  for (const l of b.lines.filter((x) => x.status !== "intact")) console.log(`     line ${l.seq}: ${l.status}`);
}
if (report.unsealedLines) console.log(`\n${report.unsealedLines} newer lines not sealed yet.`);
for (const gap of report.gaps) console.log(`sealing gap: ${gap.from} to ${gap.to} (${gap.seconds}s)`);
const s = report.summary;
for (const u of report.unreadableLines) console.log(`damaged line at file line ${u.position}: ${u.preview}`);
console.log(
  `\n${s.intact} intact, ${s.tampered} integrity issues (${s.modified} modified, ${s.deleted} deleted, ` +
    `${s.inserted} inserted, ${s.reordered} reordered, ${s.unreadable} damaged lines, ${s.gaps} sealing gaps)`,
);
process.exit(s.tampered || s.unreadable ? 1 : 0);
