// Checks a line proof file against the chain. Needs only CHAIN_RPC.
// Usage: npm run verify-proof -- logseal-line-42.proof.json
import fs from "node:fs";
import { checkLineProof, type LineProof } from "../verifier.js";

const file = process.argv[2];
if (!file) {
  console.error("Usage: npm run verify-proof -- <proof.json>");
  process.exit(2);
}
const proof = JSON.parse(fs.readFileSync(file, "utf8")) as LineProof;
if (proof.format !== "logseal-line-proof/v1") {
  console.error("Not a LogSeal line proof.");
  process.exit(2);
}
const r = await checkLineProof(proof);
console.log(`Line ${r.seq}, batch v${r.version} of ${r.tarId}`);
console.log(JSON.stringify(proof.entry, null, 2));
console.log(`\nLine fingerprint     ${r.leaf}`);
console.log(`Sealed fingerprint   ${r.sealedLeaf ?? "none at this position"}`);
console.log(`Batch checksum       ${r.batchChecksum}`);
console.log(`On-chain checksum    ${r.chainChecksum}\n`);
console.log(`${r.lineMatches ? "OK  " : "FAIL"} line matches its sealed fingerprint`);
console.log(`${r.batchMatchesChain ? "OK  " : "FAIL"} batch record matches the checksum in the TAR contract`);
console.log(`${r.rightNetwork ? "OK  " : "FAIL"} RPC is on chain ${r.actualChainId}; TAR names chain ${r.expectedChainId}`);
process.exit(r.lineMatches && r.batchMatchesChain && r.rightNetwork ? 0 : 1);
