import { createHash } from "node:crypto";
import { onChainChecksum } from "./chain.js";
import { config } from "./config.js";
import { jcs, sameChecksum, sha256Hex } from "./hash.js";
import { registry } from "./registry.js";

const TAXII = "application/taxii+json;version=2.1";
const headers = { "Content-Type": TAXII, Accept: TAXII };

interface TaxiiStatus {
  id: string;
  status: "pending" | "complete";
  success_count: number;
  failure_count: number;
  pending_count: number;
  failures?: { id: string; message?: string }[];
}

interface ManifestEntry {
  id: string;
  version: string;
  x_bcbcti_registry_tar_id?: string;
  x_bcbcti_registry_version_id?: number;
}

const base = () => `${config.bcbctiUrl}/collections/${config.bcbctiCollection}`;

export async function ping(): Promise<boolean> {
  if (!config.bcbctiEnabled) return false;
  try {
    const res = await fetch(`${config.bcbctiUrl}/collections/`, { headers: { Accept: TAXII } });
    return res.ok;
  } catch {
    return false;
  }
}

/** Submits STIX objects over TAXII 2.1. Returns the TAXII status id. */
export async function submit(objects: Record<string, unknown>[]): Promise<string> {
  const res = await fetch(`${base()}/objects`, { method: "POST", headers, body: JSON.stringify({ objects }) });
  if (!res.ok) throw new Error(`BCBCTI submit failed: ${res.status} ${await res.text()}`);
  return ((await res.json()) as TaxiiStatus).id;
}

/**
 * Waits until BCBCTI has registered the object as a TAR and returns its id.
 * BCBCTI completes registrations on a reconciliation timer; set
 * BCBCTI__Ingestion__ReconciliationFrequency=00:00:05 for a responsive demo.
 */
const sleep = (ms: number) => new Promise((r) => setTimeout(r, ms));

/** Waits until BCBCTI reports the submission complete (its Registry write is done). */
export async function waitForComplete(statusId: string, timeoutMs = 120_000): Promise<void> {
  const deadline = Date.now() + timeoutMs;
  while (Date.now() < deadline) {
    const res = await fetch(`${config.bcbctiUrl}/status/${statusId}`, { headers: { Accept: TAXII } });
    if (res.ok) {
      const status = (await res.json()) as TaxiiStatus;
      if (status.failure_count > 0) {
        throw new Error(`BCBCTI rejected the object: ${status.failures?.[0]?.message ?? "unknown reason"}`);
      }
      if (status.status === "complete") return;
    }
    await sleep(1000);
  }
  throw new Error("Timed out waiting for BCBCTI to register the object");
}

/** Looks up the TAR id BCBCTI assigned to an object, from the collection manifest. */
export async function tarFor(objectId: string, timeoutMs = 30_000): Promise<{ tarId: string; version: number }> {
  const deadline = Date.now() + timeoutMs;
  while (Date.now() < deadline) {
    const res = await fetch(`${base()}/manifest`, { headers: { Accept: TAXII } });
    if (res.ok) {
      const body = (await res.json()) as { objects?: ManifestEntry[] };
      const entry = body.objects?.filter((o) => o.id === objectId).at(-1);
      if (entry?.x_bcbcti_registry_tar_id) {
        return { tarId: entry.x_bcbcti_registry_tar_id, version: entry.x_bcbcti_registry_version_id ?? 1 };
      }
    }
    await sleep(1000);
  }
  throw new Error("BCBCTI completed the object but its manifest has no TAR id");
}

/**
 * Verifies a STIX object registered by BCBCTI, from its TAR id alone:
 * 1. the TAR payload stored by the Registry hashes to the on-chain checksum;
 * 2. the STIX Artifact in that payload carries SHA-256(JCS(object)).
 */
export async function verifyStixObject(object: Record<string, unknown>, tarId: string, version: number) {
  const raw = await registry.rawVersion(tarId, version);
  const payloadChecksum = "0x" + sha256Hex(raw);
  const chainChecksum = await onChainChecksum(tarId, version);
  const payload = JSON.parse(raw) as {
    bundle?: { objects?: { type: string; url?: string; hashes?: Record<string, string> }[] };
  };
  const artifact = payload.bundle?.objects?.find((o) => o.type === "artifact");
  const anchoredHash = artifact?.hashes?.["SHA-256"] ?? null;
  // BCBCTI writes the artifact hash in base64.
  const objectHash = createHash("sha256").update(jcs(object), "utf8").digest("base64");
  return {
    tarId,
    version,
    payloadChecksum,
    chainChecksum,
    tarMatchesChain: sameChecksum(payloadChecksum, chainChecksum),
    artifactUrl: artifact?.url ?? null,
    anchoredObjectHash: anchoredHash,
    objectHash,
    objectMatchesTar: anchoredHash === objectHash,
  };
}
