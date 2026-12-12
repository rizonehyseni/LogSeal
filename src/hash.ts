import { createHash, randomBytes } from "node:crypto";
import canonicalizeModule from "canonicalize";

// The package ships CommonJS; normalise the default export under NodeNext.
const canonicalizeFn = ((canonicalizeModule as unknown as { default?: unknown }).default ??
  canonicalizeModule) as (input: unknown) => string | undefined;

/** RFC 8785 JSON Canonicalization Scheme (JCS). */
export function jcs(value: unknown): string {
  const out = canonicalizeFn(value);
  if (out === undefined) throw new Error("Value cannot be canonicalised");
  return out;
}

export function sha256Hex(text: string): string {
  return createHash("sha256").update(text, "utf8").digest("hex");
}

/** SHA-256 of the JCS form: the checksum the TAR contract holds on-chain. */
export function checksumOf(value: unknown): string {
  return "0x" + sha256Hex(jcs(value));
}

export function sameChecksum(a: string, b: string): boolean {
  return a.replace(/^0x/i, "").toLowerCase() === b.replace(/^0x/i, "").toLowerCase();
}

export function nonce(): string {
  return randomBytes(16).toString("hex");
}
