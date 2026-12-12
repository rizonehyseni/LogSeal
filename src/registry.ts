import { config } from "./config.js";
import { jcs } from "./hash.js";

export interface TarResponse {
  id: string;
  receipt: string;
  data: unknown;
  checksum: string;
  version: number;
}

// DCAP.Web does not support parallel registrations, so every write in this
// process goes through one queue. Long operations that write through another
// client (BCBCTI) also run inside it, see `exclusive`.
let queue: Promise<unknown> = Promise.resolve();

export function exclusive<T>(task: () => Promise<T>): Promise<T> {
  const run = queue.then(task, task);
  queue = run.catch(() => undefined);
  return run;
}

async function call(method: string, path: string, body?: unknown): Promise<TarResponse> {
  const res = await fetch(`${config.registryUrl}/api/v1/TAR${path}`, {
    method,
    headers: body === undefined ? undefined : { "Content-Type": "application/json" },
    // The Registry hashes the request body exactly as sent. Sending the JCS form
    // makes the on-chain checksum equal SHA-256(JCS(payload)), which anyone can recompute.
    body: body === undefined ? undefined : jcs(body),
  });
  if (!res.ok) {
    const text = await res.text().catch(() => "");
    throw new Error(`Registry ${method} ${path} failed: ${res.status} ${text.slice(0, 300)}`);
  }
  return (await res.json()) as TarResponse;
}

export const registry = {
  create: (payload: unknown) => exclusive(() => call("POST", "", payload)),
  update: (tarId: string, payload: unknown) =>
    exclusive(() => call("PUT", `/${encodeURIComponent(tarId)}`, payload)),
  latest: (tarId: string) => call("GET", `/${encodeURIComponent(tarId)}`),
  /**
   * The payload text exactly as the Registry stored and hashed it. Hashing this
   * text must give the on-chain checksum; re-serialising parsed JSON may not
   * (BCBCTI's records contain .NET escapes such as +).
   */
  async rawVersion(tarId: string, version: number): Promise<string> {
    const res = await fetch(
      `${config.registryUrl}/api/v1/TAR/version/canonicalized/${encodeURIComponent(`${tarId}:${version}`)}`,
    );
    if (!res.ok) throw new Error(`Registry raw read failed: ${res.status}`);
    return res.text();
  },
  version: (tarId: string, version: number) =>
    call("GET", `/version/${encodeURIComponent(`${tarId}:${version}`)}`),
  async ping(): Promise<boolean> {
    try {
      const res = await fetch(`${config.registryUrl}/swagger/index.html`);
      return res.ok;
    } catch {
      return false;
    }
  },
};

/** urn:tar:eip155.<chainId>:<contract> */
export function parseTarId(tarId: string): { chainId: number; contract: string } {
  const m = /^urn:tar:eip155\.(\d+):(0x)?([0-9a-fA-F]{40})$/.exec(tarId);
  if (!m) throw new Error(`Not a TAR id: ${tarId}`);
  return { chainId: Number(m[1]), contract: "0x" + m[3] };
}
