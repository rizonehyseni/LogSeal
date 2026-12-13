import { Contract, JsonRpcProvider } from "ethers";
import { config } from "./config.js";
import { parseTarId } from "./registry.js";

// The part of the TAR contract interface (ITAR) the verifier needs.
const TAR_ABI = [
  "function getChecksum(uint256 version) view returns (bytes32)",
  "function totalVersions() view returns (uint256)",
  "event Updated(uint256 indexed version, string checksum)",
];

// No block-number cache: the verifier must see an anchor made a moment ago.
const provider = new JsonRpcProvider(config.chainRpc, undefined, { staticNetwork: true, cacheTimeout: -1 });

function contractFor(tarId: string): Contract {
  return new Contract(parseTarId(tarId).contract, TAR_ABI, provider);
}

/**
 * Reads the checksum of a TAR version directly from its smart contract.
 * The Registry API numbers versions from 1; the contract numbers them from 0.
 */
export async function onChainChecksum(tarId: string, apiVersion: number): Promise<string> {
  const value: string = await contractFor(tarId).getChecksum(apiVersion - 1);
  return value.toLowerCase();
}

export async function onChainVersionCount(tarId: string): Promise<number> {
  return Number(await contractFor(tarId).totalVersions());
}

export async function chainId(): Promise<number | null> {
  try {
    return Number((await provider.getNetwork()).chainId);
  } catch {
    return null;
  }
}

export function explorerAddressUrl(tarId: string): string {
  return `${config.explorerUrl}/address/${parseTarId(tarId).contract}`;
}

/**
 * When each version of a TAR was anchored, by the chain's own clock: the
 * timestamp of the block holding its Updated event. Keys are API versions
 * (1-based). Returns null if the RPC endpoint cannot serve the event logs.
 */
export async function anchorTimes(tarId: string): Promise<Map<number, number> | null> {
  try {
    const events = await contractFor(tarId).queryFilter("Updated", 0, "latest");
    const blockNumbers = [...new Set(events.map((event) => event.blockNumber))];
    const blocks = new Map<number, number>();
    let next = 0;
    await Promise.all(Array.from({ length: Math.min(12, blockNumbers.length) }, async () => {
      for (;;) {
        const index = next++;
        if (index >= blockNumbers.length) return;
        const blockNumber = blockNumbers[index]!;
        const block = await provider.getBlock(blockNumber);
        blocks.set(blockNumber, (block?.timestamp ?? 0) * 1000);
      }
    }));
    const times = new Map<number, number>();
    for (const ev of events) {
      if (!("args" in ev)) continue;
      times.set(Number(ev.args.version) + 1, blocks.get(ev.blockNumber)!);
    }
    return times;
  } catch {
    return null;
  }
}
