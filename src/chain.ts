import { Contract, JsonRpcProvider } from "ethers";
import { config } from "./config.js";
import { parseTarId } from "./registry.js";

// The part of the TAR contract interface (ITAR) the verifier needs.
const TAR_ABI = [
  "function getChecksum(uint256 version) view returns (bytes32)",
  "function totalVersions() view returns (uint256)",
];

const provider = new JsonRpcProvider(config.chainRpc, undefined, { staticNetwork: true });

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
