import {
  createTestClient,
  encodeFunctionData,
  http,
  parseAbi,
  publicActions,
  walletActions,
} from 'viem';
import type { Address, Hex, Proof } from '@accuard-tn/format';
import { anvilInstalled, startAnvil } from '../src/index.ts';
import type { AnvilInstance } from '../src/index.ts';
import { DrainVaultBytecode, TestTokenBytecode } from './bytecode.ts';

export const CAN_RUN = anvilInstalled();
export const SKIP_REASON = 'anvil not found: set ANVIL_PATH or install Foundry (getfoundry.sh)';
// CI sets REQUIRE_ANVIL=1: there a missing anvil is a failure, not a skip. (Node does not count
// a skipped suite in its "skipped" total, so a skip could otherwise pass unnoticed.)
if (process.env['REQUIRE_ANVIL'] === '1' && !CAN_RUN) throw new Error(SKIP_REASON);
export const CHAIN_ID = 46630;
export const UNIT = 10n ** 18n;

export const tokenAbi = parseAbi([
  'constructor()',
  'function mint(address to, uint256 amount)',
  'function approve(address spender, uint256 amount) returns (bool)',
  'function balanceOf(address) view returns (uint256)',
]);
export const vaultAbi = parseAbi([
  'constructor(address token, address attacker)',
  'function claimReward()',
  'function claimAirdrop() payable',
  'function ping() pure returns (bool)',
]);

// anvil's default test accounts (public mnemonic). Setup impersonates them, so no key is used.
export const DEPLOYER: Address = '0xf39fd6e51aad88f6f4ce6ab8827279cfffb92266';
export const VICTIM: Address = '0x70997970c51812dc3a79c54f6dd0d1ed7f4dcd3f';
export const ATTACKER: Address = '0x3c44cdddb6a900fa2b585dd299e03d12fa4293bc';
/** An account with tokens but no coin for gas. */
export const BROKE: Address = '0x00000000000000000000000000000000000b0b0e';

export function testClient(url: string) {
  return createTestClient({ mode: 'anvil', transport: http(url), pollingInterval: 20 })
    .extend(publicActions)
    .extend(walletActions);
}
export type Client = ReturnType<typeof testClient>;

export interface World {
  anvil: AnvilInstance;
  client: Client;
  token: Address;
  vault: Address;
}

async function deploy(client: Client, bytecode: Hex, args?: Hex): Promise<Address> {
  await client.impersonateAccount({ address: DEPLOYER });
  const hash = await client.sendTransaction({
    account: DEPLOYER,
    chain: null,
    data: args ? (`${bytecode}${args.slice(2)}` as Hex) : bytecode,
  });
  const receipt = await client.waitForTransactionReceipt({ hash });
  if (!receipt.contractAddress) throw new Error('deploy failed');
  return receipt.contractAddress.toLowerCase() as Address;
}

async function send(client: Client, from: Address, to: Address, data: Hex): Promise<void> {
  await client.impersonateAccount({ address: from });
  const hash = await client.sendTransaction({ account: from, chain: null, to, data });
  const receipt = await client.waitForTransactionReceipt({ hash });
  await client.stopImpersonatingAccount({ address: from });
  if (receipt.status !== 'success') throw new Error('setup transaction reverted');
}

/** A local chain with a token, a drain vault, and two victims that approved the vault. */
export async function buildWorld(): Promise<World> {
  const anvil = await startAnvil({ chainId: CHAIN_ID });
  try {
    return await populate(anvil);
  } catch (error) {
    await anvil.stop(); // never leave a node running behind a failed setup
    throw error;
  }
}

async function populate(anvil: AnvilInstance): Promise<World> {
  const client = testClient(anvil.url);
  for (const a of [DEPLOYER, VICTIM]) await client.setBalance({ address: a, value: 100n * UNIT });
  const token = await deploy(client, TestTokenBytecode);
  const ctorArgs = encodeFunctionData({
    abi: [{ type: 'function', name: 'x', inputs: vaultAbi[0].inputs, outputs: [] }],
    functionName: 'x',
    args: [token, ATTACKER],
  });
  const vault = await deploy(client, DrainVaultBytecode, `0x${ctorArgs.slice(10)}`);
  const mint = (to: Address) =>
    encodeFunctionData({ abi: tokenAbi, functionName: 'mint', args: [to, 1000n * UNIT] });
  const approve = encodeFunctionData({
    abi: tokenAbi,
    functionName: 'approve',
    args: [vault, 2n ** 256n - 1n],
  });
  await send(client, DEPLOYER, token, mint(VICTIM));
  await send(client, VICTIM, token, approve);

  // BROKE approves too, then its coin is taken away.
  await send(client, DEPLOYER, token, mint(BROKE));
  await client.setBalance({ address: BROKE, value: UNIT });
  await send(client, BROKE, token, approve);
  await client.setBalance({ address: BROKE, value: 0n });
  return { anvil, client, token, vault };
}

export async function proofFor(
  world: World,
  fields: Partial<Proof> & Pick<Proof, 'calldata' | 'expectedLoss'>,
): Promise<Proof> {
  return {
    chainId: CHAIN_ID,
    forkBlockNumber: (await world.client.getBlockNumber({ cacheTime: 0 })).toString(),
    from: VICTIM,
    to: world.vault,
    value: '0',
    ...fields,
  };
}

export const claimReward = encodeFunctionData({ abi: vaultAbi, functionName: 'claimReward' });
export const claimAirdrop = encodeFunctionData({ abi: vaultAbi, functionName: 'claimAirdrop' });
export const ping = encodeFunctionData({ abi: vaultAbi, functionName: 'ping' });
