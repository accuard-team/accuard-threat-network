import {
  createTestClient,
  decodeFunctionResult,
  encodeFunctionData,
  hexToBigInt,
  http,
  parseAbi,
  publicActions,
  toHex,
  walletActions,
} from 'viem';
import { proofSchema } from '@accuard-tn/format';
import type { Address, Hex, Proof } from '@accuard-tn/format';
import { startAnvil } from './anvil.ts';

const ERC20 = parseAbi(['function balanceOf(address) view returns (uint256)']);

export interface MeasuredLoss {
  token: Address | 'native';
  expected: string;
  before: string;
  after: string;
  /** before - after, net of the gas the victim paid. Negative if the victim gained. */
  loss: string;
}

export interface ProofResult {
  status: 'reproduced' | 'not-reproduced';
  /** Plain-words reason. */
  reason: string;
  tx: 'success' | 'reverted' | 'not-sent';
  measured: MeasuredLoss[];
  gasUsed?: string;
  /** Block the proof ran on top of. */
  forkBlockNumber: string;
}

/** The node was unusable for this proof (wrong chain, wrong block, not anvil, not local). */
export class ProofEnvironmentError extends Error {
  override name = 'ProofEnvironmentError';
}

/** Anything that can re-run a proof. The registry depends on this, not on anvil. */
export interface ProofVerifier {
  verify(proof: Proof): Promise<ProofResult>;
}

export interface LocalVerifyOptions {
  /** URL of a private anvil node already at `proof.forkBlockNumber`. Must be loopback. */
  rpcUrl: string;
  /** Accept a measured loss this many basis points below the expected one. Default 0. */
  toleranceBps?: number;
  /** Per-request timeout. Default 15 s. */
  timeoutMs?: number;
}

function isLoopback(url: string): boolean {
  let host: string;
  try {
    host = new URL(url).hostname;
  } catch {
    return false;
  }
  return host === '127.0.0.1' || host === 'localhost' || host === '[::1]';
}

/**
 * Re-run a proof on a private anvil node that is already at the proof's block, and measure what
 * the victim really loses. The node is restored afterwards (evm_snapshot / evm_revert), so the
 * same node can check many proofs at the same block.
 *
 * The transaction is sent as `from` by impersonation. If `from` cannot pay the gas, its balance
 * is raised by exactly the shortfall before the "before" balances are read, and the gas the
 * victim pays is added back, so neither shows up as loss. `value` is never topped up: a proof
 * that needs coin `from` did not have at that block does not reproduce.
 */
export async function verifyProof(
  untrusted: unknown,
  options: LocalVerifyOptions,
): Promise<ProofResult> {
  const proof = proofSchema.parse(untrusted);
  if (!isLoopback(options.rpcUrl)) {
    throw new ProofEnvironmentError(
      'refusing a non-local RPC: proofs impersonate accounts and must run on a private anvil',
    );
  }
  const tolerance = BigInt(options.toleranceBps ?? 0);
  if (tolerance < 0n || tolerance > 10_000n) throw new RangeError('toleranceBps out of range');

  const client = createTestClient({
    mode: 'anvil',
    transport: http(options.rpcUrl, { timeout: options.timeoutMs ?? 15_000, retryCount: 0 }),
    // anvil mines on send; poll fast for the receipt
    pollingInterval: 20,
  })
    .extend(publicActions)
    .extend(walletActions);

  // Untyped escape hatch for the two standard calls the anvil-typed client does not list.
  const rpc = client.request as unknown as (args: {
    method: string;
    params?: unknown[];
  }) => Promise<unknown>;
  const version = await rpc({ method: 'web3_clientVersion' });
  if (typeof version !== 'string' || !version.toLowerCase().startsWith('anvil')) {
    throw new ProofEnvironmentError(`not an anvil node (${String(version)})`);
  }
  const chainId = await client.getChainId();
  if (chainId !== proof.chainId) {
    throw new ProofEnvironmentError(`node is chain ${chainId}, proof is for ${proof.chainId}`);
  }
  const head = await client.getBlockNumber({ cacheTime: 0 });
  if (head !== BigInt(proof.forkBlockNumber)) {
    throw new ProofEnvironmentError(
      `node is at block ${head}, proof is for ${proof.forkBlockNumber}`,
    );
  }

  const victim = proof.victim ?? proof.from;
  const from = proof.from;
  const value = BigInt(proof.value);

  const balanceOf = async (token: Address | 'native'): Promise<bigint> => {
    if (token === 'native') return client.getBalance({ address: victim });
    const data = await client.call({
      to: token,
      data: encodeFunctionData({ abi: ERC20, functionName: 'balanceOf', args: [victim] }),
    });
    if (!data.data) throw new Error(`balanceOf returned nothing on ${token}`);
    return decodeFunctionResult({ abi: ERC20, functionName: 'balanceOf', data: data.data });
  };

  const snapshot = await client.snapshot();
  await client.impersonateAccount({ address: from });
  try {
    const fromBalance = await client.getBalance({ address: from });
    if (fromBalance < value) {
      return notReproduced(proof, 'not-sent', [], '`from` cannot afford `value` at that block');
    }

    let gas: bigint;
    try {
      // No fee fields: the node estimates as if gas were free, so a gas shortfall is not
      // mistaken for a revert.
      const estimate = await rpc({
        method: 'eth_estimateGas',
        params: [{ from, to: proof.to, value: toHex(value), data: proof.calldata }],
      });
      gas = hexToBigInt(estimate as Hex);
    } catch {
      return notReproduced(proof, 'reverted', [], 'the transaction reverts');
    }
    const block = await client.getBlock();
    const maxFeePerGas = (block.baseFeePerGas ?? 0n) * 2n;
    const gasBudget = gas * maxFeePerGas;
    if (fromBalance - value < gasBudget) {
      await client.setBalance({ address: from, value: value + gasBudget });
    }

    const tokens = proof.expectedLoss.map((l) => l.token);
    const before = await Promise.all(tokens.map(balanceOf));

    const hash = await client.sendTransaction({
      account: from,
      chain: null,
      to: proof.to,
      value,
      data: proof.calldata as Hex,
      gas,
      maxFeePerGas,
      maxPriorityFeePerGas: 0n,
    });
    const receipt = await client.waitForTransactionReceipt({ hash, timeout: 30_000 });
    const after = await Promise.all(tokens.map(balanceOf));
    const gasPaid = victim === from ? receipt.gasUsed * receipt.effectiveGasPrice : 0n;

    const measured: MeasuredLoss[] = proof.expectedLoss.map((l, i) => {
      let loss = before[i]! - after[i]!;
      if (l.token === 'native') loss -= gasPaid;
      return {
        token: l.token,
        expected: l.amount,
        before: before[i]!.toString(),
        after: after[i]!.toString(),
        loss: loss.toString(),
      };
    });
    if (receipt.status !== 'success') {
      return notReproduced(proof, 'reverted', measured, 'the transaction reverts');
    }
    const short = measured.filter(
      (m) => BigInt(m.loss) * 10_000n < BigInt(m.expected) * (10_000n - tolerance),
    );
    const base = { tx: 'success' as const, measured, gasUsed: receipt.gasUsed.toString() };
    if (short.length > 0) {
      const what = short.map((m) => `${m.token}: lost ${m.loss}, claimed ${m.expected}`);
      return {
        ...base,
        status: 'not-reproduced',
        reason: `loss smaller than claimed (${what.join('; ')})`,
        forkBlockNumber: proof.forkBlockNumber,
      };
    }
    return {
      ...base,
      status: 'reproduced',
      reason: 'the victim lost at least the claimed amount of every listed token',
      forkBlockNumber: proof.forkBlockNumber,
    };
  } finally {
    await client.stopImpersonatingAccount({ address: from }).catch(() => undefined);
    await client.revert({ id: snapshot });
  }
}

function notReproduced(
  proof: Proof,
  tx: ProofResult['tx'],
  measured: MeasuredLoss[],
  reason: string,
): ProofResult {
  return { status: 'not-reproduced', tx, measured, reason, forkBlockNumber: proof.forkBlockNumber };
}

export interface ForkVerifierOptions {
  /** Upstream RPC to fork from, e.g. https://rpc.mainnet.chain.robinhood.com */
  forkUrl: string;
  anvilBinary?: string;
  toleranceBps?: number;
  timeoutMs?: number;
}

/**
 * Verifies each proof on a fresh private anvil fork at the proof's block. The upstream RPC sees
 * state reads for the accounts involved, not the proof itself; use your own node if that matters.
 */
export class ForkProofVerifier implements ProofVerifier {
  readonly #options: ForkVerifierOptions;
  constructor(options: ForkVerifierOptions) {
    this.#options = options;
  }

  async verify(untrusted: Proof): Promise<ProofResult> {
    const proof = proofSchema.parse(untrusted);
    const anvil = await startAnvil({
      forkUrl: this.#options.forkUrl,
      forkBlockNumber: BigInt(proof.forkBlockNumber),
      ...(this.#options.anvilBinary ? { binary: this.#options.anvilBinary } : {}),
    });
    try {
      return await verifyProof(proof, {
        rpcUrl: anvil.url,
        ...(this.#options.toleranceBps !== undefined
          ? { toleranceBps: this.#options.toleranceBps }
          : {}),
        ...(this.#options.timeoutMs !== undefined ? { timeoutMs: this.#options.timeoutMs } : {}),
      });
    } finally {
      await anvil.stop();
    }
  }
}

/** Verifies proofs against one local anvil node you control (tests, batch checks at one block). */
export class LocalProofVerifier implements ProofVerifier {
  readonly #options: LocalVerifyOptions;
  constructor(options: LocalVerifyOptions) {
    this.#options = options;
  }
  verify(proof: Proof): Promise<ProofResult> {
    return verifyProof(proof, this.#options);
  }
}
