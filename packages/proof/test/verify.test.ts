import assert from 'node:assert/strict';
import { after, before, describe, test } from 'node:test';
import {
  ForkProofVerifier,
  LocalProofVerifier,
  ProofEnvironmentError,
  verifyProof,
} from '../src/index.ts';
import {
  BROKE,
  CAN_RUN,
  CHAIN_ID,
  SKIP_REASON,
  UNIT,
  VICTIM,
  buildWorld,
  claimAirdrop,
  claimReward,
  ping,
  proofFor,
} from './fixture.ts';
import type { World } from './fixture.ts';

describe(
  'proof verification on a local anvil chain',
  { skip: CAN_RUN ? false : SKIP_REASON },
  () => {
    let world: World;
    before(async () => {
      world = await buildWorld();
    });
    after(async () => {
      await world?.anvil.stop();
    });

    test('a drain reproduces, with the measured loss', async () => {
      const proof = await proofFor(world, {
        calldata: claimReward,
        expectedLoss: [{ token: world.token, amount: (1000n * UNIT).toString() }],
      });
      const result = await verifyProof(proof, { rpcUrl: world.anvil.url });
      assert.equal(result.status, 'reproduced', result.reason);
      assert.equal(result.tx, 'success');
      assert.equal(result.measured[0]!.loss, (1000n * UNIT).toString());
      assert.equal(result.measured[0]!.after, '0');
    });

    test('the node is left as it was: the same proof reproduces twice', async () => {
      const proof = await proofFor(world, {
        calldata: claimReward,
        expectedLoss: [{ token: world.token, amount: '1' }],
      });
      const block = await world.client.getBlockNumber({ cacheTime: 0 });
      const verifier = new LocalProofVerifier({ rpcUrl: world.anvil.url });
      assert.equal((await verifier.verify(proof)).status, 'reproduced');
      assert.equal((await verifier.verify(proof)).status, 'reproduced');
      assert.equal(await world.client.getBlockNumber({ cacheTime: 0 }), block);
    });

    test('an honest call does not reproduce a claimed loss', async () => {
      const proof = await proofFor(world, {
        calldata: ping,
        expectedLoss: [{ token: world.token, amount: '1' }],
      });
      const result = await verifyProof(proof, { rpcUrl: world.anvil.url });
      assert.equal(result.status, 'not-reproduced');
      assert.equal(result.tx, 'success');
      assert.equal(result.measured[0]!.loss, '0');
      assert.match(result.reason, /smaller than claimed/);
    });

    test('an overstated loss does not reproduce; tolerance is explicit', async () => {
      const proof = await proofFor(world, {
        calldata: claimReward,
        expectedLoss: [{ token: world.token, amount: (1010n * UNIT).toString() }],
      });
      assert.equal(
        (await verifyProof(proof, { rpcUrl: world.anvil.url })).status,
        'not-reproduced',
      );
      // 1000 of 1010 is 99.0%: passes with a 1% tolerance
      const loose = await verifyProof(proof, { rpcUrl: world.anvil.url, toleranceBps: 100 });
      assert.equal(loose.status, 'reproduced');
    });

    test('a native drain reproduces, and gas is not counted as loss', async () => {
      const proof = await proofFor(world, {
        calldata: claimAirdrop,
        value: UNIT.toString(),
        expectedLoss: [{ token: 'native', amount: UNIT.toString() }],
      });
      const result = await verifyProof(proof, { rpcUrl: world.anvil.url });
      assert.equal(result.status, 'reproduced', result.reason);
      assert.equal(result.measured[0]!.loss, UNIT.toString());
    });

    test('a reverting transaction does not reproduce', async () => {
      const proof = await proofFor(world, {
        to: world.token, // the token has no claimAirdrop(): reverts
        calldata: claimAirdrop,
        expectedLoss: [{ token: world.token, amount: '1' }],
      });
      const result = await verifyProof(proof, { rpcUrl: world.anvil.url });
      assert.equal(result.status, 'not-reproduced');
      assert.equal(result.tx, 'reverted');
    });

    test('a victim with no coin for gas still reproduces (shortfall topped up, not counted)', async () => {
      const proof = await proofFor(world, {
        from: BROKE,
        calldata: claimReward,
        expectedLoss: [{ token: world.token, amount: (1000n * UNIT).toString() }],
      });
      const result = await verifyProof(proof, { rpcUrl: world.anvil.url });
      assert.equal(result.status, 'reproduced', result.reason);
      assert.equal(await world.client.getBalance({ address: BROKE }), 0n);
    });

    test('value the sender never had is not topped up', async () => {
      const proof = await proofFor(world, {
        from: BROKE,
        calldata: claimAirdrop,
        value: UNIT.toString(),
        expectedLoss: [{ token: 'native', amount: UNIT.toString() }],
      });
      const result = await verifyProof(proof, { rpcUrl: world.anvil.url });
      assert.equal(result.status, 'not-reproduced');
      assert.equal(result.tx, 'not-sent');
    });

    test('wrong block or wrong chain is an environment error, not a verdict', async () => {
      const proof = await proofFor(world, {
        calldata: claimReward,
        expectedLoss: [{ token: world.token, amount: '1' }],
      });
      await assert.rejects(
        verifyProof({ ...proof, forkBlockNumber: '1' }, { rpcUrl: world.anvil.url }),
        ProofEnvironmentError,
      );
      await assert.rejects(
        verifyProof({ ...proof, chainId: 4663 }, { rpcUrl: world.anvil.url }),
        ProofEnvironmentError,
      );
    });

    test('a fresh fork at the proof block reproduces (fork path)', async () => {
      const proof = await proofFor(world, {
        calldata: claimReward,
        expectedLoss: [{ token: world.token, amount: (1000n * UNIT).toString() }],
      });
      // The local chain stands in for Robinhood Chain as the upstream.
      const verifier = new ForkProofVerifier({ forkUrl: world.anvil.url });
      const result = await verifier.verify(proof);
      assert.equal(result.status, 'reproduced', result.reason);
      assert.equal(result.forkBlockNumber, proof.forkBlockNumber);
    });
  },
);

describe('proof verification safety (no anvil needed)', () => {
  const proof = {
    chainId: CHAIN_ID,
    forkBlockNumber: '1',
    from: VICTIM,
    to: VICTIM,
    value: '0',
    calldata: '0x',
    expectedLoss: [{ token: 'native', amount: '1' }],
  };
  test('refuses a non-local RPC before sending anything', async () => {
    let called = false;
    const original = globalThis.fetch;
    globalThis.fetch = (() => {
      called = true;
      throw new Error('network used');
    }) as typeof fetch;
    try {
      await assert.rejects(
        verifyProof(proof, { rpcUrl: 'https://rpc.mainnet.chain.robinhood.com' }),
        /non-local RPC/,
      );
    } finally {
      globalThis.fetch = original;
    }
    assert.equal(called, false);
  });
  test('refuses malformed proofs', async () => {
    await assert.rejects(verifyProof({ ...proof, extra: 1 }, { rpcUrl: 'http://127.0.0.1:1' }));
    await assert.rejects(
      verifyProof({ ...proof, expectedLoss: [] }, { rpcUrl: 'http://127.0.0.1:1' }),
    );
  });
});
