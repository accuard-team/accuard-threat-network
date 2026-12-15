import assert from 'node:assert/strict';
import { after, before, describe, test } from 'node:test';
import { generatePrivateKey } from 'viem/accounts';
import { attesterFromPrivateKey, signRecord } from '@accuard-tn/format';
import { LocalProofVerifier } from '@accuard-tn/proof';
// The proof package's test chain: a token, a drain vault and a victim that approved it.
import {
  CAN_RUN,
  CHAIN_ID,
  SKIP_REASON,
  UNIT,
  buildWorld,
  claimReward,
  ping,
  proofFor,
} from '../../proof/test/fixture.ts';
import type { World } from '../../proof/test/fixture.ts';
import { Registry } from '../src/index.ts';

describe('registry with a real proof verifier', { skip: CAN_RUN ? false : SKIP_REASON }, () => {
  let world: World;
  before(async () => {
    world = await buildWorld();
  });
  after(async () => {
    await world?.anvil.stop();
  });

  test('a drain proof confirms on its own; an honest one is rejected', async () => {
    const now = Math.floor(Date.now() / 1000);
    const reporter = attesterFromPrivateKey(generatePrivateKey());
    const reg = new Registry({
      path: ':memory:',
      verifier: new LocalProofVerifier({ rpcUrl: world.anvil.url }),
    });
    const draft = () => ({
      type: 'bad-address' as const,
      chainId: CHAIN_ID,
      firstSeen: now,
      expiresAt: now + 30 * 86_400,
      severity: 'critical' as const,
      source: 'report' as const,
      subject: { address: world.vault, kind: 'contract' as const, evidence: 'claimReward drains' },
    });
    const drain = await signRecord(
      {
        ...draft(),
        proof: await proofFor(world, {
          calldata: claimReward,
          expectedLoss: [{ token: world.token, amount: (1000n * UNIT).toString() }],
        }),
      },
      reporter,
    );
    const honest = await signRecord(
      {
        ...draft(),
        severity: 'high',
        proof: await proofFor(world, {
          calldata: ping,
          expectedLoss: [{ token: world.token, amount: '1' }],
        }),
      },
      reporter,
    );
    const a = await reg.submit(drain);
    const b = await reg.submit(honest);
    assert.ok(a.ok && b.ok);
    assert.equal(a.value.status, 'confirmed');
    assert.equal(a.value.proof!.measured[0]!.loss, (1000n * UNIT).toString());
    assert.equal(b.value.status, 'rejected');
    // the measured numbers are in the log
    const confirmedEntry = reg.logEntries().find((e) => e.kind === 'confirmed')!;
    assert.match(JSON.stringify(confirmedEntry.body), /"loss":"1000000000000000000000"/);
    reg.close();
  });
});
