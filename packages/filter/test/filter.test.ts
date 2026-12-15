import assert from 'node:assert/strict';
import { randomBytes } from 'node:crypto';
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { after, describe, test } from 'node:test';
import { generatePrivateKey } from 'viem/accounts';
import { attesterFromPrivateKey } from '@drawlet-tn/format';
import {
  BloomFilter,
  LocalFilter,
  SnapshotError,
  bloomParams,
  buildSnapshot,
  expectedFalsePositiveRate,
} from '../src/index.ts';
import type { Snapshot } from '../src/index.ts';
import {
  BAD,
  DAY,
  DELEGATE,
  FAKE,
  OTHER,
  PAYLOAD,
  REAL,
  T0,
  TOOL,
  publisher,
  sampleRecords,
} from './helpers.ts';

const dir = mkdtempSync(join(tmpdir(), 'tn-filter-'));
after(() => rmSync(dir, { recursive: true, force: true }));
const NOW = T0 + DAY;
const clock = () => NOW;
let n = 0;
function save(s: unknown): string {
  const p = join(dir, `snap-${n++}.json`);
  writeFileSync(p, JSON.stringify(s));
  return p;
}
const build = async (o: Partial<Parameters<typeof buildSnapshot>[1]> = {}) =>
  buildSnapshot(await sampleRecords(), { publisher, sequence: 1, createdAt: NOW, ...o });

describe('local filter lookups', () => {
  test('every threat type is found, and only active records are in the snapshot', async () => {
    const f = await LocalFilter.load(save(await build()), publisher.address, { clock });
    assert.deepEqual(
      { ...f.info, createdAt: 0, expiresAt: 0, publisher: '' },
      {
        sequence: 1,
        createdAt: 0,
        expiresAt: 0,
        publisher: '',
        addresses: 1,
        delegates: 1,
        fakeTickers: 1,
        payloads: 1,
        tools: 1,
      },
    );

    const bad = f.checkAddress(BAD.toUpperCase().replace('0X', '0x'), 4663);
    assert.equal(bad.flagged, true);
    assert.equal(bad.hits[0]!.type, 'bad-address');
    assert.equal(bad.hits[0]!.certainty, 'exact');
    assert.equal(f.checkAddress(BAD, 46630).flagged, false, 'flags are per chain');

    assert.equal(f.checkAddress(DELEGATE, 4663).hits[0]!.type, 'malicious-7702-delegate');
    const fake = f.checkAddress(FAKE, 4663).hits[0]!;
    assert.equal(fake.type, 'fake-ticker');
    assert.equal(fake.imitates, REAL);
    assert.equal(fake.imitatesSymbol, 'TSLA');
    assert.equal(fake.disputed, true, 'disputed flags stay, marked as disputed');

    assert.equal(f.checkAddress(OTHER, 4663).flagged, false, 'unconfirmed is not shipped');
    assert.equal(f.checkAddress(OTHER, 46630).flagged, false, 'overturned is not shipped');
    assert.equal(f.checkAddress(REAL, 4663).flagged, false);
  });

  test('payloads: exact, reworded variant, and unrelated text', async () => {
    const f = await LocalFilter.load(save(await build()), publisher.address, { clock });
    const exact = f.checkPayload(PAYLOAD.toUpperCase());
    assert.equal(exact.hits[0]!.certainty, 'exact');
    const variant = f.checkPayload(PAYLOAD.replace('USDC', 'WETH'));
    assert.equal(variant.flagged, true);
    assert.equal(variant.hits[0]!.certainty, 'similar');
    assert.equal(variant.hits[0]!.distance, 5);
    assert.equal(f.checkPayload('gm, what a great day to ship code').flagged, false);
  });

  test('tools: exact and lightly reworded descriptions', async () => {
    const f = await LocalFilter.load(save(await build()), publisher.address, { clock });
    assert.equal(f.checkTool(TOOL).hits[0]!.certainty, 'exact');
    const renamed = f.checkTool({ ...TOOL, name: 'price_lookup', inputSchema: {} });
    assert.equal(renamed.flagged, true);
    assert.equal(renamed.hits[0]!.certainty, 'similar');
    assert.equal(
      f.checkTool({ name: 'get_price', description: 'Returns the price of a token in USD.' })
        .flagged,
      false,
    );
  });

  test('bloom-only: probable hits with the stated false-positive rate', async () => {
    const s = await build({ addressMode: 'bloom' });
    assert.equal(s.addresses.exact, undefined);
    const f = await LocalFilter.load(save(s), publisher.address, { clock });
    const hit = f.checkAddress(BAD, 4663).hits[0]!;
    assert.equal(hit.certainty, 'probable');
    assert.equal(hit.falsePositiveRate, 0.001);
  });

  test('exact-only: no bloom filter shipped', async () => {
    const s = await build({ addressMode: 'exact' });
    assert.equal(s.addresses.bloom, undefined);
    const f = await LocalFilter.load(save(s), publisher.address, { clock });
    assert.equal(f.checkAddress(BAD, 4663).flagged, true);
  });

  test('a lower threshold can be chosen by the client', async () => {
    const f = await LocalFilter.load(save(await build()), publisher.address, {
      clock,
      fuzzyThreshold: 2,
    });
    assert.equal(f.checkPayload(PAYLOAD.replace('USDC', 'WETH')).flagged, false);
  });
});

describe('snapshot trust checks', () => {
  test('refuses a snapshot from another publisher, or re-signed by another key', async () => {
    const s = await build();
    const p = save(s);
    const mallory = attesterFromPrivateKey(generatePrivateKey());
    await assert.rejects(LocalFilter.load(p, mallory.address, { clock }), /another publisher/);
    const forged = await buildSnapshot(await sampleRecords(), {
      publisher: mallory,
      sequence: 9,
      createdAt: NOW,
    });
    await assert.rejects(
      LocalFilter.load(save({ ...forged, publisher: publisher.address }), publisher.address, {
        clock,
      }),
      /bad snapshot signature/,
    );
  });

  test('any edit breaks the signature (removing a flag, flipping a bloom bit)', async () => {
    const s = await build();
    const removed = { ...s, delegates: [] };
    await assert.rejects(
      LocalFilter.load(save(removed), publisher.address, { clock }),
      /signature/,
    );
    const bits = Buffer.from(s.addresses.bloom!.bits, 'base64');
    bits[0]! ^= 1;
    const flipped = {
      ...s,
      addresses: {
        ...s.addresses,
        bloom: { ...s.addresses.bloom!, bits: bits.toString('base64') },
      },
    };
    await assert.rejects(
      LocalFilter.load(save(flipped), publisher.address, { clock }),
      /signature/,
    );
  });

  test('unknown keys and malformed files are refused before any signature work', async () => {
    const s = await build();
    await assert.rejects(
      LocalFilter.load(save({ ...s, extra: true }), publisher.address, { clock }),
      SnapshotError,
    );
    const p = join(dir, 'garbage.json');
    writeFileSync(p, '{not json');
    await assert.rejects(LocalFilter.load(p, publisher.address, { clock }), /not valid JSON/);
    await assert.rejects(
      LocalFilter.load(save(s), publisher.address, { clock, maxBytes: 10 }),
      /too large/,
    );
  });

  test('expiry: refused when expired or from the future, and stops answering mid-use', async () => {
    const s = await build({ ttlSeconds: DAY });
    const p = save(s);
    await assert.rejects(
      LocalFilter.load(p, publisher.address, { clock: () => NOW + DAY }),
      /expired/,
    );
    await assert.rejects(
      LocalFilter.load(p, publisher.address, { clock: () => NOW - 3600 }),
      /future/,
    );
    let now = NOW;
    const f = await LocalFilter.load(p, publisher.address, { clock: () => now });
    assert.equal(f.checkAddress(BAD, 4663).flagged, true);
    now = NOW + DAY;
    assert.throws(() => f.checkAddress(BAD, 4663), /expired/);
    assert.throws(() => f.checkPayload('x'), /expired/);
  });

  test('entries past their own expiry are ignored even in a live snapshot', async () => {
    const s = await build({ ttlSeconds: 60 * DAY });
    const f = await LocalFilter.load(save(s), publisher.address, { clock: () => T0 + 31 * DAY });
    assert.equal(f.checkAddress(DELEGATE, 4663).flagged, false);
    assert.equal(f.checkPayload(PAYLOAD).flagged, false);
  });

  test('rollback protection: lower sequence refused, same sequence with other content refused', async () => {
    const statePath = join(dir, 'filter-state.json');
    const s5 = await build({ sequence: 5 });
    const s4 = await build({ sequence: 4 });
    const s5b = await build({ sequence: 5, ttlSeconds: 2 * DAY });
    await LocalFilter.load(save(s5), publisher.address, { clock, statePath });
    await LocalFilter.load(save(s5), publisher.address, { clock, statePath }); // same file again: fine
    await assert.rejects(
      LocalFilter.load(save(s4), publisher.address, { clock, statePath }),
      /rollback/,
    );
    await assert.rejects(
      LocalFilter.load(save(s5b), publisher.address, { clock, statePath }),
      /two different/,
    );
    const state = JSON.parse(readFileSync(statePath, 'utf8')) as Record<
      string,
      { sequence: number }
    >;
    assert.equal(state[publisher.address]!.sequence, 5);
    await assert.rejects(
      LocalFilter.load(save(s4), publisher.address, { clock, minSequence: 5 }),
      /older/,
    );
  });
});

describe('bloom filter', () => {
  test('sizing follows the formula', () => {
    const p = bloomParams(10_000, 0.001);
    assert.equal(p.k, 10);
    assert.ok(Math.abs(p.m / 10_000 - 14.38) < 0.1);
    assert.ok(Math.abs(expectedFalsePositiveRate(p, 10_000) - 0.001) < 0.0002);
  });

  test('no false negatives, and the measured false-positive rate is near the target', () => {
    const n = 5000;
    const p = bloomParams(n, 0.01);
    const f = new BloomFilter(p);
    const keys = Array.from({ length: n }, () => `4663:0x${randomBytes(20).toString('hex')}`);
    for (const k of keys) f.add(k);
    assert.ok(keys.every((k) => f.has(k)));
    let fp = 0;
    const trials = 50_000;
    for (let i = 0; i < trials; i++) if (f.has(`4663:0x${randomBytes(20).toString('hex')}`)) fp++;
    const rate = fp / trials;
    assert.ok(rate < 0.02, `false-positive rate ${rate} is over twice the 1% target`);
  });

  test('an empty set still makes a valid snapshot', async () => {
    const s: Snapshot = await buildSnapshot([], { publisher, sequence: 1, createdAt: NOW });
    const f = await LocalFilter.load(save(s), publisher.address, { clock });
    assert.equal(f.checkAddress(BAD, 4663).flagged, false);
  });
});
