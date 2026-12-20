import assert from 'node:assert/strict';
import { describe, it } from 'node:test';
import { mkdtempSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { FeedClient, pushSnapshot } from '@accuard-tn/feed';
import type { FetchLike } from '@accuard-tn/feed';
import { buildSnapshot } from '@accuard-tn/filter';
import { attesterFromPrivateKey } from '@accuard-tn/format';
import { generatePrivateKey, privateKeyToAccount } from 'viem/accounts';
import { MemoryStore, createEdge } from '../src/core.ts';
import { encodeFeedKey, feedKeyMessage } from '../src/key.ts';

/*
 * The whole path with the real parts on both sides: the publisher's push, the edge, and the
 * firewall's FeedClient. Only the network is replaced, by calling the edge directly.
 */

const publisher = attesterFromPrivateKey(generatePrivateKey());
const PUSH = 'p'.repeat(40);
const DAY = 86_400;
const BASE = 'https://feed.test';
const LIVE = `${BASE}/live/v1/snapshot`;
const PUBLIC = `${BASE}/v1/snapshot`;

function world() {
  let now = Math.floor(Date.now() / 1000);
  const balances = new Map<string, bigint>();
  const seen: { url: string; authorization: string | null }[] = [];
  const edge = createEdge({
    publisher: publisher.address,
    delaySeconds: DAY,
    pushToken: PUSH,
    store: new MemoryStore(),
    minBalance: 10_000n * 10n ** 18n,
    balanceOf: async (a) => balances.get(a.toLowerCase()) ?? 0n,
    clock: () => now,
  });
  const fetch: FetchLike = async (input, init) => {
    const request = new Request(input as string, init);
    seen.push({ url: request.url, authorization: request.headers.get('authorization') });
    return edge.fetch(request);
  };
  const publish = async (sequence: number) => {
    const snapshot = await buildSnapshot([], { publisher, sequence, createdAt: now });
    return pushSnapshot({
      url: `${BASE}/v1/publish`,
      token: PUSH,
      body: `${JSON.stringify(snapshot)}\n`,
      fetch,
    });
  };
  const client = (urls: string[], keys?: Record<string, string>) => {
    const dir = mkdtempSync(join(tmpdir(), 'edge-e2e-'));
    return new FeedClient({
      urls,
      ...(keys ? { keys } : {}),
      publisher: publisher.address,
      snapshotPath: join(dir, 'snapshot.json'),
      statePath: join(dir, 'state.json'),
      clock: () => now,
      fetch,
    });
  };
  const holder = async (whole: bigint) => {
    const wallet = privateKeyToAccount(generatePrivateKey());
    balances.set(wallet.address.toLowerCase(), whole * 10n ** 18n);
    const signature = await wallet.signMessage({ message: feedKeyMessage(wallet.address, now) });
    return { wallet, key: encodeFeedKey({ address: wallet.address, issuedAt: now, signature }) };
  };
  return { publish, client, holder, balances, seen, advance: (s: number) => (now += s) };
}

describe('publisher to edge to firewall', () => {
  it('a holder’s firewall gets a snapshot at once; everyone else a day later', async () => {
    const w = world();
    assert.deepEqual(await w.publish(1), { ok: true, stored: true, sequence: 1 });
    const { key } = await w.holder(25_000n);

    const held = w.client([LIVE, PUBLIC], { [LIVE]: key });
    const first = await held.refresh();
    assert.equal(first.ok, true);
    assert.equal(held.filter?.info.sequence, 1);

    const open = w.client([PUBLIC]);
    assert.equal((await open.refresh()).ok, false);
    w.advance(DAY);
    assert.equal((await open.refresh()).ok, true);
    assert.equal(open.filter?.info.sequence, 1);

    await w.publish(2);
    await held.refresh();
    await open.refresh();
    assert.equal(held.filter?.info.sequence, 2);
    assert.equal(open.filter?.info.sequence, 1);
  });

  it('a firewall whose owner sold falls back to the public channel', async () => {
    const w = world();
    await w.publish(1);
    w.advance(DAY);
    await w.publish(2);
    const { key, wallet } = await w.holder(25_000n);
    w.balances.set(wallet.address.toLowerCase(), 0n);
    const client = w.client([LIVE, PUBLIC], { [LIVE]: key });
    const r = await client.refresh();
    assert.equal(r.ok, true);
    assert.equal(client.filter?.info.sequence, 1);
    assert.equal(r.ok && r.value.failures.length, 1);
  });

  it('sends the key to the live URL and to no other', async () => {
    const w = world();
    await w.publish(1);
    w.advance(DAY);
    const { key } = await w.holder(0n);
    await w.client([LIVE, PUBLIC], { [LIVE]: key }).refresh();
    const pulls = w.seen.filter((s) => !s.url.endsWith('/v1/publish'));
    assert.deepEqual(
      pulls.map((s) => [s.url, s.authorization]),
      [
        [LIVE, `Bearer ${key}`],
        [PUBLIC, null],
      ],
    );
  });

  it('refuses a key for a URL that is not listed', () => {
    const w = world();
    assert.throws(() => w.client([PUBLIC], { [LIVE]: 'k' }), TypeError);
  });

  it('a push with the wrong token is refused, and says why', async () => {
    const edge = createEdge({
      publisher: publisher.address,
      delaySeconds: 0,
      pushToken: PUSH,
      store: new MemoryStore(),
      minBalance: 1n,
      balanceOf: async () => 0n,
    });
    const snapshot = await buildSnapshot([], { publisher, sequence: 1 });
    const r = await pushSnapshot({
      url: `${BASE}/v1/publish`,
      token: 'w'.repeat(40),
      body: JSON.stringify(snapshot),
      fetch: (async (input, init) => edge.fetch(new Request(input as string, init))) as FetchLike,
    });
    assert.equal(r.ok, false);
    assert.match(r.ok ? '' : r.why, /401.*not the publisher/);
  });
});
