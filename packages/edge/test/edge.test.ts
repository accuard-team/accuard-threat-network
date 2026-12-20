import assert from 'node:assert/strict';
import { describe, it } from 'node:test';
import { LocalFilter, buildSnapshot } from '@accuard-tn/filter';
import { attesterFromPrivateKey } from '@accuard-tn/format';
import type { Address } from '@accuard-tn/format';
import { mkdtempSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { generatePrivateKey, privateKeyToAccount } from 'viem/accounts';
import { EDGE_PATHS, MemoryStore, createEdge } from '../src/core.ts';
import { KEY_PREFIX, encodeFeedKey, feedKeyMessage } from '../src/key.ts';

const publisher = attesterFromPrivateKey(generatePrivateKey());
const impostor = attesterFromPrivateKey(generatePrivateKey());
const PUSH = 'p'.repeat(40);
const DAY = 86_400;
const MIN = 10_000n * 10n ** 18n;
const T0 = 1_800_000_000;
const TOKEN = '0x00000000000000000000000000000000000000AA' as Address;

function setup(delaySeconds = DAY) {
  const store = new MemoryStore();
  const balances = new Map<string, bigint>();
  const chain = { down: false, reads: 0 };
  let now = T0;
  const edge = createEdge({
    publisher: publisher.address,
    delaySeconds,
    pushToken: PUSH,
    store,
    minBalance: MIN,
    token: { symbol: 'TKN', address: TOKEN, chainId: 4663, decimals: 18 },
    balanceOf: async (address: Address) => {
      if (chain.down) throw new Error('rpc down');
      chain.reads++;
      return balances.get(address.toLowerCase()) ?? 0n;
    },
    clock: () => now,
  });
  const call = (path: string, init: RequestInit = {}) =>
    edge.fetch(new Request(`https://feed.test${path}`, init));
  return {
    store,
    balances,
    chain,
    call,
    advance: (seconds: number) => (now += seconds),
    now: () => now,
  };
}

type Kit = ReturnType<typeof setup>;

const snapshot = (sequence: number, createdAt: number, signer = publisher, ttlSeconds = 7 * DAY) =>
  buildSnapshot([], { publisher: signer, sequence, createdAt, ttlSeconds });

const push = (kit: Kit, body: unknown, token = PUSH) =>
  kit.call(EDGE_PATHS.publish, {
    method: 'PUT',
    headers: { authorization: `Bearer ${token}`, 'content-type': 'application/json' },
    body: typeof body === 'string' ? body : JSON.stringify(body),
  });

async function holderKey(kit: Kit, whole: bigint, issuedAt = kit.now()) {
  const wallet = privateKeyToAccount(generatePrivateKey());
  kit.balances.set(wallet.address.toLowerCase(), whole * 10n ** 18n);
  const signature = await wallet.signMessage({ message: feedKeyMessage(wallet.address, issuedAt) });
  return { wallet, key: encodeFeedKey({ address: wallet.address, issuedAt, signature }) };
}

// eslint-disable-next-line @typescript-eslint/no-explicit-any
const body = async (res: Response): Promise<any> => res.json();

const live = (kit: Kit, key?: string, path: string = EDGE_PATHS.liveSnapshot) =>
  kit.call(path, key ? { headers: { authorization: `Bearer ${key}` } } : {});

describe('publishing', () => {
  it('stores a snapshot the publisher signed', async () => {
    const kit = setup();
    const res = await push(kit, await snapshot(1, T0));
    assert.equal(res.status, 200);
    assert.deepEqual(await res.json(), { ok: true, stored: true, sequence: 1 });
    assert.equal(kit.store.size, 1);
  });

  it('refuses a push without the token, however well signed', async () => {
    const kit = setup();
    assert.equal((await push(kit, await snapshot(1, T0), 'x'.repeat(40))).status, 401);
    assert.equal((await push(kit, await snapshot(1, T0), '')).status, 401);
    assert.equal(kit.store.size, 0);
  });

  it('refuses a snapshot signed by anyone else, even with the token', async () => {
    const kit = setup();
    // Signed by an impostor and honest about it.
    assert.equal((await push(kit, await snapshot(1, T0, impostor))).status, 403);
    // Signed by an impostor, claiming to be the publisher.
    const forged = { ...(await snapshot(1, T0, impostor)), publisher: publisher.address };
    assert.equal((await push(kit, forged)).status, 403);
    // The publisher's snapshot, changed after signing.
    const changed = { ...(await snapshot(1, T0)), expiresAt: T0 + 30 * DAY };
    assert.equal((await push(kit, changed)).status, 403);
    assert.equal(kit.store.size, 0);
  });

  it('refuses a rollback, an expired snapshot and one dated ahead', async () => {
    const kit = setup();
    await push(kit, await snapshot(5, T0));
    assert.equal((await push(kit, await snapshot(4, T0))).status, 409);
    assert.equal((await push(kit, await snapshot(5, T0 + 1))).status, 409);
    assert.equal((await push(kit, await snapshot(6, T0 - 8 * DAY))).status, 409);
    assert.equal((await push(kit, await snapshot(6, T0 + 3600))).status, 409);
    assert.equal(kit.store.size, 1);
  });

  it('takes the same snapshot twice without storing it twice', async () => {
    const kit = setup();
    const snap = await snapshot(1, T0);
    await push(kit, snap);
    const again = await push(kit, snap);
    assert.deepEqual(await again.json(), { ok: true, stored: false, sequence: 1 });
    assert.equal(kit.store.size, 1);
  });

  it('refuses what is not a snapshot', async () => {
    const kit = setup();
    assert.equal((await push(kit, 'not json')).status, 400);
    assert.equal((await push(kit, { sequence: 1 })).status, 400);
    assert.equal((await kit.call(EDGE_PATHS.publish)).status, 405);
  });
});

describe('the public channel', () => {
  it('has nothing until a snapshot is a day old, then serves it', async () => {
    const kit = setup();
    await push(kit, await snapshot(1, T0));
    assert.equal((await kit.call(EDGE_PATHS.snapshot)).status, 503);
    kit.advance(DAY - 1);
    assert.equal((await kit.call(EDGE_PATHS.snapshot)).status, 503);
    kit.advance(1);
    const res = await kit.call(EDGE_PATHS.snapshot);
    assert.equal(res.status, 200);
    assert.equal((await body(res)).sequence, 1);
    assert.match(res.headers.get('cache-control') ?? '', /public/);
  });

  it('runs a day behind the live channel', async () => {
    const kit = setup();
    const { key } = await holderKey(kit, 50_000n);
    await push(kit, await snapshot(1, T0));
    kit.advance(DAY);
    await push(kit, await snapshot(2, kit.now()));
    kit.advance(3600);
    assert.equal((await body(await kit.call(EDGE_PATHS.snapshot))).sequence, 1);
    assert.equal((await body(await live(kit, key))).sequence, 2);
    kit.advance(DAY - 3600);
    assert.equal((await body(await kit.call(EDGE_PATHS.snapshot))).sequence, 2);
  });

  it('does not let the publisher backdate a snapshot past the delay', async () => {
    const kit = setup();
    // Dated two days ago, but it reached the edge now.
    await push(kit, await snapshot(1, T0 - 2 * DAY));
    assert.equal((await kit.call(EDGE_PATHS.snapshot)).status, 503);
  });

  it('serves exactly the bytes a firewall will accept', async () => {
    const kit = setup(0);
    await push(kit, await snapshot(3, T0));
    const res = await kit.call(EDGE_PATHS.snapshot);
    const dir = mkdtempSync(join(tmpdir(), 'edge-'));
    const file = join(dir, 'snapshot.json');
    writeFileSync(file, await res.text(), { mode: 0o600 });
    const filter = await LocalFilter.load(file, publisher.address, { clock: () => T0 + 10 });
    assert.equal(filter.snapshot.sequence, 3);
  });

  it('answers 304 to the ETag it gave, and gives the meta', async () => {
    const kit = setup(0);
    await push(kit, await snapshot(1, T0));
    const first = await kit.call(EDGE_PATHS.snapshot);
    const etag = first.headers.get('etag')!;
    const again = await kit.call(EDGE_PATHS.snapshot, { headers: { 'if-none-match': etag } });
    assert.equal(again.status, 304);
    const meta = await body(await kit.call(EDGE_PATHS.snapshotMeta));
    assert.equal(meta.sequence, 1);
    assert.equal(meta.publisher, publisher.address.toLowerCase());
    assert.equal(meta.counts.addresses, 0);
  });

  it('drops snapshots older than the one the public channel serves', async () => {
    const kit = setup();
    for (let n = 1; n <= 4; n++) {
      await push(kit, await snapshot(n, kit.now()));
      kit.advance(DAY);
    }
    // Public serves 3 (a day old when 4 arrived): 1 and 2 are gone.
    assert.equal(kit.store.body(1), null);
    assert.equal(kit.store.body(2), null);
    assert.notEqual(kit.store.body(3), null);
  });

  it('stops serving a snapshot that has expired', async () => {
    const kit = setup();
    await push(kit, await snapshot(1, T0));
    kit.advance(7 * DAY + 1);
    assert.equal((await kit.call(EDGE_PATHS.snapshot)).status, 503);
  });
});

describe('the live channel', () => {
  it('needs a key', async () => {
    const kit = setup();
    await push(kit, await snapshot(1, T0));
    const res = await live(kit);
    assert.equal(res.status, 401);
    assert.match(res.headers.get('www-authenticate') ?? '', /Bearer/);
    assert.equal((await live(kit, 'nonsense')).status, 401);
    assert.equal((await live(kit, `${KEY_PREFIX}bm9wZQ`)).status, 401);
  });

  it('serves the newest snapshot to a wallet that holds enough, and never caches it publicly', async () => {
    const kit = setup();
    const { key } = await holderKey(kit, 10_000n);
    await push(kit, await snapshot(1, T0));
    const res = await live(kit, key);
    assert.equal(res.status, 200);
    assert.equal((await body(res)).sequence, 1);
    assert.match(res.headers.get('cache-control') ?? '', /private/);
    assert.equal((await body(await live(kit, key, EDGE_PATHS.liveSnapshotMeta))).sequence, 1);
  });

  it('refuses a wallet that holds too little', async () => {
    const kit = setup();
    const { key } = await holderKey(kit, 9_999n);
    await push(kit, await snapshot(1, T0));
    assert.equal((await live(kit, key)).status, 403);
  });

  it('refuses a key signed by another wallet, and one whose date was changed', async () => {
    const kit = setup();
    await push(kit, await snapshot(1, T0));
    const rich = await holderKey(kit, 50_000n);
    const thief = privateKeyToAccount(generatePrivateKey());
    const signature = await thief.signMessage({
      message: feedKeyMessage(rich.wallet.address, T0),
    });
    const forged = encodeFeedKey({ address: rich.wallet.address, issuedAt: T0, signature });
    assert.equal((await live(kit, forged)).status, 401);
    const real = await rich.wallet.signMessage({
      message: feedKeyMessage(rich.wallet.address, T0),
    });
    const redated = encodeFeedKey({
      address: rich.wallet.address,
      issuedAt: T0 + 60,
      signature: real,
    });
    assert.equal((await live(kit, redated)).status, 401);
  });

  it('refuses a key older than ninety days and one dated ahead', async () => {
    const kit = setup();
    await push(kit, await snapshot(1, T0));
    const old = await holderKey(kit, 50_000n, T0 - 91 * DAY);
    const res = await live(kit, old.key);
    assert.equal(res.status, 401);
    assert.match((await body(res)).why, /expired/);
    const early = await holderKey(kit, 50_000n, T0 + 3600);
    assert.equal((await live(kit, early.key)).status, 401);
  });

  it('reads a balance once in ten minutes, and cuts a wallet off after it sells', async () => {
    const kit = setup();
    await push(kit, await snapshot(1, T0));
    const { key, wallet } = await holderKey(kit, 50_000n);
    await live(kit, key);
    await live(kit, key);
    assert.equal(kit.chain.reads, 1);
    kit.balances.set(wallet.address.toLowerCase(), 0n);
    kit.advance(601);
    assert.equal((await live(kit, key)).status, 403);
    assert.equal(kit.chain.reads, 2);
  });

  it('keeps a holder for an hour when the chain cannot be read, and trusts nobody new', async () => {
    const kit = setup();
    await push(kit, await snapshot(1, T0));
    const known = await holderKey(kit, 50_000n);
    assert.equal((await live(kit, known.key)).status, 200);
    kit.chain.down = true;
    kit.advance(601);
    assert.equal((await live(kit, known.key)).status, 200);
    const stranger = await holderKey(kit, 50_000n);
    assert.equal((await live(kit, stranger.key)).status, 503);
    kit.advance(3600);
    assert.equal((await live(kit, known.key)).status, 503);
  });
});

describe('everything else', () => {
  it('reports health without giving a snapshot away', async () => {
    const kit = setup();
    await push(kit, await snapshot(7, T0));
    const health = await body(await kit.call(EDGE_PATHS.health));
    assert.deepEqual(health, {
      ok: true,
      publisher: publisher.address.toLowerCase(),
      delaySeconds: DAY,
      live: 7,
      public: null,
    });
  });

  it('states the rule for the live channel, and counts holders without naming them', async () => {
    const kit = setup();
    await push(kit, await snapshot(1, T0));
    const res = await kit.call(EDGE_PATHS.token);
    assert.equal(res.status, 200);
    assert.equal(res.headers.get('access-control-allow-origin'), '*');
    assert.deepEqual(await body(res), {
      ok: true,
      token: { symbol: 'TKN', address: TOKEN.toLowerCase(), chainId: 4663, decimals: 18 },
      minBalance: MIN.toString(),
      minHolding: '10000',
      recheckSeconds: 600,
      keyTtlSeconds: 90 * DAY,
      channels: {
        live: { path: '/live/v1/snapshot', needs: 'a holder key', sequence: 1 },
        public: { path: '/v1/snapshot', needs: 'nothing', delaySeconds: DAY, sequence: null },
      },
      holdersSeen: 0,
    });

    const rich = await holderKey(kit, 50_000n);
    const poor = await holderKey(kit, 9_999n);
    assert.equal((await live(kit, rich.key)).status, 200);
    assert.equal((await live(kit, poor.key)).status, 403);
    const after = await body(await kit.call(EDGE_PATHS.token));
    assert.equal(after.holdersSeen, 1);
    assert.ok(!JSON.stringify(after).includes(rich.wallet.address.toLowerCase().slice(2)));

    // A holder not seen for a day is no longer counted.
    kit.advance(DAY + 1);
    assert.equal((await body(await kit.call(EDGE_PATHS.token))).holdersSeen, 0);
    assert.equal((await kit.call(EDGE_PATHS.token, { method: 'POST' })).status, 405);
  });

  it('says nothing about a token when none is named', async () => {
    const edge = createEdge({
      publisher: publisher.address,
      delaySeconds: DAY,
      pushToken: PUSH,
      store: new MemoryStore(),
      minBalance: MIN,
      balanceOf: async () => 0n,
    });
    const res = await edge.fetch(new Request(`https://feed.test${EDGE_PATHS.token}`));
    assert.equal(res.status, 404);
  });

  it('has no other path and no lookup', async () => {
    const kit = setup();
    for (const path of ['/', '/v1/reports', '/v1/check?address=0x1', '/live', '/v1/snapshot/']) {
      assert.equal((await kit.call(path)).status, 404, path);
    }
    assert.equal((await kit.call(EDGE_PATHS.snapshot, { method: 'POST' })).status, 405);
  });
});
