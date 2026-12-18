import assert from 'node:assert/strict';
import { mkdtempSync, readFileSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { after, afterEach, beforeEach, describe, test } from 'node:test';
import { generatePrivateKey } from 'viem/accounts';
import { attesterFromPrivateKey } from '@accuard-tn/format';
import type { Proof } from '@accuard-tn/format';
import { LocalFilter, snapshotDigest } from '@accuard-tn/filter';
import type { Snapshot } from '@accuard-tn/filter';
import { ProofEnvironmentError } from '@accuard-tn/proof';
import type { ProofResult, ProofVerifier } from '@accuard-tn/proof';
import { Registry } from '@accuard-tn/registry';
import {
  FEED_PATHS,
  FixedWindowLimiter,
  createFeedServer,
  logHeadSchema,
  recordStatusSchema,
  snapshotMetaSchema,
} from '../src/index.ts';
import type { FeedServer, FeedServerOptions } from '../src/index.ts';
import {
  BAD,
  BAD2,
  CHAIN,
  CLEAN,
  DAY,
  T0,
  badAddress,
  close,
  flood,
  listen,
  publisher,
  raw,
  reporter,
  sensor,
} from './helpers.ts';

const dir = mkdtempSync(join(tmpdir(), 'tn-feed-server-'));
after(() => rmSync(dir, { recursive: true, force: true }));

const SECRET = 'http://rpc.internal.example:8545/key-abc123';
const proof: Proof = {
  chainId: CHAIN,
  forkBlockNumber: '1000',
  from: '0x70997970c51812dc3a79c54f6dd0d1ed7f4dcd3f',
  to: BAD,
  value: '0',
  calldata: '0x4e71d92d',
  expectedLoss: [{ token: 'native', amount: '1' }],
};

/** Stands in for anvil, as in the registry tests. */
class StubVerifier implements ProofVerifier {
  mode: 'reproduce' | 'fail' | 'down' | 'crash' = 'reproduce';
  async verify(): Promise<ProofResult> {
    if (this.mode === 'down') throw new ProofEnvironmentError(`fork unreachable at ${SECRET}`);
    if (this.mode === 'crash') throw new Error(`request to ${SECRET} timed out`);
    return {
      status: this.mode === 'reproduce' ? 'reproduced' : 'not-reproduced',
      reason: this.mode,
      tx: 'success',
      measured: [],
      forkBlockNumber: '1000',
    };
  }
}

let now = T0;
let reg: Registry;
let verifier: StubVerifier;
let server: FeedServer;
let base: string;
let errors: unknown[];

async function start(over: Partial<FeedServerOptions> = {}): Promise<void> {
  server = createFeedServer({
    registry: reg,
    publisher,
    intervalSeconds: 0,
    clock: () => now,
    onError: (e) => errors.push(e),
    ...over,
  });
  base = await listen(server);
}

beforeEach(() => {
  now = T0;
  errors = [];
  verifier = new StubVerifier();
  reg = new Registry({
    path: ':memory:',
    verifier,
    trustedSensors: [sensor.address],
    clock: () => now,
  });
});
afterEach(async () => {
  await close(server);
  reg.close();
});

const get = (path: string, headers: Record<string, string> = {}) =>
  fetch(`${base}${path}`, { headers });
const post = (body: string, headers: Record<string, string> = {}) =>
  fetch(`${base}${FEED_PATHS.reports}`, {
    method: 'POST',
    headers: { 'content-type': 'application/json', ...headers },
    body,
  });
const submit = async (record: unknown) => {
  const res = await post(JSON.stringify(record));
  return { status: res.status, body: (await res.json()) as Record<string, unknown> };
};

describe('feed server: reading', () => {
  test('no snapshot before the first cycle; then the signed file with a strong ETag', async () => {
    await start();
    assert.equal((await get(FEED_PATHS.snapshot)).status, 503);
    assert.equal((await get(FEED_PATHS.snapshotMeta)).status, 503);
    const cold = await get(FEED_PATHS.health);
    assert.equal(cold.status, 503);
    assert.deepEqual(await cold.json(), { ok: false, sequence: null, expiresAt: null });

    await reg.submit(await badAddress(now, BAD, sensor));
    const cycle = await server.publishOnce();
    assert.deepEqual(cycle, {
      ok: true,
      value: { published: true, reason: 'first', sequence: 1, swept: 0 },
    });

    const res = await get(FEED_PATHS.snapshot);
    assert.equal(res.status, 200);
    assert.equal(res.headers.get('content-type'), 'application/json; charset=utf-8');
    assert.equal(res.headers.get('cache-control'), 'public, max-age=60');
    assert.equal(res.headers.get('x-content-type-options'), 'nosniff');
    const snap = (await res.json()) as Snapshot;
    const digest = snapshotDigest(snap);
    const etag = res.headers.get('etag')!;
    assert.equal(etag, `"1-${digest.slice(2)}"`, 'strong, from sequence and digest');

    // it is the same file `snapshot build` writes: LocalFilter accepts it as is
    const filter = await LocalFilter.fromJson(snap, publisher.address, { clock: () => now });
    assert.equal(filter.checkAddress(BAD, CHAIN).flagged, true);
    assert.equal(filter.checkAddress(CLEAN, CHAIN).flagged, false);

    const meta = snapshotMetaSchema.parse(await (await get(FEED_PATHS.snapshotMeta)).json());
    assert.deepEqual(meta, {
      sequence: 1,
      digest,
      publisher: publisher.address,
      createdAt: now,
      expiresAt: now + 7 * DAY,
      bytes: Number(res.headers.get('content-length')),
      counts: { addresses: 1, delegates: 0, fakeTickers: 0, payloads: 0, tools: 0 },
    });
    assert.deepEqual(server.snapshotMeta(), meta);
    assert.deepEqual(await (await get(FEED_PATHS.health)).json(), {
      ok: true,
      sequence: 1,
      expiresAt: now + 7 * DAY,
    });
  });

  test('If-None-Match gives 304 with no body; a stale tag gets the file', async () => {
    await start();
    await server.publishOnce();
    const etag = (await get(FEED_PATHS.snapshot)).headers.get('etag')!;
    for (const tag of [etag, `W/${etag}`, `"other", ${etag}`, '*']) {
      const hit = await get(FEED_PATHS.snapshot, { 'if-none-match': tag });
      assert.equal(hit.status, 304, tag);
      assert.equal(hit.headers.get('etag'), etag);
      assert.equal(hit.headers.get('cache-control'), 'public, max-age=60');
      assert.equal(await hit.text(), '');
    }
    assert.equal((await get(FEED_PATHS.snapshot, { 'if-none-match': '"0-00"' })).status, 200);

    // a new snapshot has a new tag, so the old one no longer matches
    await reg.submit(await badAddress(now, BAD, sensor));
    await server.publishOnce();
    const next = await get(FEED_PATHS.snapshot, { 'if-none-match': etag });
    assert.equal(next.status, 200);
    assert.notEqual(next.headers.get('etag'), etag);

    const head = await fetch(`${base}${FEED_PATHS.snapshot}`, { method: 'HEAD' });
    assert.equal(head.status, 200);
    assert.equal(head.headers.get('etag'), next.headers.get('etag'));
    assert.equal(await head.text(), '');
  });

  test('record status and log head; evidence is not republished', async () => {
    await start();
    const confirmed = await badAddress(now, BAD, sensor);
    const waiting = await badAddress(now, BAD2);
    await reg.submit(confirmed);
    await reg.submit(waiting);

    const a = await get(`${FEED_PATHS.records}${confirmed.id}`);
    assert.equal(a.headers.get('cache-control'), 'no-store');
    assert.deepEqual(recordStatusSchema.parse(await a.json()), {
      id: confirmed.id,
      type: 'bad-address',
      chainId: CHAIN,
      status: 'confirmed',
      confirmedBy: 'trusted-sensor',
      expiresAt: confirmed.expiresAt,
      submittedAt: now,
    });
    const b = await (await get(`${FEED_PATHS.records}${waiting.id}`)).text();
    assert.match(b, /"status":"unconfirmed"/);
    assert.doesNotMatch(b, /drainer|signature|subject/);

    assert.equal((await get(`${FEED_PATHS.records}0x${'00'.repeat(32)}`)).status, 404);
    assert.equal((await get(`${FEED_PATHS.records}${confirmed.id.toUpperCase()}`)).status, 404);
    assert.equal((await get(`${FEED_PATHS.records}${confirmed.id}/x`)).status, 404);

    const log = reg.verifyLog();
    assert.ok(log.ok);
    const head = logHeadSchema.parse(await (await get(FEED_PATHS.logHead)).json());
    assert.deepEqual(head, { length: log.entries, head: log.head });
  });

  test('everything else is 404 or 405, and no path reaches the file system', async () => {
    await start();
    await server.publishOnce();
    const paths = [
      '/',
      '/v1',
      '/v1/snapshot/',
      '/v1/snapshot.json',
      '/v2/snapshot',
      '/v1/records',
      '/v1/records/../../../../etc/passwd',
      '/v1/records/%2e%2e%2f%2e%2e%2fetc%2fpasswd',
      '/v1/snapshot/../../etc/passwd',
      '/etc/passwd',
      '//v1/snapshot',
      '*',
    ];
    for (const path of paths) {
      const res = await raw(base, { path });
      assert.equal(res.status, 404, path);
      assert.doesNotMatch(res.body, /root:|passwd/, path);
    }
    // the query string is ignored, not interpreted
    assert.equal((await raw(base, { path: '/v1/snapshot?file=/etc/passwd' })).status, 200);

    const wrongMethod = await raw(base, { method: 'DELETE', path: FEED_PATHS.snapshot });
    assert.equal(wrongMethod.status, 405);
    assert.equal(wrongMethod.headers['allow'], 'GET, HEAD');
    const getReports = await raw(base, { path: FEED_PATHS.reports });
    assert.equal(getReports.status, 405);
    assert.equal(getReports.headers['allow'], 'POST');
    assert.equal((await raw(base, { method: 'POST', path: '/v1/nope' })).status, 404);
  });
});

describe('feed server: the publisher loop', () => {
  test('publishes only when the active set changes or the snapshot nears expiry', async () => {
    const out = join(dir, 'mirror.json');
    await start({ ttlSeconds: 10 * DAY, renewBeforeSeconds: 2 * DAY, snapshotPath: out });
    const cycle = async () => {
      const r = await server.publishOnce();
      assert.ok(r.ok, r.ok ? '' : r.why);
      return r.value;
    };
    assert.deepEqual(await cycle(), { published: true, reason: 'first', sequence: 1, swept: 0 });
    assert.deepEqual(await cycle(), {
      published: false,
      reason: 'unchanged',
      sequence: 1,
      swept: 0,
    });
    assert.equal(reg.nextSnapshotSequence(), 2, 'an idle feed does not use up sequences');

    // an unconfirmed report is not in the active set
    await reg.submit(await badAddress(now, BAD2));
    assert.equal((await cycle()).published, false);

    const short = await badAddress(now, BAD, sensor, { expiresAt: now + DAY });
    await reg.submit(short);
    assert.deepEqual(await cycle(), { published: true, reason: 'changed', sequence: 2, swept: 0 });
    // the file for static mirrors is byte for byte what the server sends
    const served = Buffer.from(await (await get(FEED_PATHS.snapshot)).arrayBuffer());
    assert.deepEqual(readFileSync(out), served);

    // the record expires: it is swept, and its flag leaves the next snapshot
    now += DAY;
    assert.deepEqual(await cycle(), { published: true, reason: 'changed', sequence: 3, swept: 1 });
    assert.equal(reg.get(short.id)!.status, 'expired');
    assert.equal(server.snapshotMeta()!.counts.addresses, 0);

    now += 8 * DAY - 1;
    assert.equal((await cycle()).published, false, 'more than renewBeforeSeconds left');
    now += 1;
    assert.deepEqual(await cycle(), {
      published: true,
      reason: 'expiring',
      sequence: 4,
      swept: 0,
    });
    assert.equal(server.snapshotMeta()!.expiresAt, now + 10 * DAY);

    const kinds = reg.logEntries().filter((e) => e.kind === 'snapshot-published');
    assert.deepEqual(
      kinds.map((e) => (e.body as { sequence: number }).sequence),
      [1, 2, 3, 4],
    );
    assert.ok(reg.verifyLog().ok);
  });

  test('overlapping cycles run one after another and never reuse a sequence', async () => {
    await start();
    await reg.submit(await badAddress(now, BAD, sensor));
    const results = await Promise.all([
      server.publishOnce(),
      server.publishOnce(),
      server.publishOnce(),
    ]);
    assert.deepEqual(
      results.map((r) => (r.ok ? [r.value.published, r.value.sequence] : r.why)),
      [
        [true, 1],
        [false, 1],
        [false, 1],
      ],
    );
  });

  test('a failed cycle keeps serving the last snapshot and says why', async () => {
    await start();
    await server.publishOnce();
    // another process published from the same registry: our next sequence is taken
    const taken = reg.nextSnapshotSequence();
    await reg.submit(await badAddress(now, BAD, sensor));
    const original = reg.nextSnapshotSequence.bind(reg);
    reg.nextSnapshotSequence = () => {
      reg.nextSnapshotSequence = original;
      reg.recordSnapshot(taken, `0x${'11'.repeat(32)}`);
      return taken;
    };
    const failed = await server.publishOnce();
    assert.equal(failed.ok, false);
    assert.match(failed.ok ? '' : failed.why, /not above the last one published/);
    assert.equal(server.snapshotMeta()!.sequence, 1);
    assert.equal((await get(FEED_PATHS.snapshot)).status, 200);
    // the next cycle recovers with a fresh sequence
    const again = await server.publishOnce();
    assert.ok(again.ok);
    assert.equal(again.value.sequence, taken + 1);
  });

  test('the server runs the loop itself while it listens, and stops it on close', async () => {
    const cycles: number[] = [];
    let published!: () => void;
    const second = new Promise<void>((resolve) => (published = resolve));
    await start({
      intervalSeconds: 0.02,
      onCycle: (r) => {
        if (!r.ok) return;
        cycles.push(r.value.sequence);
        if (r.value.sequence === 2) published();
      },
    });
    await reg.submit(await badAddress(now, BAD, sensor));
    await second;
    assert.equal(cycles[0], 1, 'the first cycle runs as soon as the server listens');
    assert.equal((await get(FEED_PATHS.snapshotMeta)).status, 200);
    await close(server);
    const seen = cycles.length;
    await new Promise((resolve) => setTimeout(resolve, 80));
    assert.equal(cycles.length, seen, 'no cycle after close');
  });

  test('bad options are refused', () => {
    const make = (over: Partial<FeedServerOptions>) => () =>
      createFeedServer({ registry: reg, publisher, ...over });
    assert.throws(make({ ttlSeconds: 0 }), RangeError);
    assert.throws(make({ ttlSeconds: 100, renewBeforeSeconds: 100 }), RangeError);
    assert.throws(make({ intervalSeconds: -1 }), RangeError);
    assert.throws(make({ rateLimit: { perIp: 0 } }), RangeError);
    server = createFeedServer({ registry: reg, publisher });
  });
});

describe('feed server: reports', () => {
  test('a signed record goes to the registry and its outcome comes back', async () => {
    await start();
    const capture = await badAddress(now, BAD, sensor);
    assert.deepEqual(await submit(capture), {
      status: 200,
      body: {
        ok: true,
        id: capture.id,
        status: 'confirmed',
        reason: `captured by trusted sensor ${sensor.address}`,
      },
    });
    const plain = await badAddress(now, BAD2);
    const waiting = await submit(plain);
    assert.equal(waiting.status, 200);
    assert.equal(waiting.body['status'], 'unconfirmed');
    assert.equal(reg.get(plain.id)!.status, 'unconfirmed');

    const proven = await badAddress(now, CLEAN, reporter, { proof });
    assert.equal((await submit(proven)).body['status'], 'confirmed');
    verifier.mode = 'fail';
    const disproven = await badAddress(now + 1, CLEAN, reporter, { proof });
    const rejected = await submit(disproven);
    assert.equal(rejected.status, 200, 'stored, with the status rejected');
    assert.equal(rejected.body['status'], 'rejected');
    assert.equal(reg.get(disproven.id)!.status, 'rejected');

    assert.deepEqual(await submit(capture), {
      status: 409,
      body: { ok: false, why: 'record already submitted' },
    });
  });

  test('signatures are still the gate: forged, edited and expired records are refused', async () => {
    await start();
    const good = await badAddress(now);
    const forged = { ...good, reporter: sensor.address, source: 'honeypot' };
    const edited = { ...good, severity: 'critical' };
    const other = await badAddress(now, BAD2);
    const swapped = { ...good, signature: other.signature };
    for (const bad of [forged, edited, swapped]) {
      const r = await submit(bad);
      assert.equal(r.status, 422);
      assert.equal(r.body['ok'], false);
    }
    assert.match(String((await submit(swapped)).body['why']), /signature is not from the reporter/);
    assert.match(String((await submit({ ...good, extra: 1 })).body['why']), /invalid record/);
    assert.equal((await submit([good])).status, 422);
    assert.equal((await submit(null)).status, 422);
    const old = await badAddress(now - 60 * DAY);
    assert.match(String((await submit(old)).body['why']), /already expired/);
    assert.equal(reg.list().length, 0, 'nothing unverified is stored');
  });

  test('bodies that are not JSON, not declared as JSON, or too large', async () => {
    await start({ maxReportBytes: 2048 });
    const record = JSON.stringify(await badAddress(now));
    assert.ok(record.length < 2048);

    assert.equal((await post('{"type": ')).status, 400);
    assert.equal((await post('')).status, 400);
    assert.equal((await post(Buffer.from([0x7b, 0xff, 0x7d]).toString('latin1'))).status, 400);
    assert.equal((await post(record, { 'content-type': 'text/plain' })).status, 415);
    assert.equal(
      (await post(record, { 'content-type': 'application/x-www-form-urlencoded' })).status,
      415,
    );
    assert.equal(
      (await post(record, { 'content-type': 'application/json; charset=utf-8' })).status,
      200,
    );

    // over the limit: read to the end, dropped, refused
    const big = await post(JSON.stringify({ pad: 'x'.repeat(4096) }));
    assert.equal(big.status, 413);
    assert.deepEqual(await big.json(), { ok: false, why: 'body too large' });
    // far over the limit: refused from the declared length alone, before any body arrives
    const huge = await raw(base, {
      method: 'POST',
      path: FEED_PATHS.reports,
      headers: { 'content-type': 'application/json', 'content-length': '100000000' },
    });
    assert.equal(huge.status, 413);
    assert.equal(huge.headers['connection'], 'close');
    // a chunked body with no declared length is cut off at the hard cap
    const flooded = await flood(base, FEED_PATHS.reports, 1024 * 1024);
    assert.equal(flooded.cut, true);
    assert.ok(flooded.sent < 1024 * 1024, `cut after ${flooded.sent} bytes`);
    assert.equal(reg.list().length, 1);
  });

  test('JSON keys cannot reach a prototype', async () => {
    await start();
    const good = await badAddress(now);
    const text = JSON.stringify(good);
    const polluted = [
      `{"__proto__":{"polluted":true},${text.slice(1)}`,
      text.replace('"subject":{', '"subject":{"__proto__":{"polluted":true},'),
      `{"constructor":{"prototype":{"polluted":true}},${text.slice(1)}`,
    ];
    for (const body of polluted) {
      const res = await post(body);
      assert.ok(res.status === 400 || res.status === 422, `${res.status}`);
      assert.equal(({} as { polluted?: boolean }).polluted, undefined);
    }
    assert.equal(reg.list().length, 0);
  });

  test('internal errors are never echoed', async () => {
    await start();
    verifier.mode = 'down';
    const a = await badAddress(now, BAD, reporter, { proof });
    const down = await post(JSON.stringify(a));
    const downText = await down.text();
    assert.equal(down.status, 200);
    assert.match(downText, /"status":"unconfirmed"/);
    assert.doesNotMatch(downText, /internal|8545|key-abc123/);
    assert.match(reg.logEntries().length > 0 ? 'stored' : '', /stored/);

    verifier.mode = 'crash';
    const b = await badAddress(now + 1, BAD, reporter, { proof });
    const crash = await post(JSON.stringify(b));
    const crashText = await crash.text();
    assert.equal(crash.status, 503);
    assert.equal(crash.headers.get('retry-after'), '30');
    assert.doesNotMatch(crashText, /internal|8545|key-abc123|timed out|at /);
    assert.equal(reg.get(b.id), null, 'nothing was stored, so it can be sent again');
    assert.equal(errors.length, 1, 'the operator still hears about it');

    // an exception anywhere else is a bare 500
    reg.logHead = () => {
      throw new Error(`disk failure at ${SECRET}`);
    };
    const broken = await get(FEED_PATHS.logHead);
    assert.equal(broken.status, 500);
    assert.deepEqual(await broken.json(), { ok: false, why: 'internal error' });
    assert.equal(errors.length, 2);
  });

  test('per-IP limit: counted for every report, valid or not, per fixed window', async () => {
    await start({ rateLimit: { perIp: 3, windowSeconds: 60 } });
    now = T0 - (T0 % 60) + 60; // start of a window
    assert.equal((await post('nope')).status, 400);
    assert.equal((await post('nope')).status, 400);
    assert.equal((await submit(await badAddress(now))).status, 200);
    const limited = await post(JSON.stringify(await badAddress(now, BAD2)));
    assert.equal(limited.status, 429);
    assert.equal(limited.headers.get('retry-after'), '60');
    assert.deepEqual(await limited.json(), {
      ok: false,
      why: 'too many reports from this address',
    });
    assert.equal(reg.list().length, 1);
    // reading is not limited
    assert.equal((await get(FEED_PATHS.logHead)).status, 200);
    now += 59;
    assert.equal((await post('nope')).headers.get('retry-after'), '1');
    now += 1;
    assert.equal((await post('nope')).status, 400, 'a new window');
  });

  test('per-reporter limit: charged only to the address that really signed', async () => {
    await start({ rateLimit: { perIp: 100, perReporter: 2 } });
    const mallory = attesterFromPrivateKey(generatePrivateKey());
    // Mallory claims to be the reporter. The signature fails, so the reporter is not charged.
    for (let i = 0; i < 5; i++) {
      const fake = { ...(await badAddress(now + i, BAD, mallory)), reporter: reporter.address };
      assert.equal((await submit(fake)).status, 422);
    }
    assert.equal((await submit(await badAddress(now, BAD))).status, 200);
    assert.equal((await submit(await badAddress(now, BAD2))).status, 200);
    const third = await submit(await badAddress(now, CLEAN));
    assert.equal(third.status, 429);
    assert.equal(third.body['why'], 'too many reports from this reporter');
    // someone else is unaffected
    assert.equal((await submit(await badAddress(now, CLEAN, mallory))).status, 200);
    assert.equal(reg.list().length, 3);
  });

  test('a full queue answers 503 instead of piling up work', async () => {
    await start({ maxPendingReports: 1, rateLimit: { perIp: 100, perReporter: 100 } });
    let release!: () => void;
    const gate = new Promise<void>((resolve) => (release = resolve));
    verifier.verify = async () => {
      await gate;
      return {
        status: 'reproduced',
        reason: 'ok',
        tx: 'success',
        measured: [],
        forkBlockNumber: '1000',
      };
    };
    const slow = submit(await badAddress(now, BAD, reporter, { proof }));
    await new Promise((resolve) => setTimeout(resolve, 50));
    const refused = await post(JSON.stringify(await badAddress(now, BAD2)));
    assert.equal(refused.status, 503);
    assert.equal(refused.headers.get('retry-after'), '5');
    release();
    assert.equal((await slow).body['status'], 'confirmed');
    assert.equal((await submit(await badAddress(now, BAD2))).status, 200);
  });
});

describe('fixed-window limiter', () => {
  test('counts per key, resets each window, and refuses new keys when full', () => {
    let t = 1000;
    const l = new FixedWindowLimiter({ limit: 2, windowSeconds: 10, maxKeys: 2, clock: () => t });
    assert.deepEqual(l.take('a'), { ok: true });
    assert.deepEqual(l.take('a'), { ok: true });
    assert.deepEqual(l.take('a'), { ok: false, retryAfterSeconds: 10 });
    assert.deepEqual(l.take('b'), { ok: true });
    t = 1004;
    assert.deepEqual(l.take('c'), { ok: false, retryAfterSeconds: 6 }, 'table full: fail closed');
    assert.deepEqual(l.take('b'), { ok: true }, 'known keys keep their allowance');
    // keys that look like object internals are just keys
    t = 1010;
    for (const key of ['__proto__', 'constructor']) {
      assert.deepEqual(l.take(key), { ok: true });
      assert.deepEqual(l.take(key), { ok: true });
      assert.equal(l.take(key).ok, false);
    }
    assert.equal(l.take('a').ok, false, 'table full again');
    t = 1020;
    assert.deepEqual(l.take('a'), { ok: true });
  });
});
