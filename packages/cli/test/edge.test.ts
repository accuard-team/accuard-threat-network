import assert from 'node:assert/strict';
import { createServer } from 'node:http';
import type { AddressInfo } from 'node:net';
import { mkdtempSync, readFileSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { after, before, describe, test } from 'node:test';
import { generatePrivateKey, privateKeyToAccount } from 'viem/accounts';
import { MemoryStore, createEdge, encodeFeedKey, feedKeyMessage } from '@accuard-tn/edge';
import { attesterFromPrivateKey } from '@accuard-tn/format';
import { FEED_KEY_ENV, PUBLISHER_KEY_ENV, PUSH_TOKEN_ENV, run } from '../src/index.ts';

/*
 * The publisher's and the firewall's commands against a real edge on a loopback port: the same
 * edge code the Worker runs, behind node:http.
 */

const publisherKey = generatePrivateKey();
const publisher = attesterFromPrivateKey(publisherKey);
const PUSH = 'p'.repeat(40);
const holder = privateKeyToAccount(generatePrivateKey());
const stranger = privateKeyToAccount(generatePrivateKey());

async function cli(args: string[], env: Record<string, string | undefined>) {
  let out = '';
  let err = '';
  const code = await run(args, {
    out: (s) => (out += `${s}\n`),
    err: (s) => (err += `${s}\n`),
    env,
  });
  return { code, out, err, json: () => JSON.parse(out) as Record<string, unknown> };
}

async function keyOf(wallet: typeof holder): Promise<string> {
  const issuedAt = Math.floor(Date.now() / 1000);
  const signature = await wallet.signMessage({ message: feedKeyMessage(wallet.address, issuedAt) });
  return encodeFeedKey({ address: wallet.address, issuedAt, signature });
}

describe('cli: feed push, and feed pull with a holder key', () => {
  const dir = mkdtempSync(join(tmpdir(), 'tn-edge-cli-'));
  const snap = join(dir, 'snapshot.json');
  let delaySeconds = 3600;
  let base = '';
  const seenKeys: (string | null)[] = [];

  // delaySeconds is read per request so one test can open the public channel.
  const edgeFor = (delay: number, store: MemoryStore) =>
    createEdge({
      publisher: publisher.address,
      delaySeconds: delay,
      pushToken: PUSH,
      store,
      minBalance: 1n,
      balanceOf: async (a) => (a.toLowerCase() === holder.address.toLowerCase() ? 5n : 0n),
    });
  const store = new MemoryStore();
  const server = createServer((req, res) => {
    const chunks: Buffer[] = [];
    req.on('data', (c: Buffer) => chunks.push(c));
    req.on('end', () => {
      const headers = new Headers();
      for (const [k, v] of Object.entries(req.headers))
        if (typeof v === 'string') headers.set(k, v);
      if (req.url?.startsWith('/v1/snapshot')) seenKeys.push(headers.get('authorization'));
      const body = req.method === 'GET' || req.method === 'HEAD' ? null : Buffer.concat(chunks);
      void edgeFor(delaySeconds, store)
        .fetch(new Request(`${base}${req.url ?? '/'}`, { method: req.method!, headers, body }))
        .then(async (r) => {
          res.writeHead(r.status, Object.fromEntries(r.headers));
          res.end(Buffer.from(await r.arrayBuffer()));
        });
    });
  });

  before(async () => {
    await new Promise<void>((resolve) => server.listen(0, '127.0.0.1', resolve));
    base = `http://127.0.0.1:${(server.address() as AddressInfo).port}`;
  });
  after(() => {
    server.close();
    server.closeAllConnections();
    rmSync(dir, { recursive: true, force: true });
  });

  const pull = (urls: string[], name: string, key?: string) =>
    cli(
      [
        'feed',
        'pull',
        ...urls.flatMap((u) => ['--url', u]),
        '--publisher',
        publisher.address,
        '--out',
        join(dir, `${name}.json`),
        '--state',
        join(dir, `${name}.state.json`),
        '--allow-http',
      ],
      key ? { [FEED_KEY_ENV]: key } : {},
    );

  test('push needs the token, and the edge stores what was signed', async () => {
    const built = await cli(
      ['snapshot', 'build', '--registry', join(dir, 'tn.db'), '--out', snap],
      { [PUBLISHER_KEY_ENV]: publisherKey },
    );
    assert.equal(built.code, 0, built.err);
    const args = [
      'feed',
      'push',
      '--push-url',
      `${base}/v1/publish`,
      '--file',
      snap,
      '--allow-http',
    ];

    const missing = await cli(args, {});
    assert.equal(missing.code, 2);
    assert.match(missing.err, new RegExp(PUSH_TOKEN_ENV));

    const wrong = await cli(args, { [PUSH_TOKEN_ENV]: 'w'.repeat(40) });
    assert.equal(wrong.code, 1);
    assert.match(String(wrong.json()['why']), /401/);
    assert.ok(!wrong.out.includes('w'.repeat(40)), 'the token is never printed');

    const ok = await cli(args, { [PUSH_TOKEN_ENV]: PUSH });
    assert.equal(ok.code, 0);
    assert.deepEqual(ok.json(), { ok: true, stored: true, sequence: 1 });
  });

  test('a holder pulls it at once, byte for byte; the public channel is still closed', async () => {
    const live = `${base}/live/v1/snapshot`;
    const held = await pull([live, `${base}/v1/snapshot`], 'held', await keyOf(holder));
    assert.equal(held.code, 0, held.out);
    assert.equal(held.json()['url'], live);
    assert.equal(readFileSync(join(dir, 'held.json'), 'utf8'), readFileSync(snap, 'utf8'));

    const open = await pull([`${base}/v1/snapshot`], 'open');
    assert.equal(open.code, 1);
  });

  test('a wallet that holds nothing gets the public channel, and its key stays off it', async () => {
    delaySeconds = 0;
    seenKeys.length = 0;
    const r = await pull(
      [`${base}/live/v1/snapshot`, `${base}/v1/snapshot`],
      'stranger',
      await keyOf(stranger),
    );
    assert.equal(r.code, 0, r.out);
    assert.equal(r.json()['url'], `${base}/v1/snapshot`);
    assert.deepEqual(seenKeys, [null]);
  });
});
