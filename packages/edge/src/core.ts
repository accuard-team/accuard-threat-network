import { PURPOSES, recoverAttester } from '@accuard-tn/format';
import type { Address, Hex } from '@accuard-tn/format';
import { snapshotDigest, snapshotSchema } from '@accuard-tn/filter';
import { KEY_TTL_SECONDS, readFeedKey } from './key.ts';

/*
 * The hosted edge of the feed. It keeps signed snapshots a publisher pushes to it and hands them
 * out on two channels:
 *
 *   live    the newest snapshot, to agents whose owner's wallet holds the token
 *   public  the newest snapshot that reached the edge at least `delaySeconds` ago, to anyone
 *
 * It holds no signing key and cannot make a snapshot. Before it stores one it checks the
 * publisher's signature, so neither a stolen push token nor the edge itself can put a forged
 * list in front of a firewall; and every firewall checks the signature again.
 *
 * Like the feed server, it answers no question about an address: a client downloads the whole
 * file and looks things up locally.
 *
 * What the live channel asks of a wallet is public: `/v1/token` names the token, the chain and
 * the least a wallet must hold, so anyone can check the rule against the chain themselves.
 */

export interface SnapshotInfo {
  sequence: number;
  digest: Hex;
  publisher: Address;
  createdAt: number;
  expiresAt: number;
  /** When the edge stored it, unix seconds. The public delay counts from here. */
  receivedAt: number;
  bytes: number;
  counts: {
    addresses: number;
    delegates: number;
    fakeTickers: number;
    payloads: number;
    tools: number;
  };
}

/** Where the edge keeps things. Synchronous, like a Durable Object's SQLite. */
export interface EdgeStore {
  newest(): SnapshotInfo | null;
  /** The newest snapshot stored at or before `receivedAt` that expires after `now`. */
  newestReceivedBy(receivedAt: number, now: number): SnapshotInfo | null;
  body(sequence: number): string | null;
  put(info: SnapshotInfo, body: string): void;
  /** Drop every snapshot below this sequence. */
  pruneBelow(sequence: number): void;
  balance(address: Address): BalanceRead | null;
  setBalance(address: Address, read: BalanceRead): void;
  /** How many wallets were last read at or after `since` and held enough. */
  holdersSince(since: number): number;
}

/** The token whose holders get the live channel. Stated at `/v1/token`; it decides nothing. */
export interface TokenInfo {
  symbol: string;
  address: Address;
  chainId: number;
  decimals: number;
}

export interface BalanceRead {
  holds: boolean;
  /** Unix seconds. */
  at: number;
}

export interface EdgeOptions {
  /** The only address whose snapshots are stored. */
  publisher: Address;
  /** How far the public channel runs behind the live one. */
  delaySeconds: number;
  /** The publisher's secret for pushing. At least 32 characters. */
  pushToken: string;
  store: EdgeStore;
  /** The token's smallest unit a wallet must hold for the live channel. */
  minBalance: bigint;
  /** Reads the token balance of a wallet from the chain. */
  balanceOf: (address: Address) => Promise<bigint>;
  /** Which token `balanceOf` reads. With it set, `/v1/token` states the rule; without, 404. */
  token?: TokenInfo;
  /** A balance is read again after this long. Default 600. */
  recheckSeconds?: number;
  /** If the chain cannot be read, the last read counts for this long. Default 3600. */
  graceSeconds?: number;
  /** Largest snapshot accepted. Default 32 MiB. */
  maxBytes?: number;
  /** Unix seconds. */
  clock?: () => number;
}

export const EDGE_PATHS = {
  snapshot: '/v1/snapshot',
  snapshotMeta: '/v1/snapshot/meta',
  liveSnapshot: '/live/v1/snapshot',
  liveSnapshotMeta: '/live/v1/snapshot/meta',
  publish: '/v1/publish',
  health: '/v1/health',
  token: '/v1/token',
} as const;

const JSON_TYPE = 'application/json; charset=utf-8';
/** A snapshot dated this far ahead of the edge's clock is still stored. */
const SKEW_SECONDS = 300;

function json(status: number, value: unknown, headers: Record<string, string> = {}): Response {
  return new Response(`${JSON.stringify(value)}\n`, {
    status,
    headers: {
      'content-type': JSON_TYPE,
      'cache-control': 'no-store',
      'x-content-type-options': 'nosniff',
      ...headers,
    },
  });
}

/** The two status routes hold nothing private, so a page on any site may read them. */
const OPEN = { 'access-control-allow-origin': '*' };

const refuse = (status: number, why: string, headers: Record<string, string> = {}) =>
  json(status, { ok: false, why }, headers);

/** Compare two strings without stopping at the first difference. */
function same(a: string, b: string): boolean {
  let diff = a.length ^ b.length;
  for (let i = 0; i < a.length; i++)
    diff |= a.charCodeAt(i) ^ (b.charCodeAt(i % (b.length || 1)) || 0);
  return diff === 0;
}

/** RFC 9110 If-None-Match, weak comparison. */
function etagMatches(header: string | null, etag: string): boolean {
  if (!header || header.length > 1024) return false;
  return header.split(',').some((part) => {
    const tag = part.trim();
    return tag === '*' || tag === etag || tag === `W/${etag}`;
  });
}

const etagOf = (info: SnapshotInfo) => `"${info.sequence}-${info.digest.slice(2)}"`;

/** What `/v1/snapshot/meta` answers: the feed server's shape, so its client reads either. */
const metaOf = (info: SnapshotInfo) => ({
  sequence: info.sequence,
  digest: info.digest,
  publisher: info.publisher,
  createdAt: info.createdAt,
  expiresAt: info.expiresAt,
  bytes: info.bytes,
  counts: info.counts,
});

async function readCapped(request: Request, maxBytes: number): Promise<string | null> {
  const declared = Number(request.headers.get('content-length') ?? '0');
  if (Number.isFinite(declared) && declared > maxBytes) return null;
  if (!request.body) return '';
  const reader = request.body.getReader();
  const chunks: Uint8Array[] = [];
  let size = 0;
  for (;;) {
    const { done, value } = await reader.read();
    if (done) break;
    size += value.byteLength;
    if (size > maxBytes) {
      await reader.cancel();
      return null;
    }
    chunks.push(value);
  }
  const all = new Uint8Array(size);
  let at = 0;
  for (const c of chunks) {
    all.set(c, at);
    at += c.byteLength;
  }
  return new TextDecoder('utf-8', { fatal: false }).decode(all);
}

export function createEdge(options: EdgeOptions) {
  const { store } = options;
  if (options.pushToken.length < 32)
    throw new RangeError('pushToken must be 32 characters or more');
  if (!Number.isInteger(options.delaySeconds) || options.delaySeconds < 0) {
    throw new RangeError('delaySeconds must be a whole number, 0 or more');
  }
  const publisher = options.publisher.toLowerCase() as Address;
  const clock = options.clock ?? (() => Math.floor(Date.now() / 1000));
  const recheck = options.recheckSeconds ?? 600;
  const grace = options.graceSeconds ?? 3600;
  const maxBytes = options.maxBytes ?? 32 * 1024 * 1024;

  const live = (now: number) => {
    const info = store.newest();
    return info && info.expiresAt > now ? info : null;
  };
  const delayed = (now: number) => store.newestReceivedBy(now - options.delaySeconds, now);

  function serve(request: Request, info: SnapshotInfo | null, meta: boolean, shared: boolean) {
    if (!info) {
      return refuse(503, 'no snapshot is available on this channel yet', { 'retry-after': '300' });
    }
    if (meta) return json(200, metaOf(info));
    const etag = etagOf(info);
    const headers = {
      etag,
      'cache-control': shared ? 'public, max-age=60' : 'private, no-cache',
      'x-content-type-options': 'nosniff',
    };
    if (etagMatches(request.headers.get('if-none-match'), etag)) {
      return new Response(null, { status: 304, headers });
    }
    const body = store.body(info.sequence);
    if (body === null) return refuse(503, 'the snapshot could not be read');
    return new Response(request.method === 'HEAD' ? null : body, {
      status: 200,
      headers: { ...headers, 'content-type': JSON_TYPE },
    });
  }

  /** Does this wallet hold enough? From a recent read when there is one. */
  async function holds(address: Address, now: number): Promise<boolean | 'unknown'> {
    const last = store.balance(address);
    if (last && now - last.at <= recheck) return last.holds;
    try {
      const read = { holds: (await options.balanceOf(address)) >= options.minBalance, at: now };
      store.setBalance(address, read);
      return read.holds;
    } catch {
      // The chain could not be read. A recent enough answer still counts.
      if (last && now - last.at <= grace) return last.holds;
      return 'unknown';
    }
  }

  async function serveLive(request: Request, meta: boolean): Promise<Response> {
    const now = clock();
    const header = request.headers.get('authorization') ?? '';
    const token = /^Bearer\s+(\S+)$/i.exec(header)?.[1];
    const challenge = { 'www-authenticate': 'Bearer realm="accuard-feed"' };
    if (!token) return refuse(401, 'the live channel needs a holder key', challenge);
    const key = await readFeedKey(token, now);
    if (!key.ok) return refuse(401, key.why, challenge);
    const holding = await holds(key.address, now);
    if (holding === 'unknown') {
      return refuse(503, 'the chain could not be read just now', { 'retry-after': '60' });
    }
    if (!holding) return refuse(403, 'this wallet holds less than the live channel needs');
    return serve(request, live(now), meta, false);
  }

  async function publish(request: Request): Promise<Response> {
    const header = request.headers.get('authorization') ?? '';
    const token = /^Bearer\s+(\S+)$/i.exec(header)?.[1] ?? '';
    if (!same(token, options.pushToken)) return refuse(401, 'not the publisher');
    const text = await readCapped(request, maxBytes);
    if (text === null) return refuse(413, 'the snapshot is too large');
    let raw: unknown;
    try {
      raw = JSON.parse(text);
    } catch {
      return refuse(400, 'the body is not JSON');
    }
    const parsed = snapshotSchema.safeParse(raw);
    if (!parsed.success) return refuse(400, 'the body is not a snapshot');
    const snap = parsed.data;
    const now = clock();
    if (snap.publisher.toLowerCase() !== publisher) {
      return refuse(403, 'the snapshot is from another publisher');
    }
    const digest = snapshotDigest(snap);
    const signer = await recoverAttester(PURPOSES.snapshot, digest, snap.signature);
    if (signer !== publisher) return refuse(403, 'the signature is not the publisher’s');
    if (snap.expiresAt <= now) return refuse(409, 'the snapshot has expired');
    if (snap.createdAt > now + SKEW_SECONDS) return refuse(409, 'the snapshot is dated ahead');
    const newest = store.newest();
    if (newest && snap.sequence === newest.sequence && digest === newest.digest) {
      return json(200, { ok: true, stored: false, sequence: snap.sequence });
    }
    if (newest && snap.sequence <= newest.sequence) {
      return refuse(409, `snapshot ${snap.sequence} is not newer than ${newest.sequence}`);
    }
    // Stored exactly as the publisher sent it: clients check the same bytes it signed.
    const body = text.endsWith('\n') ? text : `${text}\n`;
    store.put(
      {
        sequence: snap.sequence,
        digest,
        publisher,
        createdAt: snap.createdAt,
        expiresAt: snap.expiresAt,
        receivedAt: now,
        bytes: new TextEncoder().encode(body).length,
        counts: {
          addresses: snap.addresses.exact?.length ?? snap.addresses.bloom?.count ?? 0,
          delegates: snap.delegates.length,
          fakeTickers: snap.fakeTickers.length,
          payloads: snap.payloads.length,
          tools: snap.tools.length,
        },
      },
      body,
    );
    // Nothing older than what the public channel serves will be asked for again.
    const current = delayed(now);
    if (current) store.pruneBelow(current.sequence);
    return json(200, { ok: true, stored: true, sequence: snap.sequence });
  }

  async function fetch(request: Request): Promise<Response> {
    const { pathname } = new URL(request.url);
    const read = request.method === 'GET' || request.method === 'HEAD';
    const now = clock();
    switch (pathname) {
      case EDGE_PATHS.snapshot:
      case EDGE_PATHS.snapshotMeta:
        if (!read) return refuse(405, 'use GET', { allow: 'GET, HEAD' });
        return serve(request, delayed(now), pathname === EDGE_PATHS.snapshotMeta, true);
      case EDGE_PATHS.liveSnapshot:
      case EDGE_PATHS.liveSnapshotMeta:
        if (!read) return refuse(405, 'use GET', { allow: 'GET, HEAD' });
        return serveLive(request, pathname === EDGE_PATHS.liveSnapshotMeta);
      case EDGE_PATHS.publish:
        if (request.method !== 'PUT' && request.method !== 'POST') {
          return refuse(405, 'use PUT', { allow: 'PUT, POST' });
        }
        return publish(request);
      case EDGE_PATHS.health:
        if (!read) return refuse(405, 'use GET', { allow: 'GET, HEAD' });
        return json(
          200,
          {
            ok: true,
            publisher,
            delaySeconds: options.delaySeconds,
            live: live(now)?.sequence ?? null,
            public: delayed(now)?.sequence ?? null,
          },
          OPEN,
        );
      case EDGE_PATHS.token: {
        if (!options.token) return refuse(404, 'not found');
        if (!read) return refuse(405, 'use GET', { allow: 'GET, HEAD' });
        const { symbol, address, chainId, decimals } = options.token;
        return json(
          200,
          {
            ok: true,
            // The rule for the live channel: hold this much of this token on this chain.
            token: { symbol, address: address.toLowerCase(), chainId, decimals },
            minBalance: options.minBalance.toString(),
            minHolding: (options.minBalance / 10n ** BigInt(decimals)).toString(),
            // How it is checked: balanceOf(wallet) on the token, read again after this long.
            recheckSeconds: recheck,
            keyTtlSeconds: KEY_TTL_SECONDS,
            channels: {
              live: {
                path: EDGE_PATHS.liveSnapshot,
                needs: 'a holder key',
                sequence: live(now)?.sequence ?? null,
              },
              public: {
                path: EDGE_PATHS.snapshot,
                needs: 'nothing',
                delaySeconds: options.delaySeconds,
                sequence: delayed(now)?.sequence ?? null,
              },
            },
            // Wallets whose key was used in the last day and that held enough. A count only.
            holdersSeen: store.holdersSince(now - 86_400),
          },
          OPEN,
        );
      }
      default:
        return refuse(404, 'not found');
    }
  }

  return { fetch };
}

/** A store in memory, for tests and for trying the edge locally. */
export class MemoryStore implements EdgeStore {
  readonly #snapshots: { info: SnapshotInfo; body: string }[] = [];
  readonly #balances = new Map<string, BalanceRead>();

  newest(): SnapshotInfo | null {
    return this.#snapshots.at(-1)?.info ?? null;
  }
  newestReceivedBy(receivedAt: number, now: number): SnapshotInfo | null {
    for (let i = this.#snapshots.length - 1; i >= 0; i--) {
      const { info } = this.#snapshots[i]!;
      if (info.receivedAt <= receivedAt && info.expiresAt > now) return info;
    }
    return null;
  }
  body(sequence: number): string | null {
    return this.#snapshots.find((s) => s.info.sequence === sequence)?.body ?? null;
  }
  put(info: SnapshotInfo, body: string): void {
    this.#snapshots.push({ info, body });
  }
  pruneBelow(sequence: number): void {
    while (this.#snapshots[0] && this.#snapshots[0].info.sequence < sequence)
      this.#snapshots.shift();
  }
  balance(address: Address): BalanceRead | null {
    return this.#balances.get(address.toLowerCase()) ?? null;
  }
  setBalance(address: Address, read: BalanceRead): void {
    this.#balances.set(address.toLowerCase(), read);
  }
  holdersSince(since: number): number {
    let count = 0;
    for (const read of this.#balances.values()) if (read.holds && read.at >= since) count++;
    return count;
  }
  get size(): number {
    return this.#snapshots.length;
  }
}
