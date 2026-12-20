import { DurableObject } from 'cloudflare:workers';
import { createEdge } from '../../src/core.ts';
import type { BalanceRead, EdgeStore, SnapshotInfo } from '../../src/core.ts';

/*
 * The edge as a Cloudflare Worker. One Durable Object holds everything in its SQLite storage:
 * the snapshots still worth serving and the last balance read for each holder key seen.
 */

interface Env {
  /** The publisher's address: the only signer whose snapshots are stored. */
  PUBLISHER: string;
  /** How far the public channel runs behind the live one, in seconds. */
  DELAY_SECONDS: string;
  /** The token whose holders get the live channel, and where to read it. */
  TOKEN_ADDRESS: string;
  TOKEN_RPC: string;
  /** The token's ticker and its chain's id, stated at /v1/token. */
  TOKEN_SYMBOL: string;
  TOKEN_CHAIN_ID: string;
  /** The least a wallet must hold, in whole tokens of 18 decimals. */
  MIN_HOLDING: string;
  /** Secret: what the publisher sends to push a snapshot. */
  PUSH_TOKEN: string;
  /**
   * Optional: a service that reads balances for this Worker, and the secret it wants. The
   * public RPC refuses most requests made straight from a Worker, whose address is shared.
   */
  BALANCE_URL?: string;
  BALANCE_TOKEN?: string;
}

type Address = `0x${string}`;

/** A snapshot is stored in pieces: one SQLite value holds at most 2 MB. */
const CHUNK_CHARS = 400_000;

class SqlStore implements EdgeStore {
  readonly #sql: SqlStorage;

  constructor(sql: SqlStorage) {
    this.#sql = sql;
    sql.exec(`CREATE TABLE IF NOT EXISTS snapshots (
      sequence INTEGER PRIMARY KEY, received_at INTEGER NOT NULL, expires_at INTEGER NOT NULL,
      info TEXT NOT NULL)`);
    sql.exec(`CREATE TABLE IF NOT EXISTS chunks (
      sequence INTEGER NOT NULL, idx INTEGER NOT NULL, data TEXT NOT NULL,
      PRIMARY KEY (sequence, idx))`);
    sql.exec(`CREATE TABLE IF NOT EXISTS balances (
      address TEXT PRIMARY KEY, holds INTEGER NOT NULL, at INTEGER NOT NULL)`);
  }

  #info(rows: Record<string, SqlStorageValue>[]): SnapshotInfo | null {
    const row = rows[0];
    return row ? (JSON.parse(row['info'] as string) as SnapshotInfo) : null;
  }

  newest(): SnapshotInfo | null {
    return this.#info(
      this.#sql.exec('SELECT info FROM snapshots ORDER BY sequence DESC LIMIT 1').toArray(),
    );
  }

  newestReceivedBy(receivedAt: number, now: number): SnapshotInfo | null {
    return this.#info(
      this.#sql
        .exec(
          `SELECT info FROM snapshots WHERE received_at <= ? AND expires_at > ?
           ORDER BY sequence DESC LIMIT 1`,
          receivedAt,
          now,
        )
        .toArray(),
    );
  }

  body(sequence: number): string | null {
    const rows = this.#sql
      .exec('SELECT data FROM chunks WHERE sequence = ? ORDER BY idx', sequence)
      .toArray();
    return rows.length === 0 ? null : rows.map((r) => r['data'] as string).join('');
  }

  put(info: SnapshotInfo, body: string): void {
    this.#sql.exec(
      'INSERT INTO snapshots (sequence, received_at, expires_at, info) VALUES (?, ?, ?, ?)',
      info.sequence,
      info.receivedAt,
      info.expiresAt,
      JSON.stringify(info),
    );
    for (let i = 0, idx = 0; i < body.length; i += CHUNK_CHARS, idx++) {
      this.#sql.exec(
        'INSERT INTO chunks (sequence, idx, data) VALUES (?, ?, ?)',
        info.sequence,
        idx,
        body.slice(i, i + CHUNK_CHARS),
      );
    }
    // Balance reads older than a day are of no use: the next request reads the chain anyway.
    this.#sql.exec('DELETE FROM balances WHERE at < ?', info.receivedAt - 86_400);
  }

  pruneBelow(sequence: number): void {
    this.#sql.exec('DELETE FROM chunks WHERE sequence < ?', sequence);
    this.#sql.exec('DELETE FROM snapshots WHERE sequence < ?', sequence);
  }

  balance(address: Address): BalanceRead | null {
    const row = this.#sql
      .exec('SELECT holds, at FROM balances WHERE address = ?', address.toLowerCase())
      .toArray()[0];
    return row ? { holds: row['holds'] === 1, at: row['at'] as number } : null;
  }

  setBalance(address: Address, read: BalanceRead): void {
    this.#sql.exec(
      `INSERT INTO balances (address, holds, at) VALUES (?, ?, ?)
       ON CONFLICT (address) DO UPDATE SET holds = excluded.holds, at = excluded.at`,
      address.toLowerCase(),
      read.holds ? 1 : 0,
      read.at,
    );
  }

  holdersSince(since: number): number {
    const row = this.#sql
      .exec('SELECT COUNT(*) AS n FROM balances WHERE holds = 1 AND at >= ?', since)
      .toArray()[0];
    return Number(row?.['n'] ?? 0);
  }
}

/** ERC-20 balanceOf, as one JSON-RPC call. */
async function readBalance(rpc: string, token: string, owner: Address): Promise<bigint> {
  const response = await fetch(rpc, {
    method: 'POST',
    // A Worker sends no User-Agent of its own, and some RPC hosts refuse a request without one.
    headers: { 'content-type': 'application/json', 'user-agent': 'accuard-feed/1' },
    body: JSON.stringify({
      jsonrpc: '2.0',
      id: 1,
      method: 'eth_call',
      params: [
        { to: token, data: `0x70a08231${owner.slice(2).toLowerCase().padStart(64, '0')}` },
        'latest',
      ],
    }),
    signal: AbortSignal.timeout(8_000),
  });
  if (!response.ok) throw new Error(`rpc answered ${response.status}`);
  const answer = (await response.json()) as { result?: unknown };
  if (typeof answer.result !== 'string' || !/^0x[0-9a-fA-F]{64}$/.test(answer.result)) {
    throw new Error('rpc gave no balance');
  }
  return BigInt(answer.result);
}

/**
 * The public RPC limits how often one address may ask, and a Worker shares its address with
 * others, so a read is often refused (429) through no fault of ours. Ask again a few times.
 */
async function balanceOf(rpc: string, token: string, owner: Address): Promise<bigint> {
  let last: unknown;
  for (const wait of [0, 400, 1200, 2500]) {
    if (wait) await new Promise((resolve) => setTimeout(resolve, wait + Math.random() * 300));
    try {
      return await readBalance(rpc, token, owner);
    } catch (error) {
      last = error;
    }
  }
  throw last;
}

/** Ask the balance service, if one is set. */
async function balanceFromService(env: Env, owner: Address): Promise<bigint> {
  const response = await fetch(`${env.BALANCE_URL}?owner=${owner}`, {
    headers: { authorization: `Bearer ${env.BALANCE_TOKEN}`, 'user-agent': 'accuard-feed/1' },
    signal: AbortSignal.timeout(20_000),
  });
  if (!response.ok) throw new Error(`the balance service answered ${response.status}`);
  const answer = (await response.json()) as { balance?: unknown };
  if (typeof answer.balance !== 'string' || !/^\d+$/.test(answer.balance)) {
    throw new Error('the balance service gave no balance');
  }
  return BigInt(answer.balance);
}

export class FeedEdge extends DurableObject<Env> {
  readonly #edge: ReturnType<typeof createEdge>;

  constructor(ctx: DurableObjectState, env: Env) {
    super(ctx, env);
    if (!/^0x[0-9a-fA-F]{40}$/.test(env.PUBLISHER)) throw new Error('PUBLISHER is not an address');
    if (!/^0x[0-9a-fA-F]{40}$/.test(env.TOKEN_ADDRESS)) {
      throw new Error('TOKEN_ADDRESS is not an address');
    }
    if (!/^https:\/\//.test(env.TOKEN_RPC)) throw new Error('TOKEN_RPC must be an https URL');
    this.#edge = createEdge({
      publisher: env.PUBLISHER as Address,
      delaySeconds: Number(env.DELAY_SECONDS),
      pushToken: env.PUSH_TOKEN,
      store: new SqlStore(ctx.storage.sql),
      minBalance: BigInt(env.MIN_HOLDING) * 10n ** 18n,
      token: {
        symbol: env.TOKEN_SYMBOL,
        address: env.TOKEN_ADDRESS as Address,
        chainId: Number(env.TOKEN_CHAIN_ID),
        decimals: 18,
      },
      balanceOf: async (owner) => {
        if (env.BALANCE_URL && env.BALANCE_TOKEN) {
          try {
            return await balanceFromService(env, owner);
          } catch (error) {
            console.error(
              'balance service failed:',
              error instanceof Error ? error.message : error,
            );
          }
        }
        try {
          return await balanceOf(env.TOKEN_RPC, env.TOKEN_ADDRESS, owner);
        } catch (error) {
          // The edge answers 503 or falls back to its last read; the reason is only for the log.
          console.error('balance read failed:', error instanceof Error ? error.message : error);
          throw error;
        }
      },
    });
  }

  override fetch(request: Request): Promise<Response> {
    return this.#edge.fetch(request);
  }
}

interface EdgeExports {
  FeedEdge: DurableObjectNamespace<FeedEdge>;
}

export default {
  async fetch(request: Request, _env: Env, ctx: ExecutionContext & { exports: EdgeExports }) {
    const url = new URL(request.url);
    // Plain http is sent to https, except on this machine, where `cf dev` has no certificate.
    const local = url.hostname === 'localhost' || url.hostname === '127.0.0.1';
    if (url.protocol === 'http:' && !local) {
      url.protocol = 'https:';
      return Response.redirect(url.toString(), 301);
    }
    try {
      return await ctx.exports.FeedEdge.getByName('main').fetch(request);
    } catch (error) {
      console.error('edge failed', error);
      return Response.json(
        { ok: false, why: 'the feed is not available just now' },
        { status: 503 },
      );
    }
  },
};
