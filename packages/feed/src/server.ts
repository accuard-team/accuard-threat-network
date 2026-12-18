import { createServer } from 'node:http';
import type { IncomingMessage, Server, ServerResponse } from 'node:http';
import { verifyRecord } from '@accuard-tn/format';
import type { Hex } from '@accuard-tn/format';
import type { Outcome, SubmitResult } from '@accuard-tn/registry';
import { FEED_PATHS } from './protocol.ts';
import type { LogHead, RecordStatus, SnapshotMeta } from './protocol.ts';
import { SnapshotPublisher } from './publisher.ts';
import type { CycleResult, PublisherOptions } from './publisher.ts';
import { FixedWindowLimiter } from './rate-limit.ts';

/*
 * The feed server. It publishes one thing (the latest signed snapshot) and accepts one thing
 * (signed reports). It answers no question about an address, a text or a tool: lookups happen on
 * the client, against the snapshot it downloaded.
 *
 * Every request is hostile until shown otherwise. Paths are compared as strings and never touch
 * the file system. Read routes answer from memory or one indexed query. The only body read is a
 * report, capped in size and time.
 */

export interface RateLimitOptions {
  /** Default 60. All keys share one fixed window. */
  windowSeconds?: number;
  /** Reports per client IP per window, valid or not. Default 30. */
  perIp?: number;
  /** Reports per reporter address per window, counted once its signature checks out. Default 10. */
  perReporter?: number;
  /** Most keys remembered per window; new ones past it are refused. Default 100000. */
  maxKeys?: number;
}

export interface FeedServerOptions extends PublisherOptions {
  /**
   * Seconds between publisher cycles while the server listens. Default 60. With 0 there is no
   * timer and nothing is published until `publishOnce()` is called.
   */
  intervalSeconds?: number;
  /** Largest report body accepted. Default 512 KiB (a record's calldata alone may be 256 KiB). */
  maxReportBytes?: number;
  /** Reports waiting for the registry at once; more get 503. They are checked one at a time. Default 16. */
  maxPendingReports?: number;
  rateLimit?: RateLimitOptions;
  /** `max-age` of the snapshot, in seconds: how long a mirror or cache may serve it unchecked. Default 60. */
  snapshotMaxAgeSeconds?: number;
  /** Open connections allowed at once. Default 512. */
  maxConnections?: number;
  /**
   * Who a request is from, for the per-IP limit. Default: the socket's remote address. Behind a
   * reverse proxy every request has the proxy's address: pass a function that reads the header
   * your proxy sets (and only that one).
   */
  clientIp?: (req: IncomingMessage) => string;
  /** Called after every timer-driven cycle. */
  onCycle?: (result: Outcome<CycleResult>) => void;
  /** Called with errors that were answered with a 500 or 503. Nothing of them reaches the client. */
  onError?: (error: unknown) => void;
}

export type FeedServer = Server & {
  /** Run one publisher cycle now. Tests call this instead of waiting for the timer. */
  publishOnce(): Promise<Outcome<CycleResult>>;
  /** The snapshot being served, or null before the first cycle. */
  snapshotMeta(): SnapshotMeta | null;
};

const JSON_TYPE = 'application/json; charset=utf-8';
const NO_STORE = 'no-store';
const ID = /^0x[0-9a-f]{64}$/;

type Headers = Record<string, string | number>;

function reply(
  req: IncomingMessage,
  res: ServerResponse,
  status: number,
  body: Buffer | null,
  headers: Headers,
): void {
  res.writeHead(status, {
    'x-content-type-options': 'nosniff',
    ...(body ? { 'content-type': JSON_TYPE, 'content-length': body.length } : {}),
    ...headers,
  });
  res.end(body && req.method !== 'HEAD' ? body : undefined);
}

function json(
  req: IncomingMessage,
  res: ServerResponse,
  status: number,
  value: unknown,
  headers: Headers = {},
): void {
  reply(req, res, status, Buffer.from(`${JSON.stringify(value)}\n`), {
    'cache-control': NO_STORE,
    ...headers,
  });
}

/** RFC 9110 If-None-Match, weak comparison. */
function etagMatches(header: string | undefined, etag: string): boolean {
  if (!header || header.length > 1024) return false;
  return header.split(',').some((part) => {
    const tag = part.trim();
    return tag === '*' || tag === etag || tag === `W/${etag}`;
  });
}

type Body = { kind: 'ok'; bytes: Buffer } | { kind: 'too-large' } | { kind: 'aborted' };

/**
 * Read a request body, keeping at most `keep` bytes. A longer body is read to its end and
 * dropped, so the refusal reaches a client that is still sending; past `hardCap` the connection
 * is cut instead.
 */
function readBody(req: IncomingMessage, keep: number, hardCap: number): Promise<Body> {
  return new Promise((resolve) => {
    const chunks: Buffer[] = [];
    let size = 0;
    req.on('data', (chunk: Buffer) => {
      size += chunk.length;
      if (size > hardCap) {
        req.destroy();
        resolve({ kind: 'aborted' });
      } else if (size <= keep) {
        chunks.push(chunk);
      } else {
        chunks.length = 0;
      }
    });
    req.on('end', () =>
      resolve(size > keep ? { kind: 'too-large' } : { kind: 'ok', bytes: Buffer.concat(chunks) }),
    );
    req.on('error', () => resolve({ kind: 'aborted' }));
    req.on('close', () => resolve({ kind: 'aborted' }));
  });
}

/** JSON.parse that refuses a `__proto__` key anywhere, so no later merge can be poisoned. */
function parseJson(text: string): unknown {
  return JSON.parse(text, (key, value: unknown) => {
    if (key === '__proto__') throw new SyntaxError('forbidden key');
    return value;
  });
}

function defaultClientIp(req: IncomingMessage): string {
  const a = req.socket.remoteAddress ?? 'unknown';
  return a.startsWith('::ffff:') ? a.slice(7) : a;
}

/**
 * What a reporter is told. The registry's reason is public wording, except when the proof could
 * not be run: that one quotes the verifier's error, which may name internal hosts.
 */
function publicReason(result: SubmitResult): string {
  if (result.reason.startsWith('proof could not be run')) {
    return 'the proof could not be checked right now; left unconfirmed';
  }
  return result.reason.slice(0, 400);
}

/**
 * Build the feed server. It does not listen: call `listen()` yourself (tests bind 127.0.0.1:0).
 * While it listens it runs the publisher loop; `close()` stops the loop.
 */
export function createFeedServer(options: FeedServerOptions): FeedServer {
  const { registry } = options;
  const clock = options.clock ?? (() => Math.floor(Date.now() / 1000));
  const publisher = new SnapshotPublisher(options);
  const interval = options.intervalSeconds ?? 60;
  if (!Number.isFinite(interval) || interval < 0) {
    throw new RangeError('intervalSeconds must be 0 or more');
  }
  const maxReport = options.maxReportBytes ?? 512 * 1024;
  const maxPending = options.maxPendingReports ?? 16;
  const maxAge = options.snapshotMaxAgeSeconds ?? 60;
  if (!Number.isInteger(maxAge) || maxAge < 0) {
    throw new RangeError('snapshotMaxAgeSeconds must be a whole number, 0 or more');
  }
  const clientIp = options.clientIp ?? defaultClientIp;
  const limits = {
    windowSeconds: options.rateLimit?.windowSeconds ?? 60,
    ...(options.rateLimit?.maxKeys !== undefined ? { maxKeys: options.rateLimit.maxKeys } : {}),
    clock,
  };
  const ipLimiter = new FixedWindowLimiter({ ...limits, limit: options.rateLimit?.perIp ?? 30 });
  const reporterLimiter = new FixedWindowLimiter({
    ...limits,
    limit: options.rateLimit?.perReporter ?? 10,
  });
  const snapshotCache = `public, max-age=${maxAge}`;

  // Reports go to the registry one at a time: a proof check starts a private fork, and two
  // copies of one record must not race each other into the table.
  let pending = 0;
  let tail: Promise<unknown> = Promise.resolve();
  function enqueue<T>(work: () => Promise<T>): Promise<T> | null {
    if (pending >= maxPending) return null;
    pending++;
    const run = tail.then(work);
    const done = () => {
      pending--;
    };
    tail = run.then(done, done);
    return run;
  }

  async function report(req: IncomingMessage, res: ServerResponse): Promise<void> {
    const ip = ipLimiter.take(clientIp(req));
    const declared = Number(req.headers['content-length'] ?? 0);
    const hardCap = maxReport * 8;
    if (!Number.isFinite(declared) || declared > hardCap) {
      json(req, res, 413, { ok: false, why: 'body too large' }, { connection: 'close' });
      return;
    }
    const type = (req.headers['content-type'] ?? '').split(';', 1)[0]!.trim().toLowerCase();
    const wanted = ip.ok && type === 'application/json';
    const body = await readBody(req, wanted ? maxReport : 0, hardCap);
    if (body.kind === 'aborted') return;
    if (!ip.ok) {
      json(
        req,
        res,
        429,
        { ok: false, why: 'too many reports from this address' },
        {
          'retry-after': ip.retryAfterSeconds,
        },
      );
      return;
    }
    if (type !== 'application/json') {
      json(req, res, 415, { ok: false, why: 'send application/json' });
      return;
    }
    if (body.kind === 'too-large') {
      json(req, res, 413, { ok: false, why: 'body too large' });
      return;
    }
    let input: unknown;
    try {
      input = parseJson(new TextDecoder('utf-8', { fatal: true }).decode(body.bytes));
    } catch {
      json(req, res, 400, { ok: false, why: 'body is not JSON' });
      return;
    }
    // Checked here as well as in the registry, so the per-reporter limit is only ever charged
    // to an address that really signed: nobody can use up someone else's allowance.
    const check = await verifyRecord(input);
    if (!check.ok) {
      json(req, res, 422, { ok: false, why: check.why.slice(0, 400) });
      return;
    }
    const allowed = reporterLimiter.take(check.record.reporter);
    if (!allowed.ok) {
      json(
        req,
        res,
        429,
        { ok: false, why: 'too many reports from this reporter' },
        {
          'retry-after': allowed.retryAfterSeconds,
        },
      );
      return;
    }
    const queued = enqueue(() => registry.submit(input));
    if (!queued) {
      json(req, res, 503, { ok: false, why: 'busy: try again shortly' }, { 'retry-after': 5 });
      return;
    }
    let outcome: Outcome<SubmitResult>;
    try {
      outcome = await queued;
    } catch (e) {
      // The verifier failed in a way the registry does not class as "environment" (an RPC
      // timeout, say). Nothing was stored, so the reporter can simply send it again.
      options.onError?.(e);
      json(
        req,
        res,
        503,
        { ok: false, why: 'the report could not be checked right now; send it again later' },
        { 'retry-after': 30 },
      );
      return;
    }
    if (!outcome.ok) {
      const status = outcome.why === 'record already submitted' ? 409 : 422;
      json(req, res, status, { ok: false, why: outcome.why.slice(0, 400) });
      return;
    }
    json(req, res, 200, {
      ok: true,
      id: outcome.value.id,
      status: outcome.value.status,
      reason: publicReason(outcome.value),
    });
  }

  function read(req: IncomingMessage, res: ServerResponse, path: string): void {
    const cur = publisher.current;
    switch (path) {
      case FEED_PATHS.snapshot: {
        if (!cur) {
          json(req, res, 503, { ok: false, why: 'no snapshot yet' }, { 'retry-after': 5 });
          return;
        }
        const headers = { etag: cur.etag, 'cache-control': snapshotCache };
        if (etagMatches(req.headers['if-none-match'], cur.etag)) {
          reply(req, res, 304, null, headers);
        } else {
          reply(req, res, 200, cur.body, headers);
        }
        return;
      }
      case FEED_PATHS.snapshotMeta:
        if (!cur) {
          json(req, res, 503, { ok: false, why: 'no snapshot yet' }, { 'retry-after': 5 });
        } else {
          json(req, res, 200, cur.meta, { 'cache-control': 'no-cache' });
        }
        return;
      case FEED_PATHS.logHead:
        json(req, res, 200, registry.logHead() satisfies LogHead);
        return;
      case FEED_PATHS.health: {
        const live = cur !== null && cur.snapshot.expiresAt > clock();
        json(req, res, live ? 200 : 503, {
          ok: live,
          sequence: cur?.meta.sequence ?? null,
          expiresAt: cur?.meta.expiresAt ?? null,
        });
        return;
      }
    }
    const id = path.slice(FEED_PATHS.records.length);
    const stored = ID.test(id) ? registry.get(id as Hex) : null;
    if (!stored) {
      json(req, res, 404, { ok: false, why: 'unknown record' });
      return;
    }
    // Status only. The evidence text of an unconfirmed report is not republished here.
    json(req, res, 200, {
      id: stored.record.id,
      type: stored.record.type,
      chainId: stored.record.chainId,
      status: stored.status,
      confirmedBy: stored.confirmedBy,
      expiresAt: stored.expiresAt,
      submittedAt: stored.submittedAt,
    } satisfies RecordStatus);
  }

  async function handle(req: IncomingMessage, res: ServerResponse): Promise<void> {
    // The query string is ignored (mirrors add cache-busters), never interpreted.
    const path = (req.url ?? '').split('?', 1)[0]!;
    const isReport = path === FEED_PATHS.reports;
    const isRead =
      path === FEED_PATHS.snapshot ||
      path === FEED_PATHS.snapshotMeta ||
      path === FEED_PATHS.logHead ||
      path === FEED_PATHS.health ||
      path.startsWith(FEED_PATHS.records);
    if (!isReport && !isRead) {
      json(req, res, 404, { ok: false, why: 'not found' });
    } else if (isReport && req.method !== 'POST') {
      json(req, res, 405, { ok: false, why: 'method not allowed' }, { allow: 'POST' });
    } else if (isRead && req.method !== 'GET' && req.method !== 'HEAD') {
      json(req, res, 405, { ok: false, why: 'method not allowed' }, { allow: 'GET, HEAD' });
    } else if (isReport) {
      await report(req, res);
    } else {
      read(req, res, path);
    }
  }

  const server = createServer(
    // Slow or oversized requests are cut by the server itself, before any handler runs.
    {
      requestTimeout: 30_000,
      headersTimeout: 10_000,
      keepAliveTimeout: 5_000,
      maxHeaderSize: 8192,
    },
    (req, res) => {
      handle(req, res).catch((e: unknown) => {
        options.onError?.(e);
        if (res.headersSent) {
          res.destroy();
        } else {
          json(req, res, 500, { ok: false, why: 'internal error' }, { connection: 'close' });
        }
      });
    },
  );
  // A connection that neither sends nor reads for two minutes is dropped, so a client that
  // stops reading a download cannot hold its slot for ever.
  server.setTimeout(120_000);
  server.maxConnections = options.maxConnections ?? 512;
  server.maxRequestsPerSocket = 1000;

  let timer: NodeJS.Timeout | undefined;
  const tick = () => void publisher.cycle().then((r) => options.onCycle?.(r));
  server.on('listening', () => {
    if (interval === 0) return;
    tick();
    timer = setInterval(tick, interval * 1000);
  });
  server.on('close', () => clearInterval(timer));

  return Object.assign(server, {
    publishOnce: () => publisher.cycle(),
    snapshotMeta: () => publisher.current?.meta ?? null,
  });
}
