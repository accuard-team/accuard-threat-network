import { createServer, request } from 'node:http';
import type { IncomingHttpHeaders, Server } from 'node:http';
import { connect } from 'node:net';
import type { AddressInfo } from 'node:net';
import { generatePrivateKey } from 'viem/accounts';
import { attesterFromPrivateKey, signRecord } from '@accuard-tn/format';
import type { Attester, RecordDraft, ThreatRecord } from '@accuard-tn/format';
import { buildSnapshot } from '@accuard-tn/filter';
import type { Snapshot } from '@accuard-tn/filter';

export const T0 = 1_797_000_000;
export const DAY = 86_400;
export const CHAIN = 4663;
export const BAD = '0xbad0000000000000000000000000000000000001';
export const BAD2 = '0xbad0000000000000000000000000000000000002';
export const CLEAN = '0x1111111111111111111111111111111111111111';

export const publisher = attesterFromPrivateKey(generatePrivateKey());
export const impostor = attesterFromPrivateKey(generatePrivateKey());
export const reporter = attesterFromPrivateKey(generatePrivateKey());
export const sensor = attesterFromPrivateKey(generatePrivateKey());

/** A signed bad-address record. With `by: sensor` it is a honeypot capture and confirms at once. */
export function badAddress(
  now: number,
  address: string = BAD,
  by: Attester = reporter,
  over: Partial<RecordDraft> = {},
): Promise<ThreatRecord> {
  return signRecord(
    {
      type: 'bad-address',
      chainId: CHAIN,
      firstSeen: now,
      expiresAt: now + 30 * DAY,
      severity: 'high',
      source: by === sensor ? 'honeypot' : 'report',
      subject: { address, kind: 'contract', evidence: 'drainer' },
      ...over,
    } as RecordDraft,
    by,
  );
}

/** A snapshot flagging `addresses`, signed by `by`, built without a registry. */
export async function snapshotOf(
  sequence: number,
  createdAt: number,
  addresses: string[] = [BAD],
  by: Attester = publisher,
  ttlSeconds = 7 * DAY,
): Promise<Snapshot> {
  const records = [];
  for (const a of addresses) {
    const record = await badAddress(createdAt, a);
    records.push({ record, status: 'confirmed', expiresAt: record.expiresAt });
  }
  return buildSnapshot(records, { publisher: by, sequence, createdAt, ttlSeconds });
}

export function listen(server: Server): Promise<string> {
  return new Promise((resolve) => {
    server.listen(0, '127.0.0.1', () => {
      resolve(`http://127.0.0.1:${(server.address() as AddressInfo).port}`);
    });
  });
}

export function close(server: Server): Promise<void> {
  return new Promise((resolve) => {
    if (!server.listening) return resolve();
    server.close(() => resolve());
    server.closeAllConnections();
  });
}

export interface Mirror {
  url: string;
  /** What the next request gets. */
  status: number;
  body: string | Buffer;
  etag: string | null;
  /** Never answer (for timeouts). */
  hang: boolean;
  /** Every request seen: method, URL, headers and body. */
  seen: { method: string; url: string; headers: IncomingHttpHeaders; body: string }[];
  server: Server;
}

/** A static host standing in for a mirror: serves whatever the test sets. */
export async function mirror(): Promise<Mirror> {
  const m: Mirror = {
    url: '',
    status: 200,
    body: '',
    etag: null,
    hang: false,
    seen: [],
    server: createServer((req, res) => {
      let body = '';
      req.on('data', (c: Buffer) => (body += c.toString()));
      req.on('end', () => {
        m.seen.push({ method: req.method ?? '', url: req.url ?? '', headers: req.headers, body });
        if (m.hang) return;
        if (m.etag && req.headers['if-none-match'] === m.etag) {
          res.writeHead(304, { etag: m.etag }).end();
          return;
        }
        res.writeHead(m.status, m.etag ? { etag: m.etag } : {}).end(m.body);
      });
    }),
  };
  m.url = `${await listen(m.server)}/snapshot.json`;
  return m;
}

/** A URL nothing listens on. */
export async function deadUrl(): Promise<string> {
  const s = createServer();
  const base = await listen(s);
  await close(s);
  return `${base}/v1/snapshot`;
}

export interface RawResponse {
  status: number;
  headers: IncomingHttpHeaders;
  body: string;
}

/**
 * A request sent exactly as given: the path is not normalised and the body need not match the
 * declared length. fetch would tidy both away.
 */
export function raw(
  base: string,
  options: { method?: string; path: string; headers?: Record<string, string>; body?: string },
): Promise<RawResponse> {
  return new Promise((resolve, reject) => {
    const u = new URL(base);
    const req = request(
      {
        host: u.hostname,
        port: u.port,
        method: options.method ?? 'GET',
        path: options.path,
        headers: options.headers ?? {},
      },
      (res) => {
        let body = '';
        res.on('data', (c: Buffer) => (body += c.toString()));
        res.on('end', () => resolve({ status: res.statusCode ?? 0, headers: res.headers, body }));
      },
    );
    req.on('error', reject);
    if (options.body !== undefined) req.write(options.body);
    if (options.headers?.['content-length'] === undefined || options.body !== undefined) req.end();
    else req.flushHeaders();
  });
}

/**
 * Send a chunked POST with no declared length, 8 KiB at a time, up to `total` bytes. Resolves
 * with how much was written before the server cut the connection (or `cut: false` if it never
 * did).
 */
export function flood(
  base: string,
  path: string,
  total: number,
): Promise<{ sent: number; cut: boolean }> {
  return new Promise((resolve) => {
    const u = new URL(base);
    const socket = connect(Number(u.port), u.hostname);
    const chunk = `2000\r\n${' '.repeat(8192)}\r\n`;
    let sent = 0;
    let done = false;
    const finish = (cut: boolean) => {
      if (done) return;
      done = true;
      socket.destroy();
      resolve({ sent, cut });
    };
    socket.on('error', () => finish(true));
    socket.on('close', () => finish(true));
    const more = () => {
      if (done) return;
      if (sent >= total) {
        setTimeout(() => finish(false), 500);
        return;
      }
      sent += 8192;
      socket.write(chunk, () => setImmediate(more));
    };
    socket.write(
      `POST ${path} HTTP/1.1\r\nhost: feed\r\ncontent-type: application/json\r\ntransfer-encoding: chunked\r\n\r\n`,
      more,
    );
  });
}
