/*
 * The one place the client half touches the network. Every request has a deadline that covers
 * the body as well as the headers, a cap on how much of the answer is read, and no redirects.
 */

export type FetchLike = typeof fetch;

export interface FetchLimits {
  timeoutMs: number;
  maxBytes: number;
  fetch?: FetchLike;
  /** Cancels the request from outside (the client's `stop()`). */
  signal?: AbortSignal;
}

export interface Fetched {
  status: number;
  etag: string | null;
  /** Empty unless the status was one of `readBodyOn`. */
  body: Uint8Array;
}

/** A failed request, in words safe to show: no stack, no response text. */
export class FetchFailure extends Error {
  override name = 'FetchFailure';
}

const LOOPBACK = new Set(['127.0.0.1', 'localhost', '[::1]']);

/**
 * Check a feed URL before it is used. https only, except loopback or with `allowHttp`: the
 * snapshot is signed, so plain http cannot forge one, but it shows the network which feed a
 * machine follows and lets it hold updates back.
 */
export function checkUrl(input: string, allowHttp = false): string {
  let url: URL;
  try {
    url = new URL(input);
  } catch {
    throw new TypeError('feed URL is not a valid URL');
  }
  if (url.username !== '' || url.password !== '') {
    throw new TypeError('feed URL must not carry credentials');
  }
  if (url.protocol === 'https:') return url.href;
  if (url.protocol === 'http:' && (allowHttp || LOOPBACK.has(url.hostname))) return url.href;
  throw new TypeError('feed URL must be https (http is allowed for loopback only)');
}

function describe(e: unknown): string {
  if (e instanceof FetchFailure) return e.message;
  const err = e as { name?: unknown; cause?: { code?: unknown } };
  if (err.name === 'TimeoutError') return 'timed out';
  if (err.name === 'AbortError') return 'cancelled';
  const code = err.cause?.code;
  return typeof code === 'string' && /^[A-Z0-9_]{1,40}$/.test(code)
    ? `network error (${code})`
    : 'network error';
}

/**
 * Fetch `url` and read its body only when the status is in `readBodyOn`. Throws FetchFailure.
 * The cap counts decoded bytes, so a compressed response cannot expand past it.
 */
export async function fetchCapped(
  url: string,
  init: { method?: string; headers?: Record<string, string>; body?: string },
  readBodyOn: readonly number[],
  limits: FetchLimits,
): Promise<Fetched> {
  const deadline = AbortSignal.timeout(limits.timeoutMs);
  const signal = limits.signal ? AbortSignal.any([deadline, limits.signal]) : deadline;
  try {
    const res = await (limits.fetch ?? fetch)(url, {
      ...init,
      signal,
      redirect: 'error',
      // nothing ambient goes along: no cookies, no referrer
      credentials: 'omit',
      referrerPolicy: 'no-referrer',
      cache: 'no-store',
    });
    const etag = res.headers.get('etag');
    if (!readBodyOn.includes(res.status) || !res.body) {
      await res.body?.cancel().catch(() => undefined);
      return { status: res.status, etag, body: new Uint8Array(0) };
    }
    const declared = Number(res.headers.get('content-length') ?? 0);
    if (declared > limits.maxBytes) {
      await res.body.cancel().catch(() => undefined);
      throw new FetchFailure('response too large');
    }
    const reader = res.body.getReader();
    const chunks: Uint8Array[] = [];
    let size = 0;
    for (;;) {
      const { done, value } = await reader.read();
      if (done) break;
      size += value.length;
      if (size > limits.maxBytes) {
        await reader.cancel().catch(() => undefined);
        throw new FetchFailure('response too large');
      }
      chunks.push(value);
    }
    return { status: res.status, etag, body: Buffer.concat(chunks) };
  } catch (e) {
    throw new FetchFailure(describe(e));
  }
}
