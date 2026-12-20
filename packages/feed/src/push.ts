import { FetchFailure, checkUrl, fetchCapped } from './http.ts';
import type { FetchLike } from './http.ts';

/*
 * The publisher's side of a hosted edge: hand it a signed snapshot. The edge checks the
 * signature itself before storing anything, so the push token only keeps strangers from making
 * it do that work; it cannot be used to publish a snapshot the publisher did not sign.
 */

export interface PushOptions {
  /** The edge's publish URL, such as https://feed.example/v1/publish. https only, except loopback. */
  url: string;
  /** The push token. Never logged, never put in the URL. */
  token: string;
  /** The snapshot file exactly as it was written. */
  body: string;
  /** Default 30000. */
  timeoutMs?: number;
  allowHttp?: boolean;
  fetch?: FetchLike;
}

export type PushResult =
  { ok: true; stored: boolean; sequence: number } | { ok: false; why: string };

export async function pushSnapshot(options: PushOptions): Promise<PushResult> {
  let url: string;
  try {
    url = checkUrl(options.url, options.allowHttp);
  } catch (e) {
    return { ok: false, why: (e as Error).message };
  }
  if (!/^[\x21-\x7e]{32,2048}$/.test(options.token)) {
    return { ok: false, why: 'the push token must be 32 or more printable characters' };
  }
  try {
    const res = await fetchCapped(
      url,
      {
        method: 'PUT',
        headers: {
          'content-type': 'application/json',
          accept: 'application/json',
          authorization: `Bearer ${options.token}`,
        },
        body: options.body,
      },
      [200, 400, 401, 403, 409, 413],
      {
        timeoutMs: options.timeoutMs ?? 30_000,
        maxBytes: 64 * 1024,
        ...(options.fetch ? { fetch: options.fetch } : {}),
      },
    );
    let answer: { ok?: unknown; stored?: unknown; sequence?: unknown; why?: unknown } = {};
    try {
      answer = JSON.parse(Buffer.from(res.body).toString('utf8')) as typeof answer;
    } catch {
      // fall through: the status says enough
    }
    if (res.status === 200 && answer.ok === true && typeof answer.sequence === 'number') {
      return { ok: true, stored: answer.stored === true, sequence: answer.sequence };
    }
    const why = typeof answer.why === 'string' ? answer.why.slice(0, 200) : 'no reason given';
    return { ok: false, why: `the edge answered ${res.status}: ${why}` };
  } catch (e) {
    return { ok: false, why: e instanceof FetchFailure ? e.message : 'the push failed' };
  }
}
