import { existsSync, renameSync, rmSync } from 'node:fs';
import { LocalFilter, SnapshotError, snapshotDigest } from '@accuard-tn/filter';
import type { Address, Hex, ThreatRecord } from '@accuard-tn/format';
import { writeTemp } from './atomic.ts';
import { FetchFailure, checkUrl, fetchCapped } from './http.ts';
import type { FetchLike } from './http.ts';
import { reportResponseSchema } from './protocol.ts';
import type { ReportReceipt } from './protocol.ts';

/*
 * The firewall side of distribution. The client downloads the whole signed snapshot and nothing
 * else: every request is a plain GET of a configured URL with, at most, the ETag of the snapshot
 * it already holds. It never sends an address, a text or a tool. Lookups go to the `LocalFilter`
 * it hands out, which reads memory only.
 *
 * A download is believed only after `LocalFilter.load` accepts it: publisher, signature, expiry
 * and sequence, in that order. Anything else is reported and the last good snapshot stays.
 */

export interface PullFailure {
  /** The URL that failed, or the local snapshot path. */
  source: string;
  why: string;
}

export interface Pulled {
  /** False when the feed still has the snapshot already held. */
  updated: boolean;
  sequence: number;
  /** The URL that answered. */
  url: string;
  /** Mirrors that were tried first and failed. */
  failures: PullFailure[];
}

export type RefreshResult =
  { ok: true; value: Pulled } | { ok: false; why: string; failures: PullFailure[] };

export type StaleReason = 'no-snapshot' | 'expired' | 'no-recent-pull';

export interface FeedStatus {
  /** Sequence of the snapshot held, or null. */
  sequence: number | null;
  expiresAt: number | null;
  /** Unix seconds of the last pull that reached a feed and got its current snapshot. */
  lastSuccessAt: number | null;
  lastAttemptAt: number | null;
  /** The most recent failure, cleared by the next pull with none. */
  lastError: PullFailure | null;
  stale: boolean;
  staleReason: StaleReason | null;
}

export interface FeedClientOptions {
  /**
   * Full URLs of the snapshot, tried in order until one gives an acceptable answer: the feed
   * server's `/v1/snapshot`, or the same file on any static host. https only, except loopback.
   */
  urls: string[];
  /**
   * Keys for URLs that need one, by URL exactly as written in `urls`: a holder key for the live
   * channel of a hosted feed. A key is sent as a bearer token to its own URL and to no other,
   * so a mirror never sees it. A URL that refuses the key fails like any other and the next URL
   * is tried, so list the public channel after the live one.
   */
  keys?: Record<string, string>;
  /** The only address whose snapshots are accepted. */
  publisher: Address;
  /** Where the verified snapshot is kept (mode 0600). Read back on the next start. */
  snapshotPath: string;
  /** Remembers the highest sequence accepted: rollback protection across restarts. */
  statePath: string;
  /** Seconds between pulls after `start()`. Default 300. */
  intervalSeconds?: number;
  /** Each wait is the interval times a random factor in [1 - jitter, 1 + jitter]. Default 0.2. */
  jitter?: number;
  /** Deadline for one download, body included. Default 15000. */
  timeoutMs?: number;
  /** Largest download read. Default 64 MiB. */
  maxBytes?: number;
  /** `stale` turns true when no pull has succeeded for this long. Default 3600. */
  staleAfterSeconds?: number;
  /** Allow plain http to hosts that are not loopback. Default false. */
  allowHttp?: boolean;
  /** Called with the new filter each time a newer snapshot is accepted (not for the one read from disk). */
  onUpdate?: (filter: LocalFilter, pulled: Pulled) => void;
  /** Called for every source that failed, including a download that was refused. */
  onError?: (failure: PullFailure) => void;
  /** Unix seconds. */
  clock?: () => number;
  /** Replaces the global fetch (tests). */
  fetch?: FetchLike;
}

const ETAG = /^(W\/)?"[\x21\x23-\x7e]{1,200}"$/;

function reason(e: unknown): string {
  if (e instanceof SnapshotError || e instanceof FetchFailure) return e.message;
  // A file-system or state-file problem. Its message may hold paths; the caller knows them.
  return 'could not be verified (snapshot or state file unreadable)';
}

export class FeedClient {
  readonly #o: FeedClientOptions;
  readonly #urls: string[];
  /** Bearer key per checked URL. */
  readonly #keys = new Map<string, string>();
  readonly #publisher: Address;
  readonly #clock: () => number;
  readonly #interval: number;
  readonly #jitter: number;
  readonly #staleAfter: number;
  readonly #since: number;
  /** ETag per URL of the snapshot held. Mirrors need not agree on ETags. */
  readonly #etags = new Map<string, string>();
  #filter: LocalFilter | null = null;
  #digest: Hex | null = null;
  #localTried = false;
  #lastSuccessAt: number | null = null;
  #lastAttemptAt: number | null = null;
  #lastError: PullFailure | null = null;
  #inFlight: Promise<RefreshResult> | null = null;
  #timer: NodeJS.Timeout | undefined;
  #running = false;
  #abort = new AbortController();

  /** Throws TypeError or RangeError on a bad configuration, before any request is made. */
  constructor(options: FeedClientOptions) {
    if (options.urls.length === 0) throw new TypeError('give at least one feed URL');
    if (!/^0x[0-9a-fA-F]{40}$/.test(options.publisher)) {
      throw new TypeError('publisher is not an address');
    }
    this.#o = options;
    this.#urls = options.urls.map((u) => checkUrl(u, options.allowHttp));
    for (const [url, key] of Object.entries(options.keys ?? {})) {
      const at = options.urls.indexOf(url);
      if (at < 0) throw new TypeError('a key was given for a URL that is not in urls');
      if (!/^[\x21-\x7e]{1,2048}$/.test(key))
        throw new TypeError('a key has characters a header cannot carry');
      this.#keys.set(this.#urls[at]!, key);
    }
    this.#publisher = options.publisher.toLowerCase() as Address;
    this.#clock = options.clock ?? (() => Math.floor(Date.now() / 1000));
    this.#interval = options.intervalSeconds ?? 300;
    this.#jitter = options.jitter ?? 0.2;
    this.#staleAfter = options.staleAfterSeconds ?? 3600;
    if (!(this.#interval > 0)) throw new RangeError('intervalSeconds must be above zero');
    if (!(this.#jitter >= 0 && this.#jitter < 1)) throw new RangeError('jitter must be in [0, 1)');
    if (!(this.#staleAfter > 0)) throw new RangeError('staleAfterSeconds must be above zero');
    this.#since = this.#clock();
  }

  /** The filter over the newest snapshot accepted, or null if there is none yet. */
  get filter(): LocalFilter | null {
    return this.#filter;
  }

  /**
   * True when the data should not be trusted as current: there is no snapshot, it has expired
   * (the filter then throws on every lookup), or no pull has succeeded for `staleAfterSeconds`.
   */
  get stale(): boolean {
    return this.#staleReason() !== null;
  }

  get status(): FeedStatus {
    const staleReason = this.#staleReason();
    return {
      sequence: this.#filter?.snapshot.sequence ?? null,
      expiresAt: this.#filter?.snapshot.expiresAt ?? null,
      lastSuccessAt: this.#lastSuccessAt,
      lastAttemptAt: this.#lastAttemptAt,
      lastError: this.#lastError,
      stale: staleReason !== null,
      staleReason,
    };
  }

  #staleReason(): StaleReason | null {
    const now = this.#clock();
    if (!this.#filter) return 'no-snapshot';
    if (now >= this.#filter.snapshot.expiresAt) return 'expired';
    if (now - (this.#lastSuccessAt ?? this.#since) > this.#staleAfter) return 'no-recent-pull';
    return null;
  }

  #verify(path: string): Promise<LocalFilter> {
    return LocalFilter.load(path, this.#publisher, {
      statePath: this.#o.statePath,
      clock: this.#clock,
      ...(this.#o.maxBytes !== undefined ? { maxBytes: this.#o.maxBytes } : {}),
    });
  }

  #fail(failures: PullFailure[], source: string, why: string): void {
    const failure = { source, why };
    failures.push(failure);
    this.#lastError = failure;
    try {
      this.#o.onError?.(failure);
    } catch {
      // a throwing callback must not stop the pull
    }
  }

  /**
   * Open the snapshot already on disk, with the same checks as a download. `refresh()` does this
   * itself the first time; call it directly to start without the network.
   */
  async loadLocal(): Promise<{ ok: true; value: LocalFilter } | { ok: false; why: string }> {
    this.#localTried = true;
    if (!existsSync(this.#o.snapshotPath)) return { ok: false, why: 'no local snapshot' };
    try {
      const filter = await this.#verify(this.#o.snapshotPath);
      this.#filter = filter;
      this.#digest = snapshotDigest(filter.snapshot);
      return { ok: true, value: filter };
    } catch (e) {
      return { ok: false, why: reason(e) };
    }
  }

  /**
   * One pull: try each URL in order and stop at the first acceptable answer. Never throws. A
   * source that fails or serves something unacceptable is reported and skipped; if all do, the
   * snapshot already held stays in use.
   */
  refresh(): Promise<RefreshResult> {
    this.#inFlight ??= this.#refresh().finally(() => {
      this.#inFlight = null;
    });
    return this.#inFlight;
  }

  async #refresh(): Promise<RefreshResult> {
    const failures: PullFailure[] = [];
    if (!this.#localTried) {
      const local = await this.loadLocal();
      if (!local.ok && local.why !== 'no local snapshot') {
        this.#fail(failures, this.#o.snapshotPath, local.why);
      }
    }
    this.#lastAttemptAt = this.#clock();
    for (const url of this.#urls) {
      let pulled: Pulled | null;
      try {
        pulled = await this.#pull(url, failures);
      } catch (e) {
        this.#fail(failures, url, reason(e));
        continue;
      }
      if (!pulled) continue;
      this.#lastSuccessAt = this.#clock();
      if (failures.length === 0) this.#lastError = null;
      if (pulled.updated && this.#filter) {
        try {
          this.#o.onUpdate?.(this.#filter, pulled);
        } catch {
          // a throwing callback must not undo an accepted snapshot
        }
      }
      return { ok: true, value: pulled };
    }
    return { ok: false, why: 'no feed URL gave an acceptable snapshot', failures };
  }

  async #pull(url: string, failures: PullFailure[]): Promise<Pulled | null> {
    const known = this.#filter ? this.#etags.get(url) : undefined;
    const key = this.#keys.get(url);
    const res = await fetchCapped(
      url,
      {
        headers: {
          accept: 'application/json',
          ...(known ? { 'if-none-match': known } : {}),
          ...(key ? { authorization: `Bearer ${key}` } : {}),
        },
      },
      [200],
      {
        timeoutMs: this.#o.timeoutMs ?? 15_000,
        maxBytes: this.#o.maxBytes ?? 64 * 1024 * 1024,
        signal: this.#abort.signal,
        ...(this.#o.fetch ? { fetch: this.#o.fetch } : {}),
      },
    );
    if (res.status === 304 && known && this.#filter) {
      return { updated: false, sequence: this.#filter.snapshot.sequence, url, failures };
    }
    if (res.status !== 200) {
      this.#fail(failures, url, `HTTP ${res.status}`);
      return null;
    }

    // Verified from the temp file, by the same code that opens a snapshot at start-up. Only a
    // file that passed is renamed over the good one.
    const tmp = writeTemp(this.#o.snapshotPath, res.body, 0o600);
    let filter: LocalFilter;
    try {
      filter = await this.#verify(tmp);
    } catch (e) {
      rmSync(tmp, { force: true });
      this.#fail(failures, url, reason(e));
      return null;
    }
    const etag = res.etag !== null && ETAG.test(res.etag) ? res.etag : null;
    const digest = snapshotDigest(filter.snapshot);
    if (this.#filter && digest === this.#digest) {
      // the same snapshot again (a mirror without ETags, or the first pull after a restart)
      rmSync(tmp, { force: true });
      if (etag) this.#etags.set(url, etag);
      return { updated: false, sequence: filter.snapshot.sequence, url, failures };
    }
    try {
      renameSync(tmp, this.#o.snapshotPath);
    } catch (e) {
      rmSync(tmp, { force: true });
      throw e;
    }
    this.#filter = filter;
    this.#digest = digest;
    this.#etags.clear();
    if (etag) this.#etags.set(url, etag);
    return { updated: true, sequence: filter.snapshot.sequence, url, failures };
  }

  /**
   * Pull now, then keep pulling every `intervalSeconds` (with jitter, so a fleet does not hit
   * the feed in step). Resolves with the first pull's result. The timer keeps the process
   * alive until `stop()`.
   */
  async start(): Promise<RefreshResult> {
    if (this.#running) return this.refresh();
    this.#running = true;
    const first = await this.refresh();
    this.#schedule();
    return first;
  }

  #schedule(): void {
    if (!this.#running) return;
    const factor = 1 + (Math.random() * 2 - 1) * this.#jitter;
    this.#timer = setTimeout(
      () => {
        void this.refresh().then(() => this.#schedule());
      },
      this.#interval * factor * 1000,
    );
  }

  /** Stop polling and cancel a download in progress. The filter stays usable. */
  stop(): void {
    this.#running = false;
    clearTimeout(this.#timer);
    this.#abort.abort();
    this.#abort = new AbortController();
  }
}

export interface SubmitOptions {
  /** Default 30000: a report with a proof is re-run on a fork before the server answers. */
  timeoutMs?: number;
  allowHttp?: boolean;
  fetch?: FetchLike;
}

export type SubmitOutcome =
  | { ok: true; value: ReportReceipt }
  /** `httpStatus` is absent when no answer arrived. 429 and 503 are worth retrying later. */
  | { ok: false; why: string; httpStatus?: number };

/**
 * Send one signed record to a feed server's reports URL (`…/v1/reports`). Never throws. `ok`
 * means the server stored it; read `value.status` for confirmed, unconfirmed or rejected.
 */
export async function submitReport(
  url: string,
  record: ThreatRecord,
  options: SubmitOptions = {},
): Promise<SubmitOutcome> {
  let target: string;
  try {
    target = checkUrl(url, options.allowHttp);
  } catch (e) {
    return { ok: false, why: (e as Error).message };
  }
  let res;
  try {
    res = await fetchCapped(
      target,
      {
        method: 'POST',
        headers: { 'content-type': 'application/json', accept: 'application/json' },
        body: JSON.stringify(record),
      },
      [200, 400, 409, 413, 415, 422, 429, 503],
      {
        timeoutMs: options.timeoutMs ?? 30_000,
        maxBytes: 64 * 1024,
        ...(options.fetch ? { fetch: options.fetch } : {}),
      },
    );
  } catch (e) {
    return { ok: false, why: reason(e) };
  }
  let answer;
  try {
    answer = reportResponseSchema.safeParse(JSON.parse(Buffer.from(res.body).toString('utf8')));
  } catch {
    answer = null;
  }
  if (!answer?.success) {
    return { ok: false, why: `unexpected answer (HTTP ${res.status})`, httpStatus: res.status };
  }
  if (!answer.data.ok) return { ok: false, why: answer.data.why, httpStatus: res.status };
  if (res.status !== 200 || answer.data.id !== record.id) {
    return { ok: false, why: 'answer does not match the report', httpStatus: res.status };
  }
  const { id, status, reason: why } = answer.data;
  return { ok: true, value: { id, status, reason: why } };
}
