import { createHash } from 'node:crypto';
import { buildSnapshot, snapshotDigest } from '@accuard-tn/filter';
import type { ActiveRecord, AddressMode, Snapshot } from '@accuard-tn/filter';
import type { Attester, Hex } from '@accuard-tn/format';
import type { Outcome, Registry } from '@accuard-tn/registry';
import { writeFileAtomic } from './atomic.ts';
import type { SnapshotMeta } from './protocol.ts';

export interface PublisherOptions {
  registry: Registry;
  /** Signs every snapshot. Clients pin its address. */
  publisher: Attester;
  /** How long clients may use a snapshot. Default 7 days. */
  ttlSeconds?: number;
  /**
   * Publish again once the current snapshot has less than this left, even if nothing changed.
   * Default half of `ttlSeconds`. Must be below it.
   */
  renewBeforeSeconds?: number;
  addressMode?: AddressMode;
  falsePositiveRate?: number;
  fuzzyThreshold?: number;
  /**
   * Also write each snapshot to this file (atomically, mode 0644), for copying to static
   * mirrors. It is the same file `snapshot build` writes.
   */
  snapshotPath?: string;
  /** Unix seconds. Use the registry's clock. */
  clock?: () => number;
}

/** One published snapshot with everything the server answers from, built once. */
export interface Published {
  readonly snapshot: Snapshot;
  readonly meta: SnapshotMeta;
  /** The file as served: the snapshot as JSON and a newline. */
  readonly body: Buffer;
  /** Strong ETag: sequence and digest, quoted. */
  readonly etag: string;
}

export interface CycleResult {
  published: boolean;
  /** Why a snapshot was or was not published. */
  reason: 'first' | 'changed' | 'expiring' | 'unchanged';
  /** Sequence now being served. */
  sequence: number;
  /** Records the sweep marked expired. */
  swept: number;
}

/** What a snapshot is compiled from. Two equal keys give the same entries. */
function activeKey(records: ActiveRecord[]): string {
  const h = createHash('sha256');
  for (const r of records) h.update(`${r.record.id}:${r.status}:${r.expiresAt}\n`);
  return h.digest('hex');
}

/**
 * Turns the registry into a stream of signed snapshots. Each cycle sweeps expired records and
 * publishes a new snapshot only when the active set changed or the current one is close to
 * expiry, so an idle feed does not burn sequence numbers.
 */
export class SnapshotPublisher {
  readonly #o: PublisherOptions;
  readonly #ttl: number;
  readonly #renewBefore: number;
  readonly #clock: () => number;
  #current: (Published & { activeKey: string }) | null = null;
  #tail: Promise<unknown> = Promise.resolve();

  constructor(options: PublisherOptions) {
    this.#o = options;
    this.#ttl = options.ttlSeconds ?? 7 * 86_400;
    if (!Number.isInteger(this.#ttl) || this.#ttl < 1) {
      throw new RangeError('ttlSeconds must be a whole number above zero');
    }
    this.#renewBefore = options.renewBeforeSeconds ?? Math.floor(this.#ttl / 2);
    if (
      !Number.isInteger(this.#renewBefore) ||
      this.#renewBefore < 0 ||
      this.#renewBefore >= this.#ttl
    ) {
      throw new RangeError('renewBeforeSeconds must be at least 0 and below ttlSeconds');
    }
    this.#clock = options.clock ?? (() => Math.floor(Date.now() / 1000));
  }

  /** The snapshot being served, or null before the first cycle. */
  get current(): Published | null {
    return this.#current;
  }

  /**
   * Run one cycle. Cycles never overlap: a second call waits for the first. A failed cycle
   * leaves the current snapshot in place and says why; it does not throw.
   */
  cycle(): Promise<Outcome<CycleResult>> {
    const run = this.#tail.then(() => this.#cycle());
    this.#tail = run;
    return run;
  }

  async #cycle(): Promise<Outcome<CycleResult>> {
    try {
      const { registry } = this.#o;
      const now = this.#clock();
      const swept = registry.sweepExpired();
      const active = registry.active(now);
      const key = activeKey(active);
      const cur = this.#current;
      const reason: CycleResult['reason'] = !cur
        ? 'first'
        : key !== cur.activeKey
          ? 'changed'
          : now >= cur.snapshot.expiresAt - this.#renewBefore
            ? 'expiring'
            : 'unchanged';
      if (cur && reason === 'unchanged') {
        return {
          ok: true,
          value: { published: false, reason, sequence: cur.meta.sequence, swept },
        };
      }

      const sequence = registry.nextSnapshotSequence();
      const snapshot = await buildSnapshot(active, {
        publisher: this.#o.publisher,
        sequence,
        createdAt: now,
        ttlSeconds: this.#ttl,
        ...(this.#o.addressMode ? { addressMode: this.#o.addressMode } : {}),
        ...(this.#o.falsePositiveRate !== undefined
          ? { falsePositiveRate: this.#o.falsePositiveRate }
          : {}),
        ...(this.#o.fuzzyThreshold !== undefined ? { fuzzyThreshold: this.#o.fuzzyThreshold } : {}),
      });
      const digest: Hex = snapshotDigest(snapshot);
      // Claim the sequence before anyone can see the snapshot. If another process published
      // from the same registry meanwhile, this throws and nothing is served twice.
      registry.recordSnapshot(sequence, digest);
      const body = Buffer.from(`${JSON.stringify(snapshot)}\n`);
      // One assignment: a request sees the old snapshot or the new one, never a mix.
      this.#current = {
        snapshot,
        body,
        etag: `"${sequence}-${digest.slice(2)}"`,
        activeKey: key,
        meta: {
          sequence,
          digest,
          publisher: snapshot.publisher,
          createdAt: snapshot.createdAt,
          expiresAt: snapshot.expiresAt,
          bytes: body.length,
          counts: {
            addresses: snapshot.addresses.exact?.length ?? snapshot.addresses.bloom?.count ?? 0,
            delegates: snapshot.delegates.length,
            fakeTickers: snapshot.fakeTickers.length,
            payloads: snapshot.payloads.length,
            tools: snapshot.tools.length,
          },
        },
      };
      if (this.#o.snapshotPath) {
        try {
          writeFileAtomic(this.#o.snapshotPath, body, 0o644);
        } catch {
          return {
            ok: false,
            why: `snapshot ${sequence} is served but its file could not be written`,
          };
        }
      }
      return { ok: true, value: { published: true, reason, sequence, swept } };
    } catch (e) {
      return { ok: false, why: `publish cycle failed: ${(e as Error).message}` };
    }
  }
}
