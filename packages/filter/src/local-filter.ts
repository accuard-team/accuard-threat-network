import { readFileSync, renameSync, writeFileSync, existsSync, statSync } from 'node:fs';
import { z } from 'zod';
import {
  PURPOSES,
  exactHash,
  fuzzyHash,
  hammingDistance,
  recoverAttester,
  toolHash,
} from '@drawlet-tn/format';
import type { Address, Hex, Severity, ToolDescription } from '@drawlet-tn/format';
import { BloomFilter } from './bloom.ts';
import { snapshotDigest, snapshotSchema } from './snapshot.ts';
import type { AddressEntry, PayloadEntry, Snapshot, TickerEntry, ToolEntry } from './snapshot.ts';

/*
 * The client side. Everything here runs on data already on disk: no lookup makes a network
 * call, so asking "is this address bad?" never tells anyone what the agent is about to do.
 * This module imports no networking API (a test checks the source), and a test stubs fetch,
 * http, https, net, tls and dns and runs every lookup.
 */

export class SnapshotError extends Error {
  override name = 'SnapshotError';
}

export interface LoadOptions {
  /** Unix seconds. Default now. */
  clock?: () => number;
  /** Refuse snapshots below this sequence (e.g. from your own config). */
  minSequence?: number;
  /**
   * File remembering the highest sequence accepted per publisher, for rollback protection
   * across restarts. Strongly recommended; without it, rollback protection lasts one process.
   */
  statePath?: string;
  /** Allowed clock skew for createdAt. Default 300 s. */
  skewSeconds?: number;
  /** Largest snapshot file read. Default 256 MiB. */
  maxBytes?: number;
  /** Override the snapshot's fuzzy threshold (lower is stricter on matching, fewer hits). */
  fuzzyThreshold?: number;
}

export interface Hit {
  type:
    | 'bad-address'
    | 'malicious-7702-delegate'
    | 'fake-ticker'
    | 'injection-payload'
    | 'malicious-tool';
  severity: Severity;
  recordIds: Hex[];
  disputed: boolean;
  /**
   * exact: the item is in the list. probable: Bloom filter hit only (bloom-only snapshot), wrong
   * with probability about `falsePositiveRate`. similar: fuzzy hash within the threshold.
   */
  certainty: 'exact' | 'probable' | 'similar';
  /** For fuzzy matches: Hamming distance. */
  distance?: number;
  /** For bloom-only hits. */
  falsePositiveRate?: number;
  /** For fake tickers: what it imitates. */
  imitates?: Address;
  imitatesSymbol?: string;
  symbol?: string;
  reason?: string;
  /** For tools. */
  pattern?: string;
}

export interface CheckResult {
  flagged: boolean;
  hits: Hit[];
}

const stateSchema = z.record(
  z.string(),
  z.strictObject({ sequence: z.number().int().positive(), digest: z.string() }),
);

function readState(path: string): z.infer<typeof stateSchema> {
  if (!existsSync(path)) return {};
  return stateSchema.parse(JSON.parse(readFileSync(path, 'utf8')));
}

function writeState(path: string, state: z.infer<typeof stateSchema>): void {
  const tmp = `${path}.tmp-${process.pid}`;
  writeFileSync(tmp, `${JSON.stringify(state, null, 2)}\n`, { mode: 0o600 });
  renameSync(tmp, path);
}

const keyOf = (chainId: number, address: string) => `${chainId}:${address}`;

export class LocalFilter {
  readonly snapshot: Snapshot;
  readonly #clock: () => number;
  readonly #threshold: number;
  readonly #bloom: BloomFilter | null;
  readonly #exact: Map<string, AddressEntry> | null;
  readonly #delegates: Map<string, AddressEntry>;
  readonly #tickers: Map<string, TickerEntry>;
  readonly #payloadsExact: Map<string, PayloadEntry>;
  readonly #tools: Map<string, ToolEntry>;

  private constructor(snapshot: Snapshot, clock: () => number, threshold: number) {
    this.snapshot = snapshot;
    this.#clock = clock;
    this.#threshold = threshold;
    const b = snapshot.addresses.bloom;
    this.#bloom = b
      ? new BloomFilter(
          { m: b.m, k: b.k },
          Buffer.from(b.salt.slice(2), 'hex'),
          new Uint8Array(Buffer.from(b.bits, 'base64')),
        )
      : null;
    this.#exact = snapshot.addresses.exact
      ? new Map(snapshot.addresses.exact.map((e) => [keyOf(e.chainId, e.address), e]))
      : null;
    this.#delegates = new Map(snapshot.delegates.map((e) => [keyOf(e.chainId, e.address), e]));
    this.#tickers = new Map(snapshot.fakeTickers.map((e) => [keyOf(e.chainId, e.address), e]));
    this.#payloadsExact = new Map(snapshot.payloads.map((e) => [e.exactHash, e]));
    this.#tools = new Map(snapshot.tools.map((e) => [e.toolHash, e]));
  }

  /** Read, verify and open a snapshot file. Throws SnapshotError on anything untrustworthy. */
  static async load(
    path: string,
    trustedPublisher: Address,
    options: LoadOptions = {},
  ): Promise<LocalFilter> {
    const max = options.maxBytes ?? 256 * 1024 * 1024;
    if (statSync(path).size > max) throw new SnapshotError('snapshot file too large');
    let raw: unknown;
    try {
      raw = JSON.parse(readFileSync(path, 'utf8'));
    } catch {
      throw new SnapshotError('snapshot is not valid JSON');
    }
    return LocalFilter.fromJson(raw, trustedPublisher, options);
  }

  /** Verify and open an already-parsed snapshot object. */
  static async fromJson(
    raw: unknown,
    trustedPublisher: Address,
    options: LoadOptions = {},
  ): Promise<LocalFilter> {
    const clock = options.clock ?? (() => Math.floor(Date.now() / 1000));
    const parsed = snapshotSchema.safeParse(raw);
    if (!parsed.success) {
      const issue = parsed.error.issues[0];
      throw new SnapshotError(
        `invalid snapshot: ${issue?.path.join('.') || '$'} ${issue?.message}`,
      );
    }
    const snap = parsed.data;
    const trusted = trustedPublisher.toLowerCase();
    // 1. who signed it: before anything in it is believed
    if (snap.publisher !== trusted) throw new SnapshotError('snapshot is from another publisher');
    const digest = snapshotDigest(snap);
    const signer = await recoverAttester(PURPOSES.snapshot, digest, snap.signature);
    if (signer !== trusted) throw new SnapshotError('bad snapshot signature');
    // 2. is it current
    const now = clock();
    if (snap.expiresAt <= now) throw new SnapshotError('snapshot has expired');
    if (snap.createdAt > now + (options.skewSeconds ?? 300)) {
      throw new SnapshotError('snapshot is dated in the future');
    }
    if (snap.expiresAt <= snap.createdAt)
      throw new SnapshotError('snapshot expires before creation');
    // 3. is it older than one already accepted (rollback)
    if (options.minSequence !== undefined && snap.sequence < options.minSequence) {
      throw new SnapshotError(
        `snapshot ${snap.sequence} is older than required ${options.minSequence}`,
      );
    }
    if (options.statePath) {
      const state = readState(options.statePath);
      const seen = state[trusted];
      if (seen && snap.sequence < seen.sequence) {
        throw new SnapshotError(
          `rollback refused: snapshot ${snap.sequence} is older than ${seen.sequence} already accepted`,
        );
      }
      if (seen && snap.sequence === seen.sequence && seen.digest !== digest) {
        throw new SnapshotError(
          `publisher signed two different snapshots with sequence ${snap.sequence}`,
        );
      }
      state[trusted] = { sequence: snap.sequence, digest };
      writeState(options.statePath, state);
    }
    const b = snap.addresses.bloom;
    if (b && (b.m % 8 !== 0 || Buffer.from(b.bits, 'base64').length !== b.m / 8)) {
      throw new SnapshotError('bloom filter size does not match its bits');
    }
    if (!b && !snap.addresses.exact) throw new SnapshotError('snapshot has no address set');
    const threshold = options.fuzzyThreshold ?? snap.fuzzyThreshold;
    if (!Number.isInteger(threshold) || threshold < 0 || threshold > 16) {
      throw new SnapshotError('fuzzyThreshold out of range');
    }
    return new LocalFilter(snap, clock, threshold);
  }

  get info() {
    const s = this.snapshot;
    return {
      sequence: s.sequence,
      publisher: s.publisher,
      createdAt: s.createdAt,
      expiresAt: s.expiresAt,
      addresses: s.addresses.exact?.length ?? s.addresses.bloom?.count ?? 0,
      delegates: s.delegates.length,
      fakeTickers: s.fakeTickers.length,
      payloads: s.payloads.length,
      tools: s.tools.length,
    };
  }

  /** Fail closed: a snapshot that expires while in use stops answering. */
  #now(): number {
    const now = this.#clock();
    if (now >= this.snapshot.expiresAt) {
      throw new SnapshotError('snapshot has expired: load a newer one');
    }
    return now;
  }

  /** Is this address flagged on this chain: bad address, 7702 delegate target or fake ticker. */
  checkAddress(address: string, chainId: number): CheckResult {
    const now = this.#now();
    if (!/^0x[0-9a-fA-F]{40}$/.test(address)) throw new TypeError('not an address');
    const key = keyOf(chainId, address.toLowerCase());
    const hits: Hit[] = [];
    const live = (e: { expiresAt: number }) => e.expiresAt > now;
    const from = (type: Hit['type'], e: AddressEntry): Hit => ({
      type,
      severity: e.severity,
      recordIds: e.recordIds,
      disputed: e.disputed,
      certainty: 'exact',
    });

    if (this.#exact) {
      const e = this.#exact.get(key);
      if (e && live(e)) hits.push(from('bad-address', e));
    } else if (this.#bloom?.has(key)) {
      const b = this.snapshot.addresses.bloom!;
      hits.push({
        type: 'bad-address',
        severity: 'high',
        recordIds: [],
        disputed: false,
        certainty: 'probable',
        falsePositiveRate: b.falsePositiveRate,
      });
    }
    const d = this.#delegates.get(key);
    if (d && live(d)) hits.push(from('malicious-7702-delegate', d));
    const t = this.#tickers.get(key);
    if (t && live(t)) {
      hits.push({
        ...from('fake-ticker', t),
        symbol: t.symbol,
        imitates: t.imitates,
        reason: t.reason,
        ...(t.imitatesSymbol ? { imitatesSymbol: t.imitatesSymbol } : {}),
      });
    }
    return { flagged: hits.length > 0, hits };
  }

  /**
   * Does this text carry a known injection payload? Pass the *decoded* text (after the scanner
   * has peeled Base64, Morse and so on): fingerprints are of decoded text.
   */
  checkPayload(decodedText: string): CheckResult {
    return this.checkPayloadHashes(exactHash(decodedText), fuzzyHash(decodedText));
  }

  /** Same as checkPayload, for a caller that already has the scanner's fingerprints. */
  checkPayloadHashes(exact: string, fuzzy: string): CheckResult {
    const now = this.#now();
    const hits: Hit[] = [];
    const e = this.#payloadsExact.get(exact);
    if (e && e.expiresAt > now) {
      hits.push({
        type: 'injection-payload',
        severity: e.severity,
        recordIds: e.recordIds,
        disputed: e.disputed,
        certainty: 'exact',
        distance: hammingDistance(fuzzy, e.fuzzyHash),
      });
    }
    // Linear scan: fine for tens of thousands of payloads. A BK-tree or multi-index hashing
    // would replace it for much larger feeds.
    for (const p of this.snapshot.payloads) {
      if (p === e || p.expiresAt <= now) continue;
      const distance = hammingDistance(fuzzy, p.fuzzyHash);
      if (distance <= this.#threshold) {
        hits.push({
          type: 'injection-payload',
          severity: p.severity,
          recordIds: p.recordIds,
          disputed: p.disputed,
          certainty: 'similar',
          distance,
        });
      }
    }
    return { flagged: hits.length > 0, hits };
  }

  /** Is this tool description (name, description, input schema) a known malicious one? */
  checkTool(tool: ToolDescription): CheckResult {
    const now = this.#now();
    const hits: Hit[] = [];
    const exact = this.#tools.get(toolHash(tool));
    const descFuzzy = fuzzyHash(tool.description);
    if (exact && exact.expiresAt > now) {
      hits.push({
        type: 'malicious-tool',
        severity: exact.severity,
        recordIds: exact.recordIds,
        disputed: exact.disputed,
        certainty: 'exact',
        pattern: exact.pattern,
      });
    }
    for (const t of this.snapshot.tools) {
      if (t === exact || t.expiresAt <= now) continue;
      const distance = hammingDistance(descFuzzy, t.descriptionFuzzyHash);
      if (distance <= this.#threshold) {
        hits.push({
          type: 'malicious-tool',
          severity: t.severity,
          recordIds: t.recordIds,
          disputed: t.disputed,
          certainty: 'similar',
          distance,
          pattern: t.pattern,
        });
      }
    }
    return { flagged: hits.length > 0, hits };
  }
}
