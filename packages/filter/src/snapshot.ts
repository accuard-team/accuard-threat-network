import { z } from 'zod';
import {
  PURPOSES,
  SEVERITIES,
  addressSchema,
  bytes32Schema,
  chainIdSchema,
  hashCanonical,
  severitySchema,
  sha256HexSchema,
  signatureSchema,
  simHashSchema,
  timestampSchema,
} from '@accuard-tn/format';
import type { Attester, Hex, Severity, ThreatRecord } from '@accuard-tn/format';
import { BloomFilter, bloomParams } from './bloom.ts';

export const SNAPSHOT_FORMAT = 'accuard-threat-snapshot';
export const SNAPSHOT_FORMAT_VERSION = 1;
const MAX_ENTRIES = 1_000_000;

const common = {
  severity: severitySchema,
  /** Records behind this entry. */
  recordIds: z.array(bytes32Schema).min(1).max(64),
  /** True while every record behind it is under dispute. */
  disputed: z.boolean(),
  /** Latest expiry of the records behind it. Lookups ignore the entry after this. */
  expiresAt: timestampSchema,
};

export const addressEntrySchema = z.strictObject({
  chainId: chainIdSchema,
  address: addressSchema,
  ...common,
});
export const tickerEntrySchema = z.strictObject({
  chainId: chainIdSchema,
  address: addressSchema,
  symbol: z.string().min(1).max(32),
  imitates: addressSchema,
  imitatesSymbol: z.string().min(1).max(32).optional(),
  reason: z.string().min(1).max(32),
  ...common,
});
export const payloadEntrySchema = z.strictObject({
  exactHash: sha256HexSchema,
  fuzzyHash: simHashSchema,
  words: z.number().int().nonnegative(),
  ...common,
});
export const toolEntrySchema = z.strictObject({
  toolHash: sha256HexSchema,
  descriptionFuzzyHash: simHashSchema,
  name: z.string().min(1).max(128),
  pattern: z.string().min(1).max(200),
  ...common,
});

export const snapshotSchema = z.strictObject({
  format: z.literal(SNAPSHOT_FORMAT),
  formatVersion: z.literal(SNAPSHOT_FORMAT_VERSION),
  /** Goes up by at least one with every snapshot from this publisher. Clients refuse lower. */
  sequence: z.number().int().positive().max(Number.MAX_SAFE_INTEGER),
  publisher: addressSchema,
  createdAt: timestampSchema,
  expiresAt: timestampSchema,
  /** Largest SimHash Hamming distance counted as a payload or tool-description match. */
  fuzzyThreshold: z.number().int().min(0).max(16),
  addresses: z.strictObject({
    /** Bad addresses keyed "chainId:address". Absent in exact-only mode. */
    bloom: z
      .strictObject({
        m: z.number().int().positive(),
        k: z.number().int().min(1).max(32),
        salt: bytes32Schema,
        bits: z.base64(),
        count: z.number().int().nonnegative(),
        falsePositiveRate: z.number().positive().lt(1),
      })
      .optional(),
    /** The same addresses in full. Absent in bloom-only mode. */
    exact: z.array(addressEntrySchema).max(MAX_ENTRIES).optional(),
  }),
  delegates: z.array(addressEntrySchema).max(MAX_ENTRIES),
  fakeTickers: z.array(tickerEntrySchema).max(MAX_ENTRIES),
  payloads: z.array(payloadEntrySchema).max(MAX_ENTRIES),
  tools: z.array(toolEntrySchema).max(MAX_ENTRIES),
  signature: signatureSchema,
});
export type Snapshot = z.infer<typeof snapshotSchema>;
export type AddressEntry = z.infer<typeof addressEntrySchema>;
export type TickerEntry = z.infer<typeof tickerEntrySchema>;
export type PayloadEntry = z.infer<typeof payloadEntrySchema>;
export type ToolEntry = z.infer<typeof toolEntrySchema>;

/** What the builder needs from the registry (its `active()` output fits). */
export interface ActiveRecord {
  record: ThreatRecord;
  status: string;
  expiresAt: number;
}

export type AddressMode = 'bloom' | 'exact' | 'both';

export interface BuildOptions {
  publisher: Attester;
  sequence: number;
  /** Unix seconds. Default now. */
  createdAt?: number;
  /** How long clients may use it. Default 7 days. Short, so a stale feed fails loudly. */
  ttlSeconds?: number;
  /** Default "both": compact Bloom filter plus the exact list to confirm a hit. */
  addressMode?: AddressMode;
  /** Bloom false-positive target. Default 0.001. */
  falsePositiveRate?: number;
  /** Default 6 bits of 64. */
  fuzzyThreshold?: number;
}

/** Digest the snapshot is signed over: canonical JSON without `signature`. */
export function snapshotDigest(snapshot: Omit<Snapshot, 'signature'> | Snapshot): Hex {
  const { signature: _s, ...body } = snapshot as Snapshot;
  return hashCanonical(body);
}

const rank = (s: Severity) => SEVERITIES.indexOf(s);

/** Merge records about the same thing into one entry. */
function merge<
  E extends { severity: Severity; recordIds: Hex[]; disputed: boolean; expiresAt: number },
>(map: Map<string, E>, key: string, entry: E): void {
  const prev = map.get(key);
  if (!prev) {
    map.set(key, entry);
    return;
  }
  prev.severity = rank(entry.severity) > rank(prev.severity) ? entry.severity : prev.severity;
  prev.recordIds = [...prev.recordIds, ...entry.recordIds].slice(0, 64);
  prev.disputed = prev.disputed && entry.disputed;
  prev.expiresAt = Math.max(prev.expiresAt, entry.expiresAt);
}

const sorted = <T>(m: Map<string, T>): T[] =>
  [...m.entries()].sort(([a], [b]) => (a < b ? -1 : a > b ? 1 : 0)).map(([, v]) => v);

/**
 * Compile active records into a signed snapshot. Only pass records that are confirmed, disputed
 * or upheld and unexpired (`registry.active()`); anything else given is skipped.
 */
export async function buildSnapshot(
  records: ActiveRecord[],
  options: BuildOptions,
): Promise<Snapshot> {
  const createdAt = options.createdAt ?? Math.floor(Date.now() / 1000);
  const mode = options.addressMode ?? 'both';
  const fpRate = options.falsePositiveRate ?? 0.001;

  const addresses = new Map<string, AddressEntry>();
  const delegates = new Map<string, AddressEntry>();
  const tickers = new Map<string, TickerEntry>();
  const payloads = new Map<string, PayloadEntry>();
  const tools = new Map<string, ToolEntry>();

  for (const { record: r, status, expiresAt } of records) {
    if (!['confirmed', 'disputed', 'upheld'].includes(status) || expiresAt <= createdAt) continue;
    const base = {
      severity: r.severity,
      recordIds: [r.id],
      disputed: status === 'disputed',
      expiresAt,
    };
    switch (r.type) {
      case 'bad-address':
        merge(addresses, `${r.chainId}:${r.subject.address}`, {
          chainId: r.chainId,
          address: r.subject.address,
          ...base,
        });
        break;
      case 'malicious-7702-delegate':
        merge(delegates, `${r.chainId}:${r.subject.address}`, {
          chainId: r.chainId,
          address: r.subject.address,
          ...base,
        });
        break;
      case 'fake-ticker':
        merge(tickers, `${r.chainId}:${r.subject.address}`, {
          chainId: r.chainId,
          address: r.subject.address,
          symbol: r.subject.symbol,
          imitates: r.subject.imitates,
          ...(r.subject.imitatesSymbol ? { imitatesSymbol: r.subject.imitatesSymbol } : {}),
          reason: r.subject.reason,
          ...base,
        });
        break;
      case 'injection-payload':
        // payloads are chain-independent: the same text attacks agents on every chain
        merge(payloads, r.subject.exactHash, {
          exactHash: r.subject.exactHash,
          fuzzyHash: r.subject.fuzzyHash,
          words: r.subject.words,
          ...base,
        });
        break;
      case 'malicious-tool':
        merge(tools, r.subject.toolHash, {
          toolHash: r.subject.toolHash,
          descriptionFuzzyHash: r.subject.descriptionFuzzyHash,
          name: r.subject.name,
          pattern: r.subject.pattern,
          ...base,
        });
        break;
    }
  }

  const addressList = sorted(addresses);
  let bloom: Snapshot['addresses']['bloom'];
  if (mode !== 'exact') {
    const params = bloomParams(addressList.length, fpRate);
    const filter = new BloomFilter(params);
    for (const a of addressList) filter.add(`${a.chainId}:${a.address}`);
    bloom = {
      m: params.m,
      k: params.k,
      salt: `0x${filter.salt.toString('hex')}` as Hex,
      bits: Buffer.from(filter.bits).toString('base64'),
      count: addressList.length,
      falsePositiveRate: fpRate,
    };
  }

  const body: Omit<Snapshot, 'signature'> = {
    format: SNAPSHOT_FORMAT,
    formatVersion: SNAPSHOT_FORMAT_VERSION,
    sequence: options.sequence,
    publisher: options.publisher.address,
    createdAt,
    expiresAt: createdAt + (options.ttlSeconds ?? 7 * 86_400),
    fuzzyThreshold: options.fuzzyThreshold ?? 6,
    addresses: {
      ...(bloom ? { bloom } : {}),
      ...(mode !== 'bloom' ? { exact: addressList } : {}),
    },
    delegates: sorted(delegates),
    fakeTickers: sorted(tickers),
    payloads: sorted(payloads),
    tools: sorted(tools),
  };
  const signature = await options.publisher.attest(PURPOSES.snapshot, snapshotDigest(body));
  return snapshotSchema.parse({ ...body, signature });
}
