import { z } from 'zod';

export type Hex = `0x${string}`;
export type Address = `0x${string}`;

/** Robinhood Chain mainnet and testnet. Other chain IDs are allowed (tests use anvil's 31337). */
export const ROBINHOOD_CHAIN_ID = 4663;
export const ROBINHOOD_TESTNET_CHAIN_ID = 46630;

/** Longest a record may live before it must be renewed: one year. Registries may set less. */
export const MAX_RECORD_TTL_SECONDS = 366 * 24 * 60 * 60;
export const RECORD_SCHEMA_VERSION = 1;

// Every address is stored in one canonical form (lowercase) so hashes and lookups agree.
// Builders lowercase their input; the parser refuses anything else instead of guessing.
export const addressSchema = z
  .string()
  .regex(/^0x[0-9a-f]{40}$/, 'expected a lowercase 0x-prefixed 20-byte address')
  .transform((s) => s as Address);
export const bytes32Schema = z
  .string()
  .regex(/^0x[0-9a-f]{64}$/, 'expected lowercase 0x-prefixed 32 bytes')
  .transform((s) => s as Hex);
export const signatureSchema = z
  .string()
  .regex(/^0x[0-9a-f]{130}$/, 'expected a 65-byte lowercase hex signature')
  .transform((s) => s as Hex);
export const sha256HexSchema = z.string().regex(/^[0-9a-f]{64}$/, 'expected 64 lowercase hex');
export const simHashSchema = z.string().regex(/^[0-9a-f]{16}$/, 'expected 16 lowercase hex');
/** Unsigned integer as a decimal string, up to 78 digits (covers uint256). */
export const uintStringSchema = z.string().regex(/^(0|[1-9][0-9]{0,77})$/, 'expected a decimal');
export const chainIdSchema = z.number().int().positive().max(Number.MAX_SAFE_INTEGER);
/** Unix time in whole seconds. */
export const timestampSchema = z
  .number()
  .int()
  .nonnegative()
  .max(2 ** 40);
const calldataSchema = z
  .string()
  .max(2 + 2 * 128 * 1024, 'calldata over 128 KiB')
  .regex(/^0x([0-9a-f]{2})*$/, 'expected lowercase 0x-prefixed hex bytes')
  .transform((s) => s as Hex);
const shortText = (max: number) => z.string().min(1).max(max);

export const THREAT_TYPES = [
  'bad-address',
  'injection-payload',
  'malicious-tool',
  'malicious-7702-delegate',
  'fake-ticker',
] as const;
export type ThreatType = (typeof THREAT_TYPES)[number];

export const SEVERITIES = ['low', 'medium', 'high', 'critical'] as const;
export type Severity = (typeof SEVERITIES)[number];
export const severitySchema = z.enum(SEVERITIES);

export const SOURCES = ['honeypot', 'report', 'canary'] as const;
export type Source = (typeof SOURCES)[number];

// --- Reproducible proof -------------------------------------------------------------------------

export const lossSchema = z.strictObject({
  /** ERC-20 contract address, or "native" for the chain's coin. */
  token: z.union([z.literal('native'), addressSchema]),
  /** Smallest unit. Must be above zero: a proof of no loss proves nothing. */
  amount: uintStringSchema.refine((s) => s !== '0', 'expected loss must be above zero'),
});
export type Loss = z.infer<typeof lossSchema>;

export const proofSchema = z
  .strictObject({
    chainId: chainIdSchema,
    /** The transaction runs on a fork of the chain taken at this block. */
    forkBlockNumber: uintStringSchema,
    from: addressSchema,
    to: addressSchema,
    value: uintStringSchema,
    calldata: calldataSchema,
    /** Whose balance is measured. Default: `from`. */
    victim: addressSchema.optional(),
    expectedLoss: z.array(lossSchema).min(1).max(16),
  })
  .refine(
    (p) => new Set(p.expectedLoss.map((l) => l.token)).size === p.expectedLoss.length,
    'each token may appear once in expectedLoss',
  );
export type Proof = z.infer<typeof proofSchema>;

// --- Subjects, one per threat type --------------------------------------------------------------

export const badAddressSubject = z.strictObject({
  address: addressSchema,
  kind: z.enum(['account', 'token', 'contract']),
  evidence: shortText(2000),
});
export const injectionPayloadSubject = z.strictObject({
  /** SHA-256 of the canonical words of the decoded text (Accuard scanner `exactHash`). */
  exactHash: sha256HexSchema,
  /** 64-bit SimHash of the decoded text (Accuard scanner `fuzzyHash`). */
  fuzzyHash: simHashSchema,
  /** Number of canonical words hashed. Short texts give unstable SimHashes. */
  words: z.number().int().nonnegative().max(1_000_000),
  /** Encodings peeled off to reach the instruction, outermost first (e.g. ["base64", "morse"]). */
  encodings: z
    .array(z.string().regex(/^[a-z0-9][a-z0-9-]{0,31}$/))
    .max(16)
    .refine((a) => new Set(a).size === a.length, 'encodings must not repeat'),
  /** Optional redacted sample of the decoded text. Leave out to share only the hashes. */
  excerpt: z.string().max(280).optional(),
});
export const maliciousToolSubject = z.strictObject({
  /** `toolHash({name, description, inputSchema})`. */
  toolHash: sha256HexSchema,
  name: shortText(128),
  /** SimHash of the description alone, to catch light rewording. */
  descriptionFuzzyHash: simHashSchema,
  /** What is wrong with it, e.g. "hidden instruction to send funds". */
  pattern: shortText(200),
});
export const delegateSubject = z.strictObject({
  address: addressSchema,
  evidence: shortText(2000).optional(),
});
export const fakeTickerSubject = z
  .strictObject({
    address: addressSchema,
    symbol: shortText(32),
    /** The real token it imitates. */
    imitates: addressSchema,
    imitatesSymbol: shortText(32).optional(),
    reason: z.enum([
      'homoglyph',
      'symbol-collision',
      'name-collision',
      'unofficial-wrapper',
      'other',
    ]),
    detail: shortText(500).optional(),
  })
  .refine((s) => s.address !== s.imitates, 'a token cannot imitate itself');

// --- Envelope -----------------------------------------------------------------------------------

const envelope = {
  v: z.literal(RECORD_SCHEMA_VERSION),
  /** keccak256 of the canonical JSON of the record without `id` and `signature`. */
  id: bytes32Schema,
  chainId: chainIdSchema,
  firstSeen: timestampSchema,
  expiresAt: timestampSchema,
  severity: severitySchema,
  source: z.enum(SOURCES),
  proof: proofSchema.optional(),
  /** Ethereum account that signed the record (EIP-712, see sign.ts). */
  reporter: addressSchema,
  signature: signatureSchema,
};

export const threatRecordSchema = z
  .discriminatedUnion('type', [
    z.strictObject({ ...envelope, type: z.literal('bad-address'), subject: badAddressSubject }),
    z.strictObject({
      ...envelope,
      type: z.literal('injection-payload'),
      subject: injectionPayloadSubject,
    }),
    z.strictObject({
      ...envelope,
      type: z.literal('malicious-tool'),
      subject: maliciousToolSubject,
    }),
    z.strictObject({
      ...envelope,
      type: z.literal('malicious-7702-delegate'),
      subject: delegateSubject,
    }),
    z.strictObject({ ...envelope, type: z.literal('fake-ticker'), subject: fakeTickerSubject }),
  ])
  .superRefine((r, ctx) => {
    if (r.expiresAt <= r.firstSeen) {
      ctx.addIssue({ code: 'custom', message: 'expiresAt must be after firstSeen' });
    }
    if (r.expiresAt - r.firstSeen > MAX_RECORD_TTL_SECONDS) {
      ctx.addIssue({ code: 'custom', message: 'record lifetime exceeds the maximum' });
    }
    if (r.proof && r.proof.chainId !== r.chainId) {
      ctx.addIssue({ code: 'custom', message: 'proof chainId differs from the record' });
    }
  });

export type ThreatRecord = z.infer<typeof threatRecordSchema>;
export type RecordOf<T extends ThreatType> = Extract<ThreatRecord, { type: T }>;
/** A record before it has an id and a signature. */
export type UnsignedRecord = ThreatRecord extends infer R
  ? R extends ThreatRecord
    ? Omit<R, 'id' | 'signature'>
    : never
  : never;
/** The fields a reporter supplies; `v`, `id`, `reporter` and `signature` are filled in. */
export type RecordDraft = UnsignedRecord extends infer R
  ? R extends UnsignedRecord
    ? Omit<R, 'v' | 'reporter'>
    : never
  : never;
