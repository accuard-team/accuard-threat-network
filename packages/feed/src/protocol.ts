import { z } from 'zod';
import { addressSchema, bytes32Schema, chainIdSchema, timestampSchema } from '@accuard-tn/format';

/*
 * The wire format of the feed server: paths and the JSON each one answers with. Both halves use
 * these schemas, so the client refuses anything the server would not send.
 */

export const FEED_PATHS = {
  snapshot: '/v1/snapshot',
  snapshotMeta: '/v1/snapshot/meta',
  reports: '/v1/reports',
  /** Followed by a record id. */
  records: '/v1/records/',
  logHead: '/v1/log/head',
  health: '/v1/health',
} as const;

const count = z.number().int().nonnegative();

export const snapshotMetaSchema = z.strictObject({
  sequence: z.number().int().positive().max(Number.MAX_SAFE_INTEGER),
  /** What the publisher signed: keccak256 of the canonical snapshot without its signature. */
  digest: bytes32Schema,
  publisher: addressSchema,
  createdAt: timestampSchema,
  expiresAt: timestampSchema,
  /** Size of the snapshot file as served. */
  bytes: count,
  counts: z.strictObject({
    addresses: count,
    delegates: count,
    fakeTickers: count,
    payloads: count,
    tools: count,
  }),
});
export type SnapshotMeta = z.infer<typeof snapshotMetaSchema>;

/** Statuses a record can have straight after submission. */
export const REPORT_STATUSES = ['confirmed', 'unconfirmed', 'rejected'] as const;

export const reportReceiptSchema = z.strictObject({
  ok: z.literal(true),
  id: bytes32Schema,
  status: z.enum(REPORT_STATUSES),
  reason: z.string().max(400),
});
export const refusalSchema = z.strictObject({ ok: z.literal(false), why: z.string().max(400) });
export const reportResponseSchema = z.union([reportReceiptSchema, refusalSchema]);
export type ReportReceipt = Omit<z.infer<typeof reportReceiptSchema>, 'ok'>;

export const recordStatusSchema = z.strictObject({
  id: bytes32Schema,
  type: z.string().max(64),
  chainId: chainIdSchema,
  status: z.string().max(32),
  confirmedBy: z.string().max(32).nullable(),
  expiresAt: timestampSchema,
  submittedAt: timestampSchema,
});
export type RecordStatus = z.infer<typeof recordStatusSchema>;

export const logHeadSchema = z.strictObject({ length: count, head: bytes32Schema });
export type LogHead = z.infer<typeof logHeadSchema>;
