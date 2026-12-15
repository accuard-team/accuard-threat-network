import { hashCanonical } from './canonical.ts';
import { PURPOSES, recoverAttester } from './sign.ts';
import type { Attester } from './sign.ts';
import { RECORD_SCHEMA_VERSION, threatRecordSchema } from './schema.ts';
import type { Hex, RecordDraft, ThreatRecord, UnsignedRecord } from './schema.ts';

/** The record's id: keccak256 of its canonical JSON without `id` and `signature`. */
export function recordId(record: UnsignedRecord | ThreatRecord): Hex {
  const { id: _id, signature: _sig, ...body } = record as ThreatRecord;
  return hashCanonical(body);
}

/** Fill in `v`, `reporter`, `id` and `signature`, then check the result against the schema. */
export async function signRecord(draft: RecordDraft, attester: Attester): Promise<ThreatRecord> {
  const unsigned = { ...draft, v: RECORD_SCHEMA_VERSION, reporter: attester.address };
  const id = recordId(unsigned as UnsignedRecord);
  const signature = await attester.attest(PURPOSES.record, id);
  return threatRecordSchema.parse({ ...unsigned, id, signature });
}

export type RecordCheck = { ok: true; record: ThreatRecord } | { ok: false; why: string };

/**
 * Parse untrusted input as a record and check that its id matches its contents and that its
 * reporter signed it. Nothing about a record should be trusted before this returns ok.
 */
export async function verifyRecord(input: unknown): Promise<RecordCheck> {
  const parsed = threatRecordSchema.safeParse(input);
  if (!parsed.success) {
    const issue = parsed.error.issues[0];
    return { ok: false, why: `invalid record: ${issue?.path.join('.') || '$'} ${issue?.message}` };
  }
  const record = parsed.data;
  if (recordId(record) !== record.id) return { ok: false, why: 'id does not match contents' };
  const signer = await recoverAttester(PURPOSES.record, record.id, record.signature);
  if (signer !== record.reporter) return { ok: false, why: 'signature is not from the reporter' };
  return { ok: true, record };
}

/**
 * What the record is about, scoped to its chain: two records with the same key flag the same
 * thing. Used for de-duplication, renewal and the snapshot.
 */
export function subjectKey(record: ThreatRecord): string {
  switch (record.type) {
    case 'bad-address':
    case 'malicious-7702-delegate':
    case 'fake-ticker':
      return `${record.type}:${record.chainId}:${record.subject.address}`;
    case 'injection-payload':
      return `${record.type}:${record.chainId}:${record.subject.exactHash}`;
    case 'malicious-tool':
      return `${record.type}:${record.chainId}:${record.subject.toolHash}`;
  }
}
