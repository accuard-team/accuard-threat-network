import { z } from 'zod';
import {
  PURPOSES,
  addressSchema,
  bytes32Schema,
  hashCanonical,
  recoverAttester,
  signatureSchema,
  timestampSchema,
  uintStringSchema,
} from '@accuard-tn/format';
import type { Address, Attester, Hex, Purpose } from '@accuard-tn/format';

/*
 * Every state change other than a new record is also a signed message, so the log shows who did
 * what and anyone can re-check it. Each is EIP-712 `Attestation(purpose, digest)` where digest is
 * keccak256 of the canonical JSON of the body without `signature`.
 */

export const renewalSchema = z.strictObject({
  recordId: bytes32Schema,
  /** New expiry, unix seconds. */
  expiresAt: timestampSchema,
  renewedAt: timestampSchema,
  renewer: addressSchema,
  signature: signatureSchema,
});
export type Renewal = z.infer<typeof renewalSchema>;

export const bondSchema = z.strictObject({
  token: z.union([z.literal('native'), addressSchema]),
  amount: uintStringSchema,
});
export type Bond = z.infer<typeof bondSchema>;

export const disputeSchema = z.strictObject({
  recordId: bytes32Schema,
  disputant: addressSchema,
  /**
   * Bond the disputant commits. v0.1 only records it (off-chain model); holding and slashing it
   * on-chain is a later phase.
   */
  bond: bondSchema,
  reason: z.string().min(1).max(2000),
  openedAt: timestampSchema,
  signature: signatureSchema,
});
export type Dispute = z.infer<typeof disputeSchema>;

export const resolutionSchema = z.strictObject({
  disputeId: bytes32Schema,
  /** upheld: the flag stays. overturned: the flag is removed for good. */
  outcome: z.enum(['upheld', 'overturned']),
  resolver: addressSchema,
  note: z.string().min(1).max(2000),
  resolvedAt: timestampSchema,
  signature: signatureSchema,
});
export type Resolution = z.infer<typeof resolutionSchema>;

export const confirmationSchema = z.strictObject({
  recordId: bytes32Schema,
  /** How the decision was reached. Only "operator" exists in v0.1; voting plugs in here later. */
  method: z.enum(['operator']),
  confirmer: addressSchema,
  note: z.string().min(1).max(2000),
  confirmedAt: timestampSchema,
  signature: signatureSchema,
});
export type Confirmation = z.infer<typeof confirmationSchema>;

type Unsigned<T> = Omit<T, 'signature'>;

/** Digest a signed action's body (everything but `signature`). */
export function actionDigest(body: object): Hex {
  const { signature: _s, ...rest } = body as { signature?: unknown };
  return hashCanonical(rest);
}

async function sign<T extends object>(
  purpose: Purpose,
  body: T,
  attester: Attester,
): Promise<T & { signature: Hex }> {
  return { ...body, signature: await attester.attest(purpose, actionDigest(body)) };
}

export const signRenewal = (b: Omit<Unsigned<Renewal>, 'renewer'>, a: Attester) =>
  sign(PURPOSES.renewal, { ...b, renewer: a.address }, a);
export const signDispute = (b: Omit<Unsigned<Dispute>, 'disputant'>, a: Attester) =>
  sign(PURPOSES.dispute, { ...b, disputant: a.address }, a);
export const signResolution = (b: Omit<Unsigned<Resolution>, 'resolver'>, a: Attester) =>
  sign(PURPOSES.resolution, { ...b, resolver: a.address }, a);
export const signConfirmation = (b: Omit<Unsigned<Confirmation>, 'confirmer'>, a: Attester) =>
  sign(PURPOSES.confirmation, { ...b, confirmer: a.address }, a);

/** True if `signature` over the body was made by `signer`. */
export async function signedBy(
  purpose: Purpose,
  body: { signature: Hex },
  signer: Address,
): Promise<boolean> {
  return (await recoverAttester(purpose, actionDigest(body), body.signature)) === signer;
}
