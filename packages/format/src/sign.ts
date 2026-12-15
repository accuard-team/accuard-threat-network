import { recoverTypedDataAddress } from 'viem';
import { privateKeyToAccount } from 'viem/accounts';
import type { Address, Hex } from './schema.ts';

/*
 * Signatures are EIP-712 typed data over a fixed two-field struct:
 *
 *   Attestation(string purpose, bytes32 digest)
 *
 * `digest` is keccak256 of the canonical JSON of whatever is being attested (a record, a
 * snapshot, a renewal...). `purpose` says which, so a signature over a record can never be
 * replayed as a signature over a snapshot. The EIP-712 domain separates these signatures from
 * every other message the same key might sign: an EIP-191 `personal_sign` of a 32-byte digest
 * would look like any other opaque blob to a wallet, and a login prompt or a phishing site could
 * collect one. Keeping the struct to two fields (instead of mapping all five record shapes into
 * EIP-712 types) keeps one encoder for everything and nothing to drift between implementations.
 */

export const EIP712_DOMAIN = { name: 'Drawlet Threat Network', version: '1' } as const;
export const EIP712_TYPES = {
  Attestation: [
    { name: 'purpose', type: 'string' },
    { name: 'digest', type: 'bytes32' },
  ],
} as const;

export const PURPOSES = {
  record: 'drawlet-threat-record/v1',
  snapshot: 'drawlet-threat-snapshot/v1',
  renewal: 'drawlet-threat-renewal/v1',
  dispute: 'drawlet-threat-dispute/v1',
  resolution: 'drawlet-threat-resolution/v1',
  confirmation: 'drawlet-threat-confirmation/v1',
} as const;
export type Purpose = (typeof PURPOSES)[keyof typeof PURPOSES];

/**
 * Something that can sign attestations and nothing else. It cannot sign transactions or arbitrary
 * messages, so code holding one (a bait agent, a publisher) cannot move funds with it. Use a key
 * that never holds funds.
 */
export interface Attester {
  readonly address: Address;
  attest(purpose: Purpose, digest: Hex): Promise<Hex>;
}

/**
 * Wrap a private key as an `Attester`. The key stays in a closure: it is not a property of the
 * returned object, so it cannot be logged or serialised by accident.
 */
export function attesterFromPrivateKey(privateKey: Hex): Attester {
  if (!/^0x[0-9a-fA-F]{64}$/.test(privateKey)) {
    throw new TypeError('private key must be 32 bytes of 0x-prefixed hex'); // never echo the key
  }
  const account = privateKeyToAccount(privateKey);
  const address = account.address.toLowerCase() as Address;
  return Object.freeze({
    address,
    attest: (purpose: Purpose, digest: Hex) =>
      account.signTypedData({
        domain: EIP712_DOMAIN,
        types: EIP712_TYPES,
        primaryType: 'Attestation',
        message: { purpose, digest },
      }),
    toJSON: () => ({ address }),
  });
}

/** The lowercase address that signed `(purpose, digest)`, or null if the signature is unusable. */
export async function recoverAttester(
  purpose: Purpose,
  digest: Hex,
  signature: Hex,
): Promise<Address | null> {
  try {
    const a = await recoverTypedDataAddress({
      domain: EIP712_DOMAIN,
      types: EIP712_TYPES,
      primaryType: 'Attestation',
      message: { purpose, digest },
      signature,
    });
    return a.toLowerCase() as Address;
  } catch {
    return null;
  }
}

export async function verifyAttestation(
  purpose: Purpose,
  digest: Hex,
  signature: Hex,
  expected: Address,
): Promise<boolean> {
  const signer = await recoverAttester(purpose, digest, signature);
  return signer !== null && signer === expected.toLowerCase();
}
