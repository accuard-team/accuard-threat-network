import { getAddress, isAddress, verifyMessage } from 'viem';
import type { Address, Hex } from 'viem';

/*
 * A holder key: proof that whoever configured an agent controls a wallet. The wallet signs one
 * fixed message; the key is that message's two variable parts and the signature. Nothing is
 * stored to issue one, and the edge needs no account database to check one.
 *
 * It proves control of the wallet when it was signed. Whether the wallet holds enough is read
 * from the chain each time, so a key stops working when the balance drops.
 */

export const KEY_PREFIX = 'acf1.';
/** A key is good for this long after it was signed. Default 90 days. */
export const KEY_TTL_SECONDS = 90 * 86_400;
/** A key dated this far ahead of the edge's clock is still taken. */
const SKEW_SECONDS = 600;
const MAX_KEY_CHARS = 1024;

export interface FeedKey {
  address: Address;
  /** Unix seconds. */
  issuedAt: number;
  signature: Hex;
}

/** The exact text the wallet signs. The app that hands out keys must build the same text. */
export function feedKeyMessage(address: Address, issuedAt: number): string {
  return [
    'Accuard threat feed key',
    '',
    `Wallet: ${address}`,
    `Issued: ${new Date(issuedAt * 1000).toISOString()}`,
    '',
    'This key lets your agents download the live threat feed.',
    'Signing this is free. It sends no transaction and approves nothing.',
  ].join('\n');
}

const b64url = (s: string) => btoa(s).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
const unb64url = (s: string) => atob(s.replace(/-/g, '+').replace(/_/g, '/'));

export function encodeFeedKey(key: FeedKey): string {
  return KEY_PREFIX + b64url(JSON.stringify({ a: key.address, t: key.issuedAt, s: key.signature }));
}

export type KeyCheck = { ok: true; address: Address } | { ok: false; why: string };

/** Check a key's shape, age and signature. Accounts only: a contract wallet cannot sign a key. */
export async function readFeedKey(
  token: string,
  now: number,
  ttlSeconds = KEY_TTL_SECONDS,
): Promise<KeyCheck> {
  const bad: KeyCheck = { ok: false, why: 'the key is not valid' };
  if (!token.startsWith(KEY_PREFIX) || token.length > MAX_KEY_CHARS) return bad;
  let parsed: unknown;
  try {
    parsed = JSON.parse(unb64url(token.slice(KEY_PREFIX.length)));
  } catch {
    return bad;
  }
  if (typeof parsed !== 'object' || parsed === null) return bad;
  const { a, t, s } = parsed as Record<string, unknown>;
  if (typeof a !== 'string' || !isAddress(a)) return bad;
  if (typeof t !== 'number' || !Number.isInteger(t) || t <= 0) return bad;
  if (typeof s !== 'string' || !/^0x[0-9a-fA-F]{130}$/.test(s)) return bad;
  if (t > now + SKEW_SECONDS) return bad;
  if (now - t > ttlSeconds) return { ok: false, why: 'the key has expired: sign a new one' };
  const address = getAddress(a);
  let signed = false;
  try {
    signed = await verifyMessage({
      address,
      message: feedKeyMessage(address, t),
      signature: s as Hex,
    });
  } catch {
    return bad;
  }
  return signed ? { ok: true, address } : bad;
}
