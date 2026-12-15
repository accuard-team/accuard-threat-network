import { createHash, randomBytes } from 'node:crypto';

/*
 * Bloom filter with double hashing (Kirsch-Mitzenmacher): one SHA-256 of salt || key gives two
 * 32-bit values h1, h2, and the i-th bit index is (h1 + i * h2) mod m.
 *
 * Sizing for n items and target false-positive rate p:
 *   m = ceil(-n ln p / (ln 2)^2) bits,  k = round(m / n * ln 2) hash functions,
 * and the real rate is about (1 - e^(-k n / m))^k. At p = 0.001 that is 14.4 bits (1.8 bytes)
 * and 10 hashes per item; at p = 0.0001, 19.2 bits and 13 hashes.
 *
 * The salt is random per snapshot, so a collision found against one snapshot (an innocent
 * address that happens to hit) does not carry over to the next.
 */

export const MAX_BLOOM_BITS = 2 ** 31;

export interface BloomParams {
  /** Number of bits, a multiple of 8. */
  m: number;
  /** Number of hash functions. */
  k: number;
}

export function bloomParams(n: number, falsePositiveRate: number): BloomParams {
  if (!(falsePositiveRate > 0 && falsePositiveRate < 1)) {
    throw new RangeError('falsePositiveRate must be between 0 and 1');
  }
  const items = Math.max(n, 1);
  let m = Math.ceil((-items * Math.log(falsePositiveRate)) / Math.LN2 ** 2);
  m = Math.max(64, Math.ceil(m / 8) * 8);
  if (m > MAX_BLOOM_BITS) throw new RangeError('bloom filter too large');
  const k = Math.min(32, Math.max(1, Math.round((m / items) * Math.LN2)));
  return { m, k };
}

/** Expected false-positive rate of a filter holding n items. */
export function expectedFalsePositiveRate(params: BloomParams, n: number): number {
  return (1 - Math.exp((-params.k * n) / params.m)) ** params.k;
}

export class BloomFilter {
  readonly m: number;
  readonly k: number;
  readonly salt: Buffer;
  readonly bits: Uint8Array;

  constructor(params: BloomParams, salt: Buffer = randomBytes(32), bits?: Uint8Array) {
    if (params.m % 8 !== 0 || params.m < 8 || params.m > MAX_BLOOM_BITS) {
      throw new RangeError('bad bloom size');
    }
    if (!Number.isInteger(params.k) || params.k < 1 || params.k > 32) {
      throw new RangeError('bad bloom k');
    }
    if (bits && bits.length !== params.m / 8) throw new RangeError('bloom bits do not match m');
    this.m = params.m;
    this.k = params.k;
    this.salt = salt;
    this.bits = bits ?? new Uint8Array(params.m / 8);
  }

  #indexes(key: string): number[] {
    const d = createHash('sha256').update(this.salt).update(key, 'utf8').digest();
    const h1 = d.readUInt32BE(0);
    const h2 = d.readUInt32BE(4) | 1; // odd, so it never collapses to one index
    const out: number[] = [];
    for (let i = 0; i < this.k; i++) out.push((h1 + i * (h2 >>> 0)) % this.m);
    return out;
  }

  add(key: string): void {
    for (const i of this.#indexes(key)) this.bits[i >>> 3]! |= 1 << (i & 7);
  }

  has(key: string): boolean {
    return this.#indexes(key).every((i) => (this.bits[i >>> 3]! & (1 << (i & 7))) !== 0);
  }
}
