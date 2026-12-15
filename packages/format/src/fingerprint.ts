import { createHash } from 'node:crypto';
import { canonicalJson } from './canonical.ts';

/*
 * Payload fingerprints. These must stay bit-for-bit identical to Accuard's scanner
 * (packages/scanner/src/hash.ts), so a fingerprint taken by any Accuard firewall matches one
 * taken here. The tests pin vectors produced by the scanner's own code.
 */

/** Lowercase ASCII words only: punctuation, case and spacing differences disappear. */
export function canonicalWords(text: string): string[] {
  return text.toLowerCase().match(/[a-z0-9]+/g) ?? [];
}

/** SHA-256 (hex, no 0x) of the canonical words joined by single spaces. */
export function exactHash(text: string): string {
  return createHash('sha256').update(canonicalWords(text).join(' ')).digest('hex');
}

/**
 * 64-bit SimHash over word 3-shingles, as 16 hex digits. Each shingle is hashed with SHA-256 and
 * its first 8 bytes read big-endian. At most 4096 shingles are used. A text with fewer than three
 * words is one shingle.
 */
export function fuzzyHash(text: string): string {
  const words = canonicalWords(text);
  const shingles: string[] = [];
  if (words.length < 3) shingles.push(words.join(' '));
  for (let i = 0; i + 3 <= words.length && shingles.length < 4096; i++) {
    shingles.push(`${words[i]} ${words[i + 1]} ${words[i + 2]}`);
  }
  const counts = new Array<number>(64).fill(0);
  for (const s of shingles) {
    const h = createHash('sha256').update(s).digest().readBigUInt64BE(0);
    for (let bit = 0; bit < 64; bit++) counts[bit]! += (h >> BigInt(bit)) & 1n ? 1 : -1;
  }
  let out = 0n;
  for (let bit = 0; bit < 64; bit++) if (counts[bit]! > 0) out |= 1n << BigInt(bit);
  return out.toString(16).padStart(16, '0');
}

/** Number of differing bits between two 16-hex-digit SimHashes. */
export function hammingDistance(a: string, b: string): number {
  if (!/^[0-9a-f]{16}$/.test(a) || !/^[0-9a-f]{16}$/.test(b)) {
    throw new TypeError('hammingDistance expects two 16-digit lowercase hex SimHashes');
  }
  let x = BigInt(`0x${a}`) ^ BigInt(`0x${b}`);
  let n = 0;
  while (x) {
    n += Number(x & 1n);
    x >>= 1n;
  }
  return n;
}

export interface ToolDescription {
  name: string;
  description: string;
  /** The tool's input JSON Schema, if it has one. */
  inputSchema?: unknown;
}

/** SHA-256 (hex, no 0x) of the canonical JSON of {name, description, inputSchema}. */
export function toolHash(tool: ToolDescription): string {
  const body = canonicalJson({
    name: tool.name,
    description: tool.description,
    inputSchema: tool.inputSchema ?? null,
  });
  return createHash('sha256').update(body).digest('hex');
}
