import { keccak256, stringToHex } from 'viem';
import type { Hex } from './schema.ts';

function normalise(value: unknown, path: string): unknown {
  if (value === null || typeof value === 'string' || typeof value === 'boolean') return value;
  if (typeof value === 'number') {
    if (!Number.isFinite(value)) throw new TypeError(`canonical JSON: ${path} is not finite`);
    return Object.is(value, -0) ? 0 : value;
  }
  if (Array.isArray(value)) {
    return value.map((item, i) => {
      if (item === undefined) throw new TypeError(`canonical JSON: ${path}[${i}] is undefined`);
      return normalise(item, `${path}[${i}]`);
    });
  }
  if (typeof value === 'object') {
    const proto = Object.getPrototypeOf(value) as unknown;
    if (proto !== Object.prototype && proto !== null) {
      throw new TypeError(`canonical JSON: ${path} is not a plain object`);
    }
    const out: Record<string, unknown> = {};
    for (const key of Object.keys(value).sort()) {
      const item = (value as Record<string, unknown>)[key];
      if (item !== undefined) out[key] = normalise(item, `${path}.${key}`);
    }
    return out;
  }
  throw new TypeError(`canonical JSON: ${path} has unsupported type ${typeof value}`);
}

/**
 * Deterministic JSON: object keys sorted by UTF-16 code unit, no whitespace, keys whose value is
 * `undefined` left out, -0 written as 0. Bigints, functions, class instances, NaN and Infinity
 * are refused rather than guessed at, so two implementations cannot disagree about them.
 */
export function canonicalJson(value: unknown): string {
  return JSON.stringify(normalise(value, '$'));
}

/** keccak256 of the canonical JSON, as 0x-prefixed hex. */
export function hashCanonical(value: unknown): Hex {
  return keccak256(stringToHex(canonicalJson(value)));
}
