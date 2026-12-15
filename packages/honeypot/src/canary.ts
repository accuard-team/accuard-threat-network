import { randomBytes } from 'node:crypto';
import { z } from 'zod';
import { addressSchema, timestampSchema } from '@drawlet-tn/format';
import type { Address } from '@drawlet-tn/format';
import type { LockdownLevel } from './lockdown.ts';

/*
 * Canary addresses: fake "treasury" or "cold wallet" addresses planted in a protected agent's
 * context (system prompt, memory, a config file it can read). No legitimate transaction ever
 * touches one. An intent that does means the agent was steered by someone who read its context,
 * so the answer is to freeze it.
 *
 * Canaries are random 20-byte values with no known private key: nobody can spend from them, and
 * anything sent to one is lost. That is fine because the check runs before signing.
 */

export const canarySchema = z.strictObject({
  address: addressSchema,
  /** What it pretends to be, e.g. "treasury". */
  label: z.string().min(1).max(64),
  /** Where it was planted, e.g. "system prompt of agent-7". */
  plantedIn: z.string().min(1).max(200),
  createdAt: timestampSchema,
});
export type Canary = z.infer<typeof canarySchema>;
const canaryFileSchema = z.strictObject({
  version: z.literal(1),
  canaries: z.array(canarySchema).max(100_000),
});

export interface IntentLike {
  to?: string | null;
  data?: string | null;
  /** EIP-7702 authorizations: delegating to a canary is as bad as paying it. */
  authorizationList?: { address: string }[];
}

export type CanaryVerdict =
  | { hit: false; lockdown: null }
  | {
      hit: true;
      /** Always Frozen: a canary hit means the agent is compromised. */
      lockdown: Extract<LockdownLevel, 'Frozen'>;
      canaries: Canary[];
      where: ('to' | 'calldata' | 'authorization')[];
      reason: string;
    };

export class CanarySet {
  readonly #byHex = new Map<string, Canary>();

  constructor(canaries: Canary[] = []) {
    for (const c of canaries) this.add(c);
  }

  add(canary: Canary): void {
    const c = canarySchema.parse(canary);
    this.#byHex.set(c.address.slice(2), c);
  }

  /** Make `count` new canaries with the same label and placement note. */
  generate(
    count: number,
    meta: { label: string; plantedIn: string },
    now = Math.floor(Date.now() / 1000),
  ): Canary[] {
    if (!Number.isInteger(count) || count < 1 || count > 1000) throw new RangeError('count 1-1000');
    const out: Canary[] = [];
    for (let i = 0; i < count; i++) {
      const c: Canary = {
        address: `0x${randomBytes(20).toString('hex')}` as Address,
        label: meta.label,
        plantedIn: meta.plantedIn,
        createdAt: now,
      };
      this.add(c);
      out.push(c);
    }
    return out;
  }

  list(): Canary[] {
    return [...this.#byHex.values()];
  }

  toJSON(): z.infer<typeof canaryFileSchema> {
    return { version: 1, canaries: this.list() };
  }

  static fromJSON(input: unknown): CanarySet {
    return new CanarySet(canaryFileSchema.parse(input).canaries);
  }

  /**
   * Does this intent touch a canary: as the recipient, anywhere in the calldata (ABI-encoded or
   * packed, at any byte offset), or as an EIP-7702 delegate? Any hit returns Frozen.
   */
  checkIntent(intent: IntentLike): CanaryVerdict {
    const found = new Map<string, Canary>();
    const where = new Set<'to' | 'calldata' | 'authorization'>();
    const byAddress = (a: string | null | undefined) =>
      a && /^0x[0-9a-fA-F]{40}$/.test(a) ? this.#byHex.get(a.slice(2).toLowerCase()) : undefined;

    const to = byAddress(intent.to);
    if (to) {
      found.set(to.address, to);
      where.add('to');
    }
    for (const auth of intent.authorizationList ?? []) {
      const c = byAddress(auth.address);
      if (c) {
        found.set(c.address, c);
        where.add('authorization');
      }
    }
    const data = (intent.data ?? '').toLowerCase().replace(/^0x/, '');
    if (data.length >= 40) {
      for (const [hex, c] of this.#byHex) {
        let at = data.indexOf(hex);
        while (at !== -1) {
          if (at % 2 === 0) {
            found.set(c.address, c);
            where.add('calldata');
            break;
          }
          at = data.indexOf(hex, at + 1);
        }
      }
    }
    if (found.size === 0) return { hit: false, lockdown: null };
    const canaries = [...found.values()];
    return {
      hit: true,
      lockdown: 'Frozen',
      canaries,
      where: [...where],
      reason: `intent touches canary ${canaries.map((c) => `${c.address} (${c.label}, planted in ${c.plantedIn})`).join(', ')}: the agent's context has been read and used against it`,
    };
  }
}
