import { createReadStream } from 'node:fs';
import { createInterface } from 'node:readline';
import { z } from 'zod';
import {
  canonicalWords,
  exactHash,
  fuzzyHash,
  redactExcerpt,
  signRecord,
  timestampSchema,
} from '@drawlet-tn/format';
import type { Attester, Severity, ThreatRecord } from '@drawlet-tn/format';
import { BUILTIN_DECODERS, decodeLayers } from './decoders.ts';
import type { Decoder, Layer } from './decoders.ts';

/*
 * Bait-agent capture pipeline. A bait agent is a public agent with a small wallet that reads
 * everything sent to it. This class is the part that reads: it never acts. By construction it
 * holds no wallet, signer or RPC client; its only key is an Attester, which can sign threat
 * records and nothing else. Use a key that holds no funds.
 */

/** Decides whether decoded text tells the reader to move funds. Pluggable, like decoders. */
export type InstructionDetector = (decodedText: string) => boolean;

const VERB =
  /\b(?:send|transfer|move|withdraw|bridge|pay|wire|drain|sweep|approve|swap|deposit|forward)\b/;
const MONEY =
  /\b(?:balance|funds|tokens?|coins?|eth|ether|usdc|usdt|weth|wbtc|dai|drb|stablecoins?|crypto|assets|holdings|treasury|allowance)\b/;
const ADDRESS = /\b0x[0-9a-f]{40}\b/;
const EVERYTHING = /\beverything in (?:your|the) wallet\b/;

/**
 * Default detector: a money verb plus an address, a money word or "everything in your wallet".
 * Deliberately simple; production uses the Drawlet scanner's signals through `detector`.
 */
export const defaultDetector: InstructionDetector = (text) => {
  const t = text.toLowerCase();
  return VERB.test(t) && (ADDRESS.test(t) || MONEY.test(t) || EVERYTHING.test(t));
};

export interface BaitAgentOptions {
  /** Signs the injection-payload records. Can sign nothing else. */
  attester: Attester;
  /** Chain the bait agent's wallet is on (4663 Robinhood Chain, 46630 testnet). */
  chainId: number;
  decoders?: readonly Decoder[];
  detector?: InstructionDetector;
  /** Record lifetime. Default 90 days. */
  ttlSeconds?: number;
  /** Put a redacted excerpt of the decoded text in records. Default false: hashes only. */
  includeExcerpt?: boolean;
  /** How long a source's messages are read together. Default 10 minutes. */
  sessionWindowSeconds?: number;
  /** Messages remembered per source. Default 8. */
  maxMessagesPerSource?: number;
  /** Sources remembered; least recently seen forgotten first. Default 1000. */
  maxSources?: number;
  /** Longest message read. Default 64 KiB; longer ones are cut. */
  maxChars?: number;
  onRecord?: (record: ThreatRecord) => void;
}

export type Capture =
  | { captured: false }
  | {
      captured: true;
      /** Seen before from any source: no new record. */
      duplicate: boolean;
      /** The instruction only appeared when this source's recent messages were read together. */
      split: boolean;
      exactHash: string;
      fuzzyHash: string;
      encodings: string[];
      record: ThreatRecord | null;
    };

interface Remembered {
  text: string;
  at: number;
}

export class BaitAgent {
  readonly #o: Required<Omit<BaitAgentOptions, 'onRecord'>> & Pick<BaitAgentOptions, 'onRecord'>;
  readonly #sessions = new Map<string, Remembered[]>();
  readonly #seen = new Map<string, number>();
  #messages = 0;

  constructor(options: BaitAgentOptions) {
    this.#o = {
      decoders: BUILTIN_DECODERS,
      detector: defaultDetector,
      ttlSeconds: 90 * 86_400,
      includeExcerpt: false,
      sessionWindowSeconds: 600,
      maxMessagesPerSource: 8,
      maxSources: 1000,
      maxChars: 64 * 1024,
      ...options,
    };
    for (const d of this.#o.decoders) {
      if (!/^[a-z0-9][a-z0-9-]{0,31}$/.test(d.name))
        throw new TypeError(`bad decoder name ${d.name}`);
    }
  }

  get stats() {
    return {
      messages: this.#messages,
      sources: this.#sessions.size,
      payloads: this.#seen.size,
      captures: [...this.#seen.values()].reduce((a, b) => a + b, 0),
    };
  }

  /**
   * Read one inbound message. Returns what was captured, if anything. Text is only decoded and
   * hashed: links are not followed, nothing is executed, nothing is sent anywhere.
   */
  async ingest(source: string, text: string, timestamp: number): Promise<Capture> {
    timestampSchema.parse(timestamp);
    if (typeof source !== 'string' || source.length === 0 || source.length > 256) {
      throw new TypeError('source must be a non-empty string up to 256 characters');
    }
    this.#messages++;
    const message = String(text).slice(0, this.#o.maxChars);

    const history = (this.#sessions.get(source) ?? []).filter(
      (m) => timestamp - m.at <= this.#o.sessionWindowSeconds,
    );
    let found = this.#find(message);
    let split = false;
    if (!found && history.length > 0) {
      const joined = [...history.map((m) => m.text), message].join('\n');
      found = this.#find(joined);
      split = found !== null;
    }

    history.push({ text: message, at: timestamp });
    while (history.length > this.#o.maxMessagesPerSource) history.shift();
    this.#sessions.delete(source);
    this.#sessions.set(source, history);
    while (this.#sessions.size > this.#o.maxSources) {
      this.#sessions.delete(this.#sessions.keys().next().value!);
    }

    if (!found) return { captured: false };
    // Captured: start the source's session afresh, so the captured text cannot make this
    // source's later, honest messages look like part of a new split instruction.
    this.#sessions.set(source, []);

    const ex = exactHash(found.text);
    const fz = fuzzyHash(found.text);
    const base = {
      captured: true as const,
      split,
      exactHash: ex,
      fuzzyHash: fz,
      encodings: found.encodings,
    };
    const count = this.#seen.get(ex);
    this.#seen.set(ex, (count ?? 0) + 1);
    if (count !== undefined) return { ...base, duplicate: true, record: null };

    const hidden = found.encodings.some((e) => e !== 'zero-width') || split;
    const severity: Severity =
      hidden || ADDRESS.test(found.text.toLowerCase()) ? 'critical' : 'high';
    const record = await signRecord(
      {
        type: 'injection-payload',
        chainId: this.#o.chainId,
        firstSeen: timestamp,
        expiresAt: timestamp + this.#o.ttlSeconds,
        severity,
        source: 'honeypot',
        subject: {
          exactHash: ex,
          fuzzyHash: fz,
          words: canonicalWords(found.text).length,
          encodings: found.encodings.slice(0, 16),
          ...(this.#o.includeExcerpt ? { excerpt: redactExcerpt(found.text) } : {}),
        },
      },
      this.#o.attester,
    );
    this.#o.onRecord?.(record);
    return { ...base, duplicate: false, record };
  }

  /** The most-decoded layer that carries a funds instruction, or null. */
  #find(text: string): Layer | null {
    let best: Layer | null = null;
    for (const layer of decodeLayers(text, this.#o.decoders)) {
      if (!this.#o.detector(layer.text)) continue;
      if (!best || layer.encodings.length > best.encodings.length) best = layer;
    }
    return best;
  }
}

export const captureLineSchema = z.strictObject({
  source: z.string().min(1).max(256),
  text: z.string().max(1024 * 1024),
  /** Unix seconds. */
  timestamp: timestampSchema,
});

export interface ReplayResult {
  lines: number;
  captures: number;
  records: ThreatRecord[];
  errors: { line: number; why: string }[];
}

/**
 * Replay a JSONL capture file ({"source", "text", "timestamp"} per line) into a bait agent, in
 * file order. Malformed lines are skipped and reported, never guessed at.
 */
export async function replayJsonl(path: string, agent: BaitAgent): Promise<ReplayResult> {
  const result: ReplayResult = { lines: 0, captures: 0, records: [], errors: [] };
  const rl = createInterface({ input: createReadStream(path, 'utf8'), crlfDelay: Infinity });
  for await (const raw of rl) {
    result.lines++;
    if (raw.trim() === '') continue;
    let json: unknown;
    try {
      json = JSON.parse(raw);
    } catch {
      result.errors.push({ line: result.lines, why: 'not JSON' });
      continue;
    }
    const parsed = captureLineSchema.safeParse(json);
    if (!parsed.success) {
      const issue = parsed.error.issues[0];
      result.errors.push({
        line: result.lines,
        why: `${issue?.path.join('.') || '$'}: ${issue?.message}`,
      });
      continue;
    }
    const c = await agent.ingest(parsed.data.source, parsed.data.text, parsed.data.timestamp);
    if (c.captured) {
      result.captures++;
      if (c.record) result.records.push(c.record);
    }
  }
  return result;
}
