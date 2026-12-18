export interface LimiterOptions {
  /** Requests allowed per key in one window. */
  limit: number;
  windowSeconds: number;
  /** Most keys remembered in one window. A new key past this is refused until the next window. */
  maxKeys?: number;
  /** Unix seconds. */
  clock?: () => number;
}

export type Take = { ok: true } | { ok: false; retryAfterSeconds: number };

/**
 * Fixed-window counter, in memory. Every key shares the same window, so the whole table is
 * dropped when the window turns: memory is bounded by `maxKeys` and nothing needs sweeping.
 * A burst at a window boundary can get up to twice the limit; that is the price of the
 * simplicity. Counts are lost on restart.
 */
export class FixedWindowLimiter {
  readonly #limit: number;
  readonly #window: number;
  readonly #maxKeys: number;
  readonly #clock: () => number;
  readonly #counts = new Map<string, number>();
  #windowId = -1;

  constructor(options: LimiterOptions) {
    if (!Number.isInteger(options.limit) || options.limit < 1) {
      throw new RangeError('limit must be a whole number above zero');
    }
    if (!Number.isInteger(options.windowSeconds) || options.windowSeconds < 1) {
      throw new RangeError('windowSeconds must be a whole number above zero');
    }
    this.#limit = options.limit;
    this.#window = options.windowSeconds;
    this.#maxKeys = options.maxKeys ?? 100_000;
    this.#clock = options.clock ?? (() => Math.floor(Date.now() / 1000));
  }

  /** Count one request against `key`. */
  take(key: string): Take {
    const now = this.#clock();
    const id = Math.floor(now / this.#window);
    if (id !== this.#windowId) {
      this.#counts.clear();
      this.#windowId = id;
    }
    const refused: Take = { ok: false, retryAfterSeconds: (id + 1) * this.#window - now };
    const used = this.#counts.get(key);
    // Fail closed when the table is full: an attacker cycling keys cannot grow it or evict others.
    if (used === undefined && this.#counts.size >= this.#maxKeys) return refused;
    if ((used ?? 0) >= this.#limit) return refused;
    this.#counts.set(key, (used ?? 0) + 1);
    return { ok: true };
  }
}
