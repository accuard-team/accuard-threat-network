/** Drawlet's lockdown levels (build plan 2.9). Signals only raise them; only the owner lowers. */
export const LOCKDOWN_LEVELS = ['Normal', 'Cautious', 'Restricted', 'Frozen'] as const;
export type LockdownLevel = (typeof LOCKDOWN_LEVELS)[number];

/** The stricter of two levels. A signal can never make the result less strict. */
export function raiseLockdown(current: LockdownLevel, signal: LockdownLevel): LockdownLevel {
  return LOCKDOWN_LEVELS.indexOf(signal) > LOCKDOWN_LEVELS.indexOf(current) ? signal : current;
}
