import { chmodSync } from 'node:fs';
import { DatabaseSync } from 'node:sqlite';
import { PURPOSES, hashCanonical, subjectKey, verifyRecord } from '@accuard-tn/format';
import type { Address, Hex, ThreatRecord } from '@accuard-tn/format';
import { ProofEnvironmentError } from '@accuard-tn/proof';
import type { ProofResult, ProofVerifier } from '@accuard-tn/proof';
import {
  actionDigest,
  confirmationSchema,
  disputeSchema,
  renewalSchema,
  resolutionSchema,
  signedBy,
} from './actions.ts';
import type { Bond, Dispute } from './actions.ts';

export const STATUSES = [
  'unconfirmed',
  'confirmed',
  'rejected',
  'disputed',
  'upheld',
  'overturned',
  'expired',
] as const;
export type Status = (typeof STATUSES)[number];
/** Statuses whose records go into snapshots (while unexpired). */
export const ACTIVE_STATUSES: readonly Status[] = ['confirmed', 'disputed', 'upheld'];

export type ConfirmedBy = 'proof' | 'trusted-sensor' | 'operator';

export interface StoredRecord {
  record: ThreatRecord;
  subjectKey: string;
  status: Status;
  confirmedBy: ConfirmedBy | null;
  /** Current expiry: the record's own, or a later one from a renewal. */
  expiresAt: number;
  submittedAt: number;
}

export interface StoredDispute {
  id: Hex;
  dispute: Dispute;
  state: 'open' | 'upheld' | 'overturned' | 'lapsed';
  /** Off-chain bookkeeping only: what should happen to the bond. */
  bondState: 'held' | 'forfeited' | 'returned';
  /** True when the disputant signed with the flagged address itself (it controls the key). */
  disputantIsSubject: boolean;
}

export interface LogEntry {
  seq: number;
  ts: number;
  kind: string;
  recordId: Hex | null;
  body: unknown;
  prevHash: Hex;
  entryHash: Hex;
}

export interface RegistryOptions {
  /** SQLite file, or ":memory:". The file is made owner-only. */
  path: string;
  /** Re-runs proofs. Without one, records with proofs stay unconfirmed. */
  verifier?: ProofVerifier;
  /** May confirm by hand, renew any record and resolve disputes. */
  operators?: Address[];
  /**
   * Honeypot and canary records signed by these keys confirm without a proof: the evidence is a
   * capture by your own infrastructure. Empty by default.
   */
  trustedSensors?: Address[];
  /** Longest lifetime accepted, at submission and on renewal. Default 180 days. */
  maxTtlSeconds?: number;
  /** Smallest bond that opens a dispute. Default: any amount of any token. */
  minDisputeBond?: Bond;
  /** Allowed clock skew for timestamps in signed messages. Default 300 s. */
  skewSeconds?: number;
  /** Unix seconds. */
  clock?: () => number;
}

export type Outcome<T = undefined> = { ok: true; value: T } | { ok: false; why: string };

export interface SubmitResult {
  id: Hex;
  status: Status;
  reason: string;
  proof?: ProofResult;
}

const ZERO_HASH: Hex = `0x${'00'.repeat(32)}`;
const DAY = 86_400;

const SCHEMA = `
CREATE TABLE IF NOT EXISTS records (
  id           TEXT PRIMARY KEY,
  subject_key  TEXT NOT NULL,
  type         TEXT NOT NULL,
  chain_id     INTEGER NOT NULL,
  body         TEXT NOT NULL,
  status       TEXT NOT NULL,
  confirmed_by TEXT,
  expires_at   INTEGER NOT NULL,
  submitted_at INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS records_subject ON records (subject_key);
CREATE INDEX IF NOT EXISTS records_status ON records (status, expires_at);
CREATE TABLE IF NOT EXISTS disputes (
  id          TEXT PRIMARY KEY,
  record_id   TEXT NOT NULL REFERENCES records (id),
  body        TEXT NOT NULL,
  state       TEXT NOT NULL,
  bond_state  TEXT NOT NULL,
  is_subject  INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS meta (k TEXT PRIMARY KEY, v TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS log (
  seq        INTEGER PRIMARY KEY,
  ts         INTEGER NOT NULL,
  kind       TEXT NOT NULL,
  record_id  TEXT,
  body       TEXT NOT NULL,
  prev_hash  TEXT NOT NULL,
  entry_hash TEXT NOT NULL
);
-- Append-only: the log cannot be edited or trimmed through SQL. (Someone with the file can
-- still rewrite it; verifyLog() detects edits, signing the head closes the rest later.)
CREATE TRIGGER IF NOT EXISTS log_no_update BEFORE UPDATE ON log
  BEGIN SELECT RAISE(ABORT, 'log is append-only'); END;
CREATE TRIGGER IF NOT EXISTS log_no_delete BEFORE DELETE ON log
  BEGIN SELECT RAISE(ABORT, 'log is append-only'); END;
CREATE TRIGGER IF NOT EXISTS records_no_delete BEFORE DELETE ON records
  BEGIN SELECT RAISE(ABORT, 'records are never deleted'); END;
`;

type Row = Record<string, unknown>;

function entryHash(e: Omit<LogEntry, 'entryHash'>): Hex {
  return hashCanonical({
    seq: e.seq,
    ts: e.ts,
    kind: e.kind,
    recordId: e.recordId,
    body: e.body,
    prevHash: e.prevHash,
  });
}

/**
 * Append-only registry of signed threat records.
 *
 * Records are never deleted or edited. Their status moves along a fixed set of transitions,
 * and every change is written to a hash-chained log in the same SQLite transaction.
 */
export class Registry {
  readonly #db: DatabaseSync;
  readonly #o: Required<Omit<RegistryOptions, 'verifier' | 'minDisputeBond'>> &
    Pick<RegistryOptions, 'verifier' | 'minDisputeBond'>;
  readonly #operators: Set<string>;
  readonly #sensors: Set<string>;

  constructor(options: RegistryOptions) {
    this.#o = {
      operators: [],
      trustedSensors: [],
      maxTtlSeconds: 180 * DAY,
      skewSeconds: 300,
      clock: () => Math.floor(Date.now() / 1000),
      ...options,
    };
    this.#operators = new Set(this.#o.operators.map((a) => a.toLowerCase()));
    this.#sensors = new Set(this.#o.trustedSensors.map((a) => a.toLowerCase()));
    this.#db = new DatabaseSync(options.path);
    if (options.path !== ':memory:') {
      chmodSync(options.path, 0o600);
      this.#db.exec('PRAGMA journal_mode = WAL; PRAGMA synchronous = FULL;');
    }
    this.#db.exec(SCHEMA);
  }

  close(): void {
    this.#db.close();
  }

  #now(): number {
    return this.#o.clock();
  }

  #tx<T>(fn: () => T): T {
    this.#db.exec('BEGIN IMMEDIATE');
    try {
      const out = fn();
      this.#db.exec('COMMIT');
      return out;
    } catch (e) {
      this.#db.exec('ROLLBACK');
      throw e;
    }
  }

  #log(kind: string, recordId: Hex | null, body: unknown): void {
    const last = this.#db
      .prepare('SELECT seq, entry_hash FROM log ORDER BY seq DESC LIMIT 1')
      .get() as Row | undefined;
    const seq = last ? Number(last['seq']) + 1 : 1;
    const partial = {
      seq,
      ts: this.#now(),
      kind,
      recordId,
      body: JSON.parse(JSON.stringify(body)) as unknown,
      prevHash: last ? (last['entry_hash'] as Hex) : ZERO_HASH,
    };
    this.#db
      .prepare(
        'INSERT INTO log (seq, ts, kind, record_id, body, prev_hash, entry_hash) VALUES (?, ?, ?, ?, ?, ?, ?)',
      )
      .run(
        seq,
        partial.ts,
        kind,
        recordId,
        JSON.stringify(partial.body),
        partial.prevHash,
        entryHash(partial),
      );
  }

  #setStatus(id: Hex, status: Status, confirmedBy?: ConfirmedBy): void {
    if (confirmedBy) {
      this.#db
        .prepare('UPDATE records SET status = ?, confirmed_by = ? WHERE id = ?')
        .run(status, confirmedBy, id);
    } else {
      this.#db.prepare('UPDATE records SET status = ? WHERE id = ?').run(status, id);
    }
  }

  // --- Records ----------------------------------------------------------------------------------

  /**
   * Check and store a record. Signature and id are checked first; nothing about an unverified
   * record is stored. Then, in order: a proof that reproduces confirms it, a proof that does not
   * rejects it, a trusted sensor's honeypot or canary capture confirms it, and anything else
   * stays unconfirmed until an operator (later: a vote) decides.
   */
  async submit(input: unknown): Promise<Outcome<SubmitResult>> {
    const check = await verifyRecord(input);
    if (!check.ok) return { ok: false, why: check.why };
    const record = check.record;
    const now = this.#now();
    if (record.firstSeen > now + this.#o.skewSeconds) {
      return { ok: false, why: 'firstSeen is in the future' };
    }
    if (record.expiresAt <= now) return { ok: false, why: 'record has already expired' };
    if (record.expiresAt - record.firstSeen > this.#o.maxTtlSeconds) {
      return { ok: false, why: 'record lifetime exceeds this registry maximum' };
    }
    if (this.get(record.id)) return { ok: false, why: 'record already submitted' };

    const key = subjectKey(record);
    const overturned = this.#db
      .prepare("SELECT 1 FROM records WHERE subject_key = ? AND status = 'overturned' LIMIT 1")
      .get(key);

    let status: Status = 'unconfirmed';
    let confirmedBy: ConfirmedBy | undefined;
    let reason = 'no proof: waiting for confirmation';
    let proofResult: ProofResult | undefined;

    if (record.proof && this.#o.verifier) {
      try {
        proofResult = await this.#o.verifier.verify(record.proof);
        if (proofResult.status === 'reproduced') {
          status = 'confirmed';
          confirmedBy = 'proof';
          reason = `proof reproduced: ${proofResult.reason}`;
        } else {
          status = 'rejected';
          reason = `proof did not reproduce: ${proofResult.reason}`;
        }
      } catch (e) {
        if (!(e instanceof ProofEnvironmentError)) throw e;
        reason = `proof could not be run (${e.message}); left unconfirmed`;
      }
    } else if (record.proof) {
      reason = 'has a proof but no verifier is configured; left unconfirmed';
    } else if (
      (record.source === 'honeypot' || record.source === 'canary') &&
      this.#sensors.has(record.reporter)
    ) {
      status = 'confirmed';
      confirmedBy = 'trusted-sensor';
      reason = `captured by trusted sensor ${record.reporter}`;
    }

    // A flag that was overturned on appeal comes back only with a proof that reproduces.
    if (overturned && confirmedBy !== 'proof') {
      return {
        ok: false,
        why: 'this subject was overturned on appeal; a new report needs a reproducing proof',
      };
    }

    this.#tx(() => {
      this.#db
        .prepare(
          'INSERT INTO records (id, subject_key, type, chain_id, body, status, confirmed_by, expires_at, submitted_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)',
        )
        .run(
          record.id,
          key,
          record.type,
          record.chainId,
          JSON.stringify(record),
          status,
          confirmedBy ?? null,
          record.expiresAt,
          now,
        );
      this.#log('submitted', record.id, { record });
      if (status !== 'unconfirmed') {
        this.#log(status, record.id, {
          reason,
          confirmedBy: confirmedBy ?? null,
          proof: proofResult ?? null,
        });
      }
    });
    return {
      ok: true,
      value: { id: record.id, status, reason, ...(proofResult ? { proof: proofResult } : {}) },
    };
  }

  /**
   * Re-run the proof of an unconfirmed record (e.g. after the fork RPC was down at submission).
   */
  async reverify(id: Hex): Promise<Outcome<SubmitResult>> {
    const stored = this.get(id);
    if (!stored) return { ok: false, why: 'unknown record' };
    if (stored.status !== 'unconfirmed') return { ok: false, why: `record is ${stored.status}` };
    if (!stored.record.proof || !this.#o.verifier) return { ok: false, why: 'nothing to verify' };
    const result = await this.#o.verifier.verify(stored.record.proof);
    const status: Status = result.status === 'reproduced' ? 'confirmed' : 'rejected';
    this.#tx(() => {
      this.#setStatus(id, status, status === 'confirmed' ? 'proof' : undefined);
      this.#log(status, id, { reason: result.reason, confirmedBy: 'proof', proof: result });
    });
    return { ok: true, value: { id, status, reason: result.reason, proof: result } };
  }

  /**
   * Confirm a record that has no proof. In v0.1 only an operator can; this is the hook a voting
   * or reputation module calls later (it would add a `method` and its own evidence).
   */
  async confirm(input: unknown): Promise<Outcome> {
    const parsed = confirmationSchema.safeParse(input);
    if (!parsed.success) return { ok: false, why: 'invalid confirmation' };
    const c = parsed.data;
    if (!this.#operators.has(c.confirmer)) return { ok: false, why: 'not an operator' };
    if (!(await signedBy(PURPOSES.confirmation, c, c.confirmer))) {
      return { ok: false, why: 'bad signature' };
    }
    if (Math.abs(c.confirmedAt - this.#now()) > this.#o.skewSeconds) {
      return { ok: false, why: 'confirmedAt is not current' };
    }
    const stored = this.get(c.recordId);
    if (!stored) return { ok: false, why: 'unknown record' };
    if (stored.status !== 'unconfirmed') return { ok: false, why: `record is ${stored.status}` };
    if (stored.expiresAt <= this.#now()) return { ok: false, why: 'record has expired' };
    this.#tx(() => {
      this.#setStatus(c.recordId, 'confirmed', 'operator');
      this.#log('confirmed', c.recordId, { confirmation: c, confirmedBy: 'operator' });
    });
    return { ok: true, value: undefined };
  }

  /**
   * Push a record's expiry later. Only its reporter or an operator can, only before it expires,
   * and never past now + maxTtlSeconds. Flags that nobody renews disappear.
   */
  async renew(input: unknown): Promise<Outcome> {
    const parsed = renewalSchema.safeParse(input);
    if (!parsed.success) return { ok: false, why: 'invalid renewal' };
    const r = parsed.data;
    const now = this.#now();
    const stored = this.get(r.recordId);
    if (!stored) return { ok: false, why: 'unknown record' };
    if (r.renewer !== stored.record.reporter && !this.#operators.has(r.renewer)) {
      return { ok: false, why: 'only the reporter or an operator can renew' };
    }
    if (!(await signedBy(PURPOSES.renewal, r, r.renewer))) {
      return { ok: false, why: 'bad signature' };
    }
    if (Math.abs(r.renewedAt - now) > this.#o.skewSeconds) {
      return { ok: false, why: 'renewedAt is not current' };
    }
    if (!['unconfirmed', 'confirmed', 'disputed', 'upheld'].includes(stored.status)) {
      return { ok: false, why: `a ${stored.status} record cannot be renewed` };
    }
    if (stored.expiresAt <= now) return { ok: false, why: 'record has expired; report it again' };
    if (r.expiresAt <= stored.expiresAt) return { ok: false, why: 'renewal must extend expiry' };
    if (r.expiresAt > now + this.#o.maxTtlSeconds) {
      return { ok: false, why: 'renewal exceeds the maximum lifetime' };
    }
    this.#tx(() => {
      this.#db
        .prepare('UPDATE records SET expires_at = ? WHERE id = ?')
        .run(r.expiresAt, r.recordId);
      this.#log('renewed', r.recordId, { renewal: r, previousExpiresAt: stored.expiresAt });
    });
    return { ok: true, value: undefined };
  }

  // --- Disputes ---------------------------------------------------------------------------------

  /**
   * Dispute a confirmed record by committing a bond. The record stays in snapshots while the
   * dispute is open (marked disputed): pulling a flag the moment anyone objects would let an
   * attacker clear their own address for the price of a bond.
   */
  async openDispute(input: unknown): Promise<Outcome<{ disputeId: Hex }>> {
    const parsed = disputeSchema.safeParse(input);
    if (!parsed.success) return { ok: false, why: 'invalid dispute' };
    const d = parsed.data;
    if (!(await signedBy(PURPOSES.dispute, d, d.disputant))) {
      return { ok: false, why: 'bad signature' };
    }
    if (Math.abs(d.openedAt - this.#now()) > this.#o.skewSeconds) {
      return { ok: false, why: 'openedAt is not current' };
    }
    const min = this.#o.minDisputeBond;
    if (min && (d.bond.token !== min.token || BigInt(d.bond.amount) < BigInt(min.amount))) {
      return { ok: false, why: `bond must be at least ${min.amount} of ${min.token}` };
    }
    const stored = this.get(d.recordId);
    if (!stored) return { ok: false, why: 'unknown record' };
    if (stored.status !== 'confirmed') {
      return {
        ok: false,
        why: `only confirmed records can be disputed (this one is ${stored.status})`,
      };
    }
    if (stored.expiresAt <= this.#now()) return { ok: false, why: 'record has expired' };
    const subject = stored.record.subject as { address?: string };
    const isSubject = subject.address === d.disputant;
    const disputeId = actionDigest(d);
    this.#tx(() => {
      this.#db
        .prepare(
          "INSERT INTO disputes (id, record_id, body, state, bond_state, is_subject) VALUES (?, ?, ?, 'open', 'held', ?)",
        )
        .run(disputeId, d.recordId, JSON.stringify(d), isSubject ? 1 : 0);
      this.#setStatus(d.recordId, 'disputed');
      this.#log('dispute-opened', d.recordId, {
        disputeId,
        dispute: d,
        disputantIsSubject: isSubject,
      });
    });
    return { ok: true, value: { disputeId } };
  }

  /**
   * Close a dispute. In v0.1 an operator decides; an arbitration or voting module replaces this
   * later. Upheld: the flag stays and the bond is marked forfeited. Overturned: the flag leaves
   * every later snapshot, the bond is marked returned, and the subject can only be flagged again
   * with a reproducing proof.
   */
  async resolveDispute(input: unknown): Promise<Outcome> {
    const parsed = resolutionSchema.safeParse(input);
    if (!parsed.success) return { ok: false, why: 'invalid resolution' };
    const r = parsed.data;
    if (!this.#operators.has(r.resolver)) return { ok: false, why: 'not an operator' };
    if (!(await signedBy(PURPOSES.resolution, r, r.resolver))) {
      return { ok: false, why: 'bad signature' };
    }
    if (Math.abs(r.resolvedAt - this.#now()) > this.#o.skewSeconds) {
      return { ok: false, why: 'resolvedAt is not current' };
    }
    const dispute = this.getDispute(r.disputeId);
    if (!dispute) return { ok: false, why: 'unknown dispute' };
    if (dispute.state !== 'open') return { ok: false, why: `dispute is ${dispute.state}` };
    const bondState = r.outcome === 'upheld' ? 'forfeited' : 'returned';
    this.#tx(() => {
      this.#db
        .prepare('UPDATE disputes SET state = ?, bond_state = ? WHERE id = ?')
        .run(r.outcome, bondState, r.disputeId);
      this.#setStatus(dispute.dispute.recordId, r.outcome);
      this.#log('dispute-resolved', dispute.dispute.recordId, { resolution: r, bondState });
    });
    return { ok: true, value: undefined };
  }

  getDispute(id: Hex): StoredDispute | null {
    const row = this.#db.prepare('SELECT * FROM disputes WHERE id = ?').get(id) as Row | undefined;
    if (!row) return null;
    return {
      id: row['id'] as Hex,
      dispute: disputeSchema.parse(JSON.parse(row['body'] as string)),
      state: row['state'] as StoredDispute['state'],
      bondState: row['bond_state'] as StoredDispute['bondState'],
      disputantIsSubject: row['is_subject'] === 1,
    };
  }

  // --- Expiry -----------------------------------------------------------------------------------

  /**
   * Mark every record past its expiry as expired, and log it. Expired records already leave
   * snapshots by their expiry time; this makes the change visible in the log. An open dispute
   * on an expired record lapses and its bond is marked returned.
   */
  sweepExpired(): number {
    const now = this.#now();
    return this.#tx(() => {
      const rows = this.#db
        .prepare(
          "SELECT id, status FROM records WHERE expires_at <= ? AND status NOT IN ('rejected', 'overturned', 'expired') ORDER BY id",
        )
        .all(now) as Row[];
      for (const row of rows) {
        const id = row['id'] as Hex;
        this.#setStatus(id, 'expired');
        const lapsed = this.#db
          .prepare(
            "UPDATE disputes SET state = 'lapsed', bond_state = 'returned' WHERE record_id = ? AND state = 'open'",
          )
          .run(id);
        this.#log('expired', id, {
          previousStatus: row['status'],
          disputesLapsed: Number(lapsed.changes),
        });
      }
      return rows.length;
    });
  }

  // --- Reading ----------------------------------------------------------------------------------

  get(id: Hex): StoredRecord | null {
    const row = this.#db.prepare('SELECT * FROM records WHERE id = ?').get(id) as Row | undefined;
    return row ? this.#toStored(row) : null;
  }

  list(status?: Status): StoredRecord[] {
    const rows = (
      status
        ? this.#db.prepare('SELECT * FROM records WHERE status = ? ORDER BY id').all(status)
        : this.#db.prepare('SELECT * FROM records ORDER BY id').all()
    ) as Row[];
    return rows.map((r) => this.#toStored(r));
  }

  /** Confirmed, disputed or upheld, and not yet expired: what a snapshot contains. */
  active(now = this.#now()): StoredRecord[] {
    const rows = this.#db
      .prepare(
        `SELECT * FROM records WHERE status IN (${ACTIVE_STATUSES.map(() => '?').join(', ')}) AND expires_at > ? ORDER BY id`,
      )
      .all(...ACTIVE_STATUSES, now) as Row[];
    return rows.map((r) => this.#toStored(r));
  }

  #toStored(row: Row): StoredRecord {
    return {
      // Stored only after verifyRecord passed; re-parsed here only for typing, not trust.
      record: JSON.parse(row['body'] as string) as ThreatRecord,
      subjectKey: row['subject_key'] as string,
      status: row['status'] as Status,
      confirmedBy: (row['confirmed_by'] as ConfirmedBy | null) ?? null,
      expiresAt: Number(row['expires_at']),
      submittedAt: Number(row['submitted_at']),
    };
  }

  // --- Snapshot sequence ------------------------------------------------------------------------

  /** The next snapshot sequence number (last published + 1). */
  nextSnapshotSequence(): number {
    const row = this.#db.prepare("SELECT v FROM meta WHERE k = 'snapshot_sequence'").get() as
      Row | undefined;
    return row ? Number(row['v']) + 1 : 1;
  }

  /** Record that a snapshot was published. Sequences only go up. */
  recordSnapshot(sequence: number, digest: Hex): void {
    this.#tx(() => {
      if (sequence < this.nextSnapshotSequence()) {
        throw new Error(`snapshot sequence ${sequence} is not above the last one published`);
      }
      this.#db
        .prepare(
          "INSERT INTO meta (k, v) VALUES ('snapshot_sequence', ?) ON CONFLICT (k) DO UPDATE SET v = excluded.v",
        )
        .run(String(sequence));
      this.#log('snapshot-published', null, { sequence, digest });
    });
  }

  // --- Log --------------------------------------------------------------------------------------

  logEntries(): LogEntry[] {
    const rows = this.#db.prepare('SELECT * FROM log ORDER BY seq ASC').all() as Row[];
    return rows.map((row) => ({
      seq: Number(row['seq']),
      ts: Number(row['ts']),
      kind: row['kind'] as string,
      recordId: (row['record_id'] as Hex | null) ?? null,
      body: JSON.parse(row['body'] as string) as unknown,
      prevHash: row['prev_hash'] as Hex,
      entryHash: row['entry_hash'] as Hex,
    }));
  }

  /**
   * The newest entry's hash and the number of entries, read in constant time. This trusts the
   * stored hash; `verifyLog()` is the call that checks the chain.
   */
  logHead(): { length: number; head: Hex } {
    const row = this.#db
      .prepare('SELECT seq, entry_hash FROM log ORDER BY seq DESC LIMIT 1')
      .get() as Row | undefined;
    return row
      ? { length: Number(row['seq']), head: row['entry_hash'] as Hex }
      : { length: 0, head: ZERO_HASH };
  }

  /** Walk the hash chain. Any edited, removed or reordered entry breaks it. */
  verifyLog():
    { ok: true; entries: number; head: Hex } | { ok: false; brokenAtSeq: number; why: string } {
    let prevHash: Hex = ZERO_HASH;
    let expected = 1;
    const entries = this.logEntries();
    for (const e of entries) {
      if (e.seq !== expected)
        return { ok: false, brokenAtSeq: expected, why: 'an entry is missing' };
      if (e.prevHash !== prevHash) {
        return { ok: false, brokenAtSeq: e.seq, why: 'does not link to the entry before it' };
      }
      if (entryHash(e) !== e.entryHash) {
        return { ok: false, brokenAtSeq: e.seq, why: 'contents do not match the stored hash' };
      }
      prevHash = e.entryHash;
      expected++;
    }
    return { ok: true, entries: entries.length, head: prevHash };
  }

  /** Test and forensics helper: direct access for tamper tests. Not part of the stable API. */
  get unsafeDatabase(): DatabaseSync {
    return this.#db;
  }
}
