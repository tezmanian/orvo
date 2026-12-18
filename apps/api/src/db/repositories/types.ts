/*
 * Repository interfaces. Feature code depends on these only, never on Drizzle
 * or SQL (ADR 0005). Timestamps are `Date` here (stored as integer ms UTC).
 * Methods are async so a PostgreSQL implementation can follow without changes.
 * Only the methods the auth/audit tickets need are defined; no business logic.
 */

export interface User {
  id: string;
  username: string;
  passwordHash: string;
  role: string;
  disabled: boolean;
  /** Encrypted TOTP secret (see `SecretBox`); null until enrolment started. */
  totpSecretEnc: string | null;
  totpEnabled: boolean;
  /** Last accepted TOTP time step; null if none yet. */
  totpLastStep: number | null;
  createdAt: Date;
  updatedAt: Date;
}

export interface NewUser {
  id: string;
  username: string;
  passwordHash: string;
  role: string;
}

export interface UserRepository {
  create(user: NewUser, now?: Date): Promise<User>;
  findById(id: string): Promise<User | undefined>;
  findByUsername(username: string): Promise<User | undefined>;
  count(): Promise<number>;
  /**
   * Atomically creates the user only if no user exists yet (first-start
   * bootstrap). Returns undefined if a user already exists.
   */
  createIfEmpty(user: NewUser, now?: Date): Promise<User | undefined>;
  /**
   * Stores the encrypted TOTP secret of a user whose TOTP is not yet enabled
   * (replaces an earlier pending secret). False if the user is unknown or
   * TOTP is already enabled.
   */
  setPendingTotpSecret(id: string, secretEnc: string, now?: Date): Promise<boolean>;
  /**
   * Enables TOTP after a verified code at `step`. Only works while a pending
   * secret exists and TOTP is not enabled yet.
   */
  enableTotp(id: string, step: number, now?: Date): Promise<boolean>;
  /**
   * Replay protection: records `step` as used only if it is greater than the
   * last accepted step. Returns false if the step was already used (atomic).
   */
  consumeTotpStep(id: string, step: number, now?: Date): Promise<boolean>;
  setDisabled(id: string, disabled: boolean, now?: Date): Promise<boolean>;
  /** Deletes the user; their sessions are removed by the foreign key cascade. */
  delete(id: string): Promise<boolean>;
}

export interface Session {
  id: string;
  userId: string;
  tokenHash: string;
  createdAt: Date;
  expiresAt: Date;
  lastSeenAt: Date;
  ip: string | null;
  userAgent: string | null;
}

export interface NewSession {
  id: string;
  userId: string;
  tokenHash: string;
  expiresAt: Date;
  ip?: string | null;
  userAgent?: string | null;
}

export interface SessionRepository {
  create(session: NewSession, now?: Date): Promise<Session>;
  findByTokenHash(tokenHash: string): Promise<Session | undefined>;
  touch(id: string, now: Date): Promise<void>;
  delete(id: string): Promise<boolean>;
  deleteByUserId(userId: string): Promise<number>;
  /** Removes sessions that expired at or before `now`; returns the count. */
  deleteExpired(now: Date): Promise<number>;
}

export type AuditOutcome = 'success' | 'failure';

export interface NewAuditEntry {
  id: string;
  actorUserId?: string | null;
  action: string;
  targetType?: string | null;
  targetId?: string | null;
  outcome: AuditOutcome;
  /** Must not contain secrets. */
  details?: Record<string, unknown> | null;
  at?: Date;
}

export interface AuditEntry {
  id: string;
  at: Date;
  actorUserId: string | null;
  action: string;
  targetType: string | null;
  targetId: string | null;
  outcome: AuditOutcome;
  details: Record<string, unknown> | null;
}

export interface AuditQuery {
  actorUserId?: string;
  /** Exact action name. */
  action?: string;
  /** Matches every action that starts with this text (e.g. `auth.`). */
  actionPrefix?: string;
  /** Inclusive lower bound. */
  from?: Date;
  /** Inclusive upper bound. */
  to?: Date;
  limit: number;
  offset: number;
}

export interface AuditLogRepository {
  /** There is deliberately no update; the only delete is the retention cleanup. */
  append(entry: NewAuditEntry): Promise<AuditEntry>;
  /** Newest first. */
  list(options?: { limit?: number }): Promise<AuditEntry[]>;
  /**
   * Filtered, paginated read, newest first (`at desc, id desc`, a stable
   * order). `total` counts all matches regardless of `limit`/`offset`.
   */
  query(query: AuditQuery): Promise<{ items: AuditEntry[]; total: number }>;
  /**
   * Retention only: deletes at most `limit` entries older than `cutoff`
   * (strictly before), oldest first, and returns how many were removed.
   * Never exposed over HTTP.
   */
  deleteOlderThan(cutoff: Date, limit?: number): Promise<number>;
}

export type JobStatus = 'pending' | 'running' | 'completed' | 'failed';

export interface Job {
  id: string;
  type: string;
  payload: Record<string, unknown>;
  status: JobStatus;
  attempts: number;
  maxAttempts: number;
  runAt: Date;
  lockedAt: Date | null;
  lastError: string | null;
  createdAt: Date;
  updatedAt: Date;
}

export interface NewJob {
  id: string;
  type: string;
  payload?: Record<string, unknown>;
  /** Earliest execution time; defaults to now. */
  runAt?: Date;
  /** Default 3. */
  maxAttempts?: number;
}

/**
 * Job queue. SQLite: single writer, polling. A PostgreSQL implementation can
 * use `FOR UPDATE SKIP LOCKED` behind the same interface.
 */
export interface JobQueue {
  enqueue(job: NewJob, now?: Date): Promise<Job>;
  /** Atomically claims the oldest due pending job (status running, attempts + 1). */
  claimNext(now?: Date): Promise<Job | undefined>;
  complete(id: string, now?: Date): Promise<void>;
  /**
   * Records a failure. Below `maxAttempts` the job returns to `pending` with
   * exponential backoff (5s, 10s, 20s ... capped at 1h); otherwise it is `failed`.
   */
  fail(id: string, error: string, now?: Date): Promise<Job | undefined>;
  get(id: string): Promise<Job | undefined>;
}

export const PLUGIN_STATES = [
  'discovered',
  'invalid',
  'pending-approval',
  'approved',
  'enabled',
  'disabled',
] as const;
export type PluginState = (typeof PLUGIN_STATES)[number];

export interface PluginRecord {
  /** Directory name below the plugin base directory (unique key). */
  id: string;
  /** Plugin id from the manifest; null if the manifest could not be read. */
  pluginId: string | null;
  name: string | null;
  version: string | null;
  state: PluginState;
  /** Validated manifest; null for invalid plugins. */
  manifest: Record<string, unknown> | null;
  manifestHash: string | null;
  requestedPermissions: string[];
  /** Null while the plugin was never approved. */
  approvedPermissions: string[] | null;
  errors: string[];
  /** Relative to the plugin base directory. */
  path: string;
  /** The directory disappeared from the base directory. */
  missing: boolean;
  note: string | null;
  discoveredAt: Date;
  updatedAt: Date;
}

/** Everything a scan determines; the repository adds timestamps. */
export type PluginUpsert = Omit<PluginRecord, 'discoveredAt' | 'updatedAt'>;

export interface PluginRepository {
  /** Inserts or fully replaces the row (`discoveredAt` is kept on update). */
  upsert(plugin: PluginUpsert, now?: Date): Promise<PluginRecord>;
  findById(id: string): Promise<PluginRecord | undefined>;
  /** Ordered by id. */
  list(): Promise<PluginRecord[]>;
  /**
   * Changes the state only if the row currently is in one of `from`
   * (atomic compare-and-set). Returns the updated row or undefined.
   */
  setState(
    id: string,
    from: readonly PluginState[],
    to: PluginState,
    note: string | null,
    now?: Date,
  ): Promise<PluginRecord | undefined>;
  /** Stores the approved permissions and the new state in one step (compare-and-set on `from`). */
  setApproval(
    id: string,
    from: readonly PluginState[],
    to: PluginState,
    approvedPermissions: string[] | null,
    note: string | null,
    now?: Date,
  ): Promise<PluginRecord | undefined>;
  /** Removes all rows (tests, maintenance). */
  reset(): Promise<void>;
}

export const PLUGIN_REPOSITORY = Symbol('PLUGIN_REPOSITORY');

export const USER_REPOSITORY = Symbol('USER_REPOSITORY');
export const SESSION_REPOSITORY = Symbol('SESSION_REPOSITORY');
export const AUDIT_LOG_REPOSITORY = Symbol('AUDIT_LOG_REPOSITORY');
export const JOB_QUEUE = Symbol('JOB_QUEUE');

export const JOB_BACKOFF_BASE_MS = 5_000;
export const JOB_BACKOFF_MAX_MS = 3_600_000;
export const JOB_DEFAULT_MAX_ATTEMPTS = 3;

export function jobBackoffMs(attempts: number): number {
  return Math.min(JOB_BACKOFF_BASE_MS * 2 ** Math.max(0, attempts - 1), JOB_BACKOFF_MAX_MS);
}
