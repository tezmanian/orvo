import { index, integer, sqliteTable, text } from 'drizzle-orm/sqlite-core';

/*
 * SQLite schema (ADR 0005). Portability rules: IDs are text UUIDs generated in
 * the app, timestamps are integer milliseconds since the epoch (UTC), booleans
 * are integers (0/1), JSON is stored as text and validated in the repository.
 *
 * The tables are deliberately minimal. Later tickets extend them through new
 * migrations (`pnpm --filter @orvo/api db:generate`).
 */

/** Local accounts. Used by the auth ticket. */
export const users = sqliteTable('users', {
  id: text('id').primaryKey(),
  username: text('username').notNull().unique(),
  /** Password hash in a self-describing format (e.g. argon2id); never a plain password. */
  passwordHash: text('password_hash').notNull(),
  role: text('role').notNull(),
  /** 1 = account disabled, login refused. */
  disabled: integer('disabled').notNull().default(0),
  /** TOTP secret encrypted with AES-256-GCM (`SecretBox`); null until enrolment started. */
  totpSecretEnc: text('totp_secret_enc'),
  /** 1 = TOTP enrolment completed (a code was verified). */
  totpEnabled: integer('totp_enabled').notNull().default(0),
  /** Last accepted TOTP time step (RFC 6238 counter); codes at or below it are replays. */
  totpLastStep: integer('totp_last_step'),
  createdAt: integer('created_at').notNull(),
  updatedAt: integer('updated_at').notNull(),
});

/** Login sessions. Used by the auth ticket. */
export const sessions = sqliteTable(
  'sessions',
  {
    id: text('id').primaryKey(),
    userId: text('user_id')
      .notNull()
      .references(() => users.id, { onDelete: 'cascade' }),
    /** Hash of the session token; the token itself is never stored. */
    tokenHash: text('token_hash').notNull().unique(),
    createdAt: integer('created_at').notNull(),
    expiresAt: integer('expires_at').notNull(),
    lastSeenAt: integer('last_seen_at').notNull(),
    ip: text('ip'),
    userAgent: text('user_agent'),
  },
  (table) => [index('sessions_user_id_idx').on(table.userId)],
);

/**
 * Append-only audit trail. Used by the audit ticket. `actorUserId` is not a
 * foreign key on purpose: audit entries must survive the deletion of a user.
 */
export const auditLog = sqliteTable(
  'audit_log',
  {
    id: text('id').primaryKey(),
    at: integer('at').notNull(),
    actorUserId: text('actor_user_id'),
    action: text('action').notNull(),
    targetType: text('target_type'),
    targetId: text('target_id'),
    /** `success` or `failure`. */
    outcome: text('outcome').notNull(),
    /** JSON text; never contains secrets. */
    details: text('details'),
  },
  (table) => [
    index('audit_log_at_idx').on(table.at),
    index('audit_log_actor_user_id_idx').on(table.actorUserId),
  ],
);

/** Background job queue (see `JobQueue`). */
export const jobs = sqliteTable(
  'jobs',
  {
    id: text('id').primaryKey(),
    type: text('type').notNull(),
    /** JSON text. */
    payload: text('payload').notNull(),
    /** `pending`, `running`, `completed` or `failed`. */
    status: text('status').notNull(),
    attempts: integer('attempts').notNull().default(0),
    maxAttempts: integer('max_attempts').notNull(),
    /** Earliest time the job may be claimed. */
    runAt: integer('run_at').notNull(),
    lockedAt: integer('locked_at'),
    lastError: text('last_error'),
    createdAt: integer('created_at').notNull(),
    updatedAt: integer('updated_at').notNull(),
  },
  (table) => [index('jobs_status_run_at_idx').on(table.status, table.runAt)],
);
