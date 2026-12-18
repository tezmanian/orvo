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

/**
 * Plugin catalog (ADR 0003). One row per directory below the plugin base
 * directory; `id` is the directory name (unique even if two manifests claim
 * the same plugin id). `path` is relative to the base directory.
 */
export const plugins = sqliteTable('plugins', {
  id: text('id').primaryKey(),
  /** Plugin id from the manifest; null if the manifest could not be read. */
  pluginId: text('plugin_id'),
  name: text('name'),
  version: text('version'),
  /** `discovered`, `invalid`, `pending-approval`, `approved`, `enabled` or `disabled`. */
  state: text('state').notNull(),
  /** Validated manifest as JSON text; null for invalid plugins. */
  manifest: text('manifest'),
  /** SHA-256 of the manifest file bytes; null if the file could not be read. */
  manifestHash: text('manifest_hash'),
  /** JSON array of permissions the manifest asks for. */
  requestedPermissions: text('requested_permissions').notNull(),
  /** JSON array of permissions the admin approved; null while never approved. */
  approvedPermissions: text('approved_permissions'),
  /** JSON array of human-readable validation errors. */
  errors: text('errors').notNull(),
  /** Relative path of the plugin directory (never absolute). */
  path: text('path').notNull(),
  /** 1 = the directory disappeared from the base directory. */
  missing: integer('missing').notNull().default(0),
  /** Short system or admin note, e.g. why a plugin was disabled. */
  note: text('note'),
  discoveredAt: integer('discovered_at').notNull(),
  updatedAt: integer('updated_at').notNull(),
});
