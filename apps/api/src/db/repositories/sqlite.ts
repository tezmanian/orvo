import {
  and,
  asc,
  count,
  desc,
  eq,
  gte,
  inArray,
  isNotNull,
  isNull,
  lt,
  lte,
  or,
  sql,
} from 'drizzle-orm';
import { z } from 'zod';
import { type DatabaseHandle, type OrmDatabase } from '../database.js';
import { auditLog, jobs, plugins, sessions, users } from '../schema.sqlite.js';
import {
  type AuditEntry,
  type AuditLogRepository,
  type AuditOutcome,
  type AuditQuery,
  JOB_DEFAULT_MAX_ATTEMPTS,
  type Job,
  type JobQueue,
  type JobStatus,
  type NewAuditEntry,
  type NewJob,
  type NewSession,
  type NewUser,
  type PluginRecord,
  type PluginRepository,
  type PluginState,
  type PluginUpsert,
  type Session,
  type SessionRepository,
  type User,
  type UserRepository,
  jobBackoffMs,
} from './types.js';

const jsonObject = z.record(z.string(), z.unknown());

function parseJson(text: string | null): Record<string, unknown> | null {
  if (text === null) {
    return null;
  }
  return jsonObject.parse(JSON.parse(text));
}

function toUser(row: typeof users.$inferSelect): User {
  return {
    id: row.id,
    username: row.username,
    passwordHash: row.passwordHash,
    role: row.role,
    disabled: row.disabled !== 0,
    totpSecretEnc: row.totpSecretEnc,
    totpEnabled: row.totpEnabled !== 0,
    totpLastStep: row.totpLastStep,
    createdAt: new Date(row.createdAt),
    updatedAt: new Date(row.updatedAt),
  };
}

function toSession(row: typeof sessions.$inferSelect): Session {
  return {
    id: row.id,
    userId: row.userId,
    tokenHash: row.tokenHash,
    createdAt: new Date(row.createdAt),
    expiresAt: new Date(row.expiresAt),
    lastSeenAt: new Date(row.lastSeenAt),
    ip: row.ip,
    userAgent: row.userAgent,
  };
}

function toAudit(row: typeof auditLog.$inferSelect): AuditEntry {
  return {
    id: row.id,
    at: new Date(row.at),
    actorUserId: row.actorUserId,
    action: row.action,
    targetType: row.targetType,
    targetId: row.targetId,
    outcome: row.outcome as AuditOutcome,
    details: parseJson(row.details),
  };
}

function toJob(row: typeof jobs.$inferSelect): Job {
  return {
    id: row.id,
    type: row.type,
    payload: parseJson(row.payload) ?? {},
    status: row.status as JobStatus,
    attempts: row.attempts,
    maxAttempts: row.maxAttempts,
    runAt: new Date(row.runAt),
    lockedAt: row.lockedAt === null ? null : new Date(row.lockedAt),
    lastError: row.lastError,
    createdAt: new Date(row.createdAt),
    updatedAt: new Date(row.updatedAt),
  };
}

/*
 * The Drizzle SQLite driver is synchronous; the repositories wrap results in
 * promises to match the portable interfaces. Multi-statement operations use
 * `orm.transaction` (never a raw BEGIN).
 */

export class SqliteUserRepository implements UserRepository {
  private readonly orm: OrmDatabase;

  constructor(handle: DatabaseHandle) {
    this.orm = handle.orm;
  }

  async create(user: NewUser, now = new Date()): Promise<User> {
    const ms = now.getTime();
    const row = this.orm
      .insert(users)
      .values({ ...user, disabled: 0, createdAt: ms, updatedAt: ms })
      .returning()
      .get();
    return toUser(row);
  }

  async findById(id: string): Promise<User | undefined> {
    const row = this.orm.select().from(users).where(eq(users.id, id)).get();
    return row && toUser(row);
  }

  async findByUsername(username: string): Promise<User | undefined> {
    const row = this.orm.select().from(users).where(eq(users.username, username)).get();
    return row && toUser(row);
  }

  async count(): Promise<number> {
    return this.orm.$count(users);
  }

  async createIfEmpty(user: NewUser, now = new Date()): Promise<User | undefined> {
    const ms = now.getTime();
    const row = this.orm.transaction((tx) => {
      if (tx.select({ id: users.id }).from(users).limit(1).get() !== undefined) {
        return undefined;
      }
      return tx
        .insert(users)
        .values({ ...user, disabled: 0, createdAt: ms, updatedAt: ms })
        .returning()
        .get();
    });
    return row && toUser(row);
  }

  async setPendingTotpSecret(id: string, secretEnc: string, now = new Date()): Promise<boolean> {
    const rows = this.orm
      .update(users)
      .set({ totpSecretEnc: secretEnc, updatedAt: now.getTime() })
      .where(and(eq(users.id, id), eq(users.totpEnabled, 0)))
      .returning({ id: users.id })
      .all();
    return rows.length > 0;
  }

  async enableTotp(id: string, step: number, now = new Date()): Promise<boolean> {
    const rows = this.orm
      .update(users)
      .set({ totpEnabled: 1, totpLastStep: step, updatedAt: now.getTime() })
      .where(and(eq(users.id, id), eq(users.totpEnabled, 0), isNotNull(users.totpSecretEnc)))
      .returning({ id: users.id })
      .all();
    return rows.length > 0;
  }

  async consumeTotpStep(id: string, step: number, now = new Date()): Promise<boolean> {
    const rows = this.orm
      .update(users)
      .set({ totpLastStep: step, updatedAt: now.getTime() })
      .where(
        and(
          eq(users.id, id),
          eq(users.totpEnabled, 1),
          or(isNull(users.totpLastStep), lt(users.totpLastStep, step)),
        ),
      )
      .returning({ id: users.id })
      .all();
    return rows.length > 0;
  }

  async setDisabled(id: string, disabled: boolean, now = new Date()): Promise<boolean> {
    const rows = this.orm
      .update(users)
      .set({ disabled: disabled ? 1 : 0, updatedAt: now.getTime() })
      .where(eq(users.id, id))
      .returning({ id: users.id })
      .all();
    return rows.length > 0;
  }

  async delete(id: string): Promise<boolean> {
    const rows = this.orm.delete(users).where(eq(users.id, id)).returning({ id: users.id }).all();
    return rows.length > 0;
  }
}

export class SqliteSessionRepository implements SessionRepository {
  private readonly orm: OrmDatabase;

  constructor(handle: DatabaseHandle) {
    this.orm = handle.orm;
  }

  async create(session: NewSession, now = new Date()): Promise<Session> {
    const row = this.orm
      .insert(sessions)
      .values({
        id: session.id,
        userId: session.userId,
        tokenHash: session.tokenHash,
        createdAt: now.getTime(),
        expiresAt: session.expiresAt.getTime(),
        lastSeenAt: now.getTime(),
        ip: session.ip ?? null,
        userAgent: session.userAgent ?? null,
      })
      .returning()
      .get();
    return toSession(row);
  }

  async findByTokenHash(tokenHash: string): Promise<Session | undefined> {
    const row = this.orm.select().from(sessions).where(eq(sessions.tokenHash, tokenHash)).get();
    return row && toSession(row);
  }

  async touch(id: string, now: Date): Promise<void> {
    this.orm.update(sessions).set({ lastSeenAt: now.getTime() }).where(eq(sessions.id, id)).run();
    return;
  }

  async delete(id: string): Promise<boolean> {
    const rows = this.orm
      .delete(sessions)
      .where(eq(sessions.id, id))
      .returning({ id: sessions.id })
      .all();
    return rows.length > 0;
  }

  async deleteByUserId(userId: string): Promise<number> {
    const rows = this.orm
      .delete(sessions)
      .where(eq(sessions.userId, userId))
      .returning({ id: sessions.id })
      .all();
    return rows.length;
  }

  async deleteExpired(now: Date): Promise<number> {
    const rows = this.orm
      .delete(sessions)
      .where(lte(sessions.expiresAt, now.getTime()))
      .returning({ id: sessions.id })
      .all();
    return rows.length;
  }
}

export class SqliteAuditLogRepository implements AuditLogRepository {
  private readonly orm: OrmDatabase;

  constructor(handle: DatabaseHandle) {
    this.orm = handle.orm;
  }

  async append(entry: NewAuditEntry): Promise<AuditEntry> {
    const row = this.orm
      .insert(auditLog)
      .values({
        id: entry.id,
        at: (entry.at ?? new Date()).getTime(),
        actorUserId: entry.actorUserId ?? null,
        action: entry.action,
        targetType: entry.targetType ?? null,
        targetId: entry.targetId ?? null,
        outcome: entry.outcome,
        details: entry.details ? JSON.stringify(entry.details) : null,
      })
      .returning()
      .get();
    return toAudit(row);
  }

  async list(options: { limit?: number } = {}): Promise<AuditEntry[]> {
    const rows = this.orm
      .select()
      .from(auditLog)
      .orderBy(desc(auditLog.at), desc(auditLog.id))
      .limit(options.limit ?? 100)
      .all();
    return rows.map(toAudit);
  }

  async query(query: AuditQuery): Promise<{ items: AuditEntry[]; total: number }> {
    const conditions = [];
    if (query.actorUserId !== undefined) {
      conditions.push(eq(auditLog.actorUserId, query.actorUserId));
    }
    if (query.action !== undefined) {
      conditions.push(eq(auditLog.action, query.action));
    }
    if (query.actionPrefix !== undefined) {
      // substr() instead of LIKE: no wildcard escaping needed.
      conditions.push(
        sql`substr(${auditLog.action}, 1, ${query.actionPrefix.length}) = ${query.actionPrefix}`,
      );
    }
    if (query.from !== undefined) {
      conditions.push(gte(auditLog.at, query.from.getTime()));
    }
    if (query.to !== undefined) {
      conditions.push(lte(auditLog.at, query.to.getTime()));
    }
    const where = conditions.length > 0 ? and(...conditions) : undefined;
    const rows = this.orm
      .select()
      .from(auditLog)
      .where(where)
      .orderBy(desc(auditLog.at), desc(auditLog.id))
      .limit(query.limit)
      .offset(query.offset)
      .all();
    const total = this.orm.select({ value: count() }).from(auditLog).where(where).get();
    return { items: rows.map(toAudit), total: total?.value ?? 0 };
  }

  async deleteOlderThan(cutoff: Date, limit = 1000): Promise<number> {
    const batch = this.orm
      .select({ id: auditLog.id })
      .from(auditLog)
      .where(lt(auditLog.at, cutoff.getTime()))
      .orderBy(asc(auditLog.at))
      .limit(limit);
    const rows = this.orm
      .delete(auditLog)
      .where(inArray(auditLog.id, batch))
      .returning({ id: auditLog.id })
      .all();
    return rows.length;
  }
}

export class SqliteJobQueue implements JobQueue {
  private readonly orm: OrmDatabase;

  constructor(handle: DatabaseHandle) {
    this.orm = handle.orm;
  }

  async enqueue(job: NewJob, now = new Date()): Promise<Job> {
    const row = this.orm
      .insert(jobs)
      .values({
        id: job.id,
        type: job.type,
        payload: JSON.stringify(job.payload ?? {}),
        status: 'pending',
        attempts: 0,
        maxAttempts: job.maxAttempts ?? JOB_DEFAULT_MAX_ATTEMPTS,
        runAt: (job.runAt ?? now).getTime(),
        createdAt: now.getTime(),
        updatedAt: now.getTime(),
      })
      .returning()
      .get();
    return toJob(row);
  }

  async claimNext(now = new Date()): Promise<Job | undefined> {
    const ms = now.getTime();
    const claimed = this.orm.transaction((tx) => {
      const next = tx
        .select()
        .from(jobs)
        .where(and(eq(jobs.status, 'pending'), lte(jobs.runAt, ms)))
        .orderBy(asc(jobs.runAt), asc(jobs.createdAt), asc(jobs.id))
        .limit(1)
        .get();
      if (!next) {
        return undefined;
      }
      return tx
        .update(jobs)
        .set({ status: 'running', attempts: next.attempts + 1, lockedAt: ms, updatedAt: ms })
        .where(and(eq(jobs.id, next.id), eq(jobs.status, 'pending')))
        .returning()
        .get();
    });
    return claimed && toJob(claimed);
  }

  async complete(id: string, now = new Date()): Promise<void> {
    this.orm
      .update(jobs)
      .set({ status: 'completed', lockedAt: null, updatedAt: now.getTime() })
      .where(and(eq(jobs.id, id), eq(jobs.status, 'running')))
      .run();
    return;
  }

  async fail(id: string, error: string, now = new Date()): Promise<Job | undefined> {
    const ms = now.getTime();
    const updated = this.orm.transaction((tx) => {
      const current = tx
        .select()
        .from(jobs)
        .where(and(eq(jobs.id, id), eq(jobs.status, 'running')))
        .get();
      if (!current) {
        return undefined;
      }
      const exhausted = current.attempts >= current.maxAttempts;
      return tx
        .update(jobs)
        .set({
          status: exhausted ? 'failed' : 'pending',
          runAt: exhausted ? current.runAt : ms + jobBackoffMs(current.attempts),
          lockedAt: null,
          lastError: error,
          updatedAt: ms,
        })
        .where(eq(jobs.id, id))
        .returning()
        .get();
    });
    return updated && toJob(updated);
  }

  async get(id: string): Promise<Job | undefined> {
    const row = this.orm.select().from(jobs).where(eq(jobs.id, id)).get();
    return row && toJob(row);
  }
}

const stringArray = z.array(z.string());

function toPlugin(row: typeof plugins.$inferSelect): PluginRecord {
  return {
    id: row.id,
    pluginId: row.pluginId,
    name: row.name,
    version: row.version,
    state: row.state as PluginState,
    manifest: parseJson(row.manifest),
    manifestHash: row.manifestHash,
    requestedPermissions: stringArray.parse(JSON.parse(row.requestedPermissions)),
    approvedPermissions:
      row.approvedPermissions === null
        ? null
        : stringArray.parse(JSON.parse(row.approvedPermissions)),
    errors: stringArray.parse(JSON.parse(row.errors)),
    path: row.path,
    missing: row.missing !== 0,
    note: row.note,
    discoveredAt: new Date(row.discoveredAt),
    updatedAt: new Date(row.updatedAt),
  };
}

export class SqlitePluginRepository implements PluginRepository {
  private readonly orm: OrmDatabase;

  constructor(handle: DatabaseHandle) {
    this.orm = handle.orm;
  }

  async upsert(plugin: PluginUpsert, now = new Date()): Promise<PluginRecord> {
    const values = {
      pluginId: plugin.pluginId,
      name: plugin.name,
      version: plugin.version,
      state: plugin.state,
      manifest: plugin.manifest === null ? null : JSON.stringify(plugin.manifest),
      manifestHash: plugin.manifestHash,
      requestedPermissions: JSON.stringify(plugin.requestedPermissions),
      approvedPermissions:
        plugin.approvedPermissions === null ? null : JSON.stringify(plugin.approvedPermissions),
      errors: JSON.stringify(plugin.errors),
      path: plugin.path,
      missing: plugin.missing ? 1 : 0,
      note: plugin.note,
      updatedAt: now.getTime(),
    };
    const row = this.orm
      .insert(plugins)
      .values({ id: plugin.id, discoveredAt: now.getTime(), ...values })
      .onConflictDoUpdate({ target: plugins.id, set: values })
      .returning()
      .get();
    return toPlugin(row);
  }

  async findById(id: string): Promise<PluginRecord | undefined> {
    const row = this.orm.select().from(plugins).where(eq(plugins.id, id)).get();
    return row && toPlugin(row);
  }

  async list(): Promise<PluginRecord[]> {
    return this.orm.select().from(plugins).orderBy(asc(plugins.id)).all().map(toPlugin);
  }

  async setState(
    id: string,
    from: readonly PluginState[],
    to: PluginState,
    note: string | null,
    now = new Date(),
  ): Promise<PluginRecord | undefined> {
    const row = this.orm
      .update(plugins)
      .set({ state: to, note, updatedAt: now.getTime() })
      .where(and(eq(plugins.id, id), inArray(plugins.state, [...from])))
      .returning()
      .get();
    return row && toPlugin(row);
  }

  async setApproval(
    id: string,
    from: readonly PluginState[],
    to: PluginState,
    approvedPermissions: string[] | null,
    note: string | null,
    now = new Date(),
  ): Promise<PluginRecord | undefined> {
    const row = this.orm
      .update(plugins)
      .set({
        state: to,
        approvedPermissions:
          approvedPermissions === null ? null : JSON.stringify(approvedPermissions),
        note,
        updatedAt: now.getTime(),
      })
      .where(and(eq(plugins.id, id), inArray(plugins.state, [...from])))
      .returning()
      .get();
    return row && toPlugin(row);
  }

  async reset(): Promise<void> {
    this.orm.delete(plugins).run();
  }
}
