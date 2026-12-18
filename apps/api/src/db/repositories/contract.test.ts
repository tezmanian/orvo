import { afterEach, beforeEach, describe, expect, it } from 'vitest';
import { createTempDb, type TempDb } from '../test-helpers.js';
import {
  SqliteAuditLogRepository,
  SqliteJobQueue,
  SqliteSessionRepository,
  SqliteUserRepository,
} from './sqlite.js';
import type { AuditLogRepository, JobQueue, SessionRepository, UserRepository } from './types.js';

/*
 * Contract tests against the repository interfaces. A PostgreSQL
 * implementation can run the same suites by changing the factory.
 */
interface Repos {
  users: UserRepository;
  sessions: SessionRepository;
  audit: AuditLogRepository;
  jobs: JobQueue;
}

let tmp: TempDb;
let repos: Repos;

beforeEach(() => {
  tmp = createTempDb();
  repos = {
    users: new SqliteUserRepository(tmp.handle),
    sessions: new SqliteSessionRepository(tmp.handle),
    audit: new SqliteAuditLogRepository(tmp.handle),
    jobs: new SqliteJobQueue(tmp.handle),
  };
});
afterEach(() => tmp.cleanup());

const t0 = new Date('2026-01-01T00:00:00.000Z');
const at = (ms: number): Date => new Date(t0.getTime() + ms);

const newUser = (id = 'u1', username = 'alice') => ({
  id,
  username,
  passwordHash: 'hash',
  role: 'admin',
});

describe('UserRepository', () => {
  it('creates and finds users', async () => {
    const created = await repos.users.create(newUser(), t0);
    expect(created).toMatchObject({
      username: 'alice',
      disabled: false,
      createdAt: t0,
      updatedAt: t0,
    });
    expect(await repos.users.findById('u1')).toEqual(created);
    expect(await repos.users.findByUsername('alice')).toEqual(created);
    expect(await repos.users.findByUsername('bob')).toBeUndefined();
    expect(await repos.users.count()).toBe(1);
  });

  it('rejects duplicate usernames', async () => {
    await repos.users.create(newUser());
    await expect(repos.users.create(newUser('u2'))).rejects.toThrow();
  });

  it('creates the first user only while the table is empty', async () => {
    const first = await repos.users.createIfEmpty(newUser('u1', 'alice'), t0);
    expect(first).toMatchObject({ username: 'alice', totpEnabled: false, totpSecretEnc: null });
    expect(await repos.users.createIfEmpty(newUser('u2', 'bob'), t0)).toBeUndefined();
    expect(await repos.users.count()).toBe(1);
  });

  it('handles the TOTP lifecycle: pending secret, enable, replay protection', async () => {
    await repos.users.create(newUser(), t0);
    // Not enabled without a pending secret; replay protection needs an enabled TOTP.
    expect(await repos.users.enableTotp('u1', 5, t0)).toBe(false);
    expect(await repos.users.consumeTotpStep('u1', 5, t0)).toBe(false);

    expect(await repos.users.setPendingTotpSecret('u1', 'enc1', t0)).toBe(true);
    expect(await repos.users.setPendingTotpSecret('u1', 'enc2', at(1))).toBe(true);
    expect(await repos.users.setPendingTotpSecret('ghost', 'x', t0)).toBe(false);
    expect(await repos.users.findById('u1')).toMatchObject({
      totpSecretEnc: 'enc2',
      totpEnabled: false,
      totpLastStep: null,
    });

    expect(await repos.users.enableTotp('u1', 10, at(2))).toBe(true);
    expect(await repos.users.enableTotp('u1', 11, at(3))).toBe(false);
    // A secret cannot be replaced once TOTP is enabled.
    expect(await repos.users.setPendingTotpSecret('u1', 'enc3', at(4))).toBe(false);
    expect(await repos.users.findById('u1')).toMatchObject({
      totpSecretEnc: 'enc2',
      totpEnabled: true,
      totpLastStep: 10,
    });

    expect(await repos.users.consumeTotpStep('u1', 10, at(5))).toBe(false);
    expect(await repos.users.consumeTotpStep('u1', 9, at(5))).toBe(false);
    expect(await repos.users.consumeTotpStep('u1', 11, at(5))).toBe(true);
    expect(await repos.users.consumeTotpStep('u1', 11, at(6))).toBe(false);
    expect((await repos.users.findById('u1'))?.totpLastStep).toBe(11);
  });

  it('disables users', async () => {
    await repos.users.create(newUser(), t0);
    expect(await repos.users.setDisabled('u1', true, at(1000))).toBe(true);
    expect(await repos.users.findById('u1')).toMatchObject({ disabled: true, updatedAt: at(1000) });
    expect(await repos.users.setDisabled('nope', true)).toBe(false);
  });
});

describe('SessionRepository', () => {
  beforeEach(async () => {
    await repos.users.create(newUser());
  });

  it('creates, finds, touches and deletes sessions', async () => {
    const s = await repos.sessions.create(
      { id: 's1', userId: 'u1', tokenHash: 'th', expiresAt: at(10_000), ip: '127.0.0.1' },
      t0,
    );
    expect(s).toMatchObject({
      createdAt: t0,
      lastSeenAt: t0,
      expiresAt: at(10_000),
      ip: '127.0.0.1',
      userAgent: null,
    });
    expect(await repos.sessions.findByTokenHash('th')).toEqual(s);
    await repos.sessions.touch('s1', at(500));
    expect((await repos.sessions.findByTokenHash('th'))?.lastSeenAt).toEqual(at(500));
    expect(await repos.sessions.delete('s1')).toBe(true);
    expect(await repos.sessions.findByTokenHash('th')).toBeUndefined();
  });

  it('rejects duplicate token hashes and unknown users', async () => {
    await repos.sessions.create({ id: 's1', userId: 'u1', tokenHash: 'th', expiresAt: at(1) });
    await expect(
      repos.sessions.create({ id: 's2', userId: 'u1', tokenHash: 'th', expiresAt: at(1) }),
    ).rejects.toThrow();
    await expect(
      repos.sessions.create({ id: 's3', userId: 'ghost', tokenHash: 'x', expiresAt: at(1) }),
    ).rejects.toThrow();
  });

  it('deletes expired sessions and sessions of a user', async () => {
    await repos.sessions.create({ id: 's1', userId: 'u1', tokenHash: 'a', expiresAt: at(100) }, t0);
    await repos.sessions.create({ id: 's2', userId: 'u1', tokenHash: 'b', expiresAt: at(900) }, t0);
    expect(await repos.sessions.deleteExpired(at(100))).toBe(1);
    expect(await repos.sessions.findByTokenHash('a')).toBeUndefined();
    expect(await repos.sessions.deleteByUserId('u1')).toBe(1);
  });

  it('removes sessions when the user is deleted (cascade)', async () => {
    await repos.sessions.create({ id: 's1', userId: 'u1', tokenHash: 'a', expiresAt: at(100) });
    expect(await repos.users.delete('u1')).toBe(true);
    expect(await repos.sessions.findByTokenHash('a')).toBeUndefined();
  });
});

describe('AuditLogRepository', () => {
  it('appends entries and lists them newest first', async () => {
    await repos.audit.append({ id: 'a1', action: 'login', outcome: 'success', at: at(1) });
    const e = await repos.audit.append({
      id: 'a2',
      actorUserId: 'u1',
      action: 'user.delete',
      targetType: 'user',
      targetId: 'u2',
      outcome: 'failure',
      details: { reason: 'x', n: 1 },
      at: at(2),
    });
    expect(e).toMatchObject({ at: at(2), details: { reason: 'x', n: 1 }, outcome: 'failure' });
    const list = await repos.audit.list();
    expect(list.map((x) => x.id)).toEqual(['a2', 'a1']);
    expect(list[1]?.details).toBeNull();
    expect(await repos.audit.list({ limit: 1 })).toHaveLength(1);
  });

  it('survives deletion of the actor', async () => {
    await repos.users.create(newUser());
    await repos.audit.append({ id: 'a1', actorUserId: 'u1', action: 'x', outcome: 'success' });
    await repos.users.delete('u1');
    expect(await repos.audit.list()).toHaveLength(1);
  });
});

describe('JobQueue', () => {
  it('claims due jobs in order and only once', async () => {
    await repos.jobs.enqueue({ id: 'j2', type: 't', runAt: at(50) }, t0);
    await repos.jobs.enqueue({ id: 'j1', type: 't', payload: { a: 1 }, runAt: at(10) }, t0);
    expect(await repos.jobs.claimNext(t0)).toBeUndefined();
    const first = await repos.jobs.claimNext(at(100));
    expect(first).toMatchObject({
      id: 'j1',
      status: 'running',
      attempts: 1,
      payload: { a: 1 },
      lockedAt: at(100),
    });
    expect((await repos.jobs.claimNext(at(100)))?.id).toBe('j2');
    expect(await repos.jobs.claimNext(at(100))).toBeUndefined();
  });

  it('completes jobs', async () => {
    await repos.jobs.enqueue({ id: 'j1', type: 't' }, t0);
    await repos.jobs.claimNext(t0);
    await repos.jobs.complete('j1', at(5));
    expect(await repos.jobs.get('j1')).toMatchObject({ status: 'completed', lockedAt: null });
    expect(await repos.jobs.claimNext(at(1_000_000))).toBeUndefined();
  });

  it('retries with exponential backoff and fails after maxAttempts', async () => {
    await repos.jobs.enqueue({ id: 'j1', type: 't', maxAttempts: 3 }, t0);

    await repos.jobs.claimNext(t0);
    const r1 = await repos.jobs.fail('j1', 'boom', t0);
    expect(r1).toMatchObject({
      status: 'pending',
      attempts: 1,
      lastError: 'boom',
      runAt: at(5_000),
    });
    expect(await repos.jobs.claimNext(at(4_999))).toBeUndefined();

    await repos.jobs.claimNext(at(5_000));
    const r2 = await repos.jobs.fail('j1', 'boom2', at(5_000));
    expect(r2).toMatchObject({ status: 'pending', attempts: 2, runAt: at(15_000) });

    await repos.jobs.claimNext(at(15_000));
    const r3 = await repos.jobs.fail('j1', 'boom3', at(15_000));
    expect(r3).toMatchObject({ status: 'failed', attempts: 3, lastError: 'boom3' });
    expect(await repos.jobs.claimNext(at(10_000_000))).toBeUndefined();
  });

  it('ignores fail for jobs that are not running', async () => {
    await repos.jobs.enqueue({ id: 'j1', type: 't' }, t0);
    expect(await repos.jobs.fail('j1', 'x')).toBeUndefined();
  });
});
