import { afterEach, beforeEach, describe, expect, it } from 'vitest';
import { createTempDb, type TempDb } from '../test-helpers.js';
import {
  SqliteAuditLogRepository,
  SqliteJobQueue,
  SqlitePluginRepository,
  SqliteSessionRepository,
  SqliteUserRepository,
} from './sqlite.js';
import type {
  AuditLogRepository,
  JobQueue,
  PluginRepository,
  PluginUpsert,
  SessionRepository,
  UserRepository,
} from './types.js';

/*
 * Contract tests against the repository interfaces. A PostgreSQL
 * implementation can run the same suites by changing the factory.
 */
interface Repos {
  users: UserRepository;
  sessions: SessionRepository;
  audit: AuditLogRepository;
  jobs: JobQueue;
  plugins: PluginRepository;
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
    plugins: new SqlitePluginRepository(tmp.handle),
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

  describe('query', () => {
    beforeEach(async () => {
      const rows: [string, string | null, string, number][] = [
        ['a1', 'u1', 'auth.login', 1],
        ['a2', 'u2', 'auth.logout', 2],
        ['a3', 'u1', 'docker.stop', 3],
        ['a4', null, 'auth.login', 4],
        ['a5', 'u1', 'auth_x.y', 5],
      ];
      for (const [id, actorUserId, action, t] of rows) {
        await repos.audit.append({ id, actorUserId, action, outcome: 'success', at: at(t) });
      }
    });

    const ids = (r: { items: { id: string }[] }) => r.items.map((i) => i.id);
    const q = { limit: 50, offset: 0 };

    it('returns everything newest first with the total', async () => {
      const r = await repos.audit.query(q);
      expect(ids(r)).toEqual(['a5', 'a4', 'a3', 'a2', 'a1']);
      expect(r.total).toBe(5);
    });

    it('paginates and keeps the total', async () => {
      const r = await repos.audit.query({ limit: 2, offset: 1 });
      expect(ids(r)).toEqual(['a4', 'a3']);
      expect(r.total).toBe(5);
      expect(ids(await repos.audit.query({ limit: 2, offset: 4 }))).toEqual(['a1']);
      expect((await repos.audit.query({ limit: 2, offset: 10 })).items).toEqual([]);
    });

    it('orders entries with the same timestamp by id, descending', async () => {
      await repos.audit.append({ id: 'b1', action: 'x', outcome: 'success', at: at(5) });
      expect(ids(await repos.audit.query({ limit: 3, offset: 0 }))).toEqual(['b1', 'a5', 'a4']);
    });

    it('filters by actor, action, prefix and time range', async () => {
      expect(ids(await repos.audit.query({ ...q, actorUserId: 'u1' }))).toEqual(['a5', 'a3', 'a1']);
      expect(ids(await repos.audit.query({ ...q, action: 'auth.login' }))).toEqual(['a4', 'a1']);
      // A prefix is literal: `_` is not a wildcard and `auth.` does not match `auth_x.y`.
      expect(ids(await repos.audit.query({ ...q, actionPrefix: 'auth.' }))).toEqual([
        'a4',
        'a2',
        'a1',
      ]);
      expect(ids(await repos.audit.query({ ...q, from: at(2), to: at(4) }))).toEqual([
        'a4',
        'a3',
        'a2',
      ]);
      const combined = await repos.audit.query({
        ...q,
        actorUserId: 'u1',
        actionPrefix: 'auth.',
        to: at(4),
      });
      expect(ids(combined)).toEqual(['a1']);
      expect(combined.total).toBe(1);
    });
  });

  describe('deleteOlderThan', () => {
    beforeEach(async () => {
      for (const t of [1, 2, 3]) {
        await repos.audit.append({ id: `a${t}`, action: 'x', outcome: 'success', at: at(t) });
      }
    });

    it('deletes only entries strictly older than the cutoff', async () => {
      expect(await repos.audit.deleteOlderThan(at(3))).toBe(2);
      expect((await repos.audit.list()).map((e) => e.id)).toEqual(['a3']);
      expect(await repos.audit.deleteOlderThan(at(3))).toBe(0);
    });

    it('deletes at most `limit` entries per call, oldest first', async () => {
      expect(await repos.audit.deleteOlderThan(at(10), 2)).toBe(2);
      expect((await repos.audit.list()).map((e) => e.id)).toEqual(['a3']);
    });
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

describe('PluginRepository', () => {
  const plugin = (over: Partial<PluginUpsert> = {}): PluginUpsert => ({
    id: 'docker',
    pluginId: 'docker',
    name: 'Docker',
    version: '0.1.0',
    state: 'pending-approval',
    manifest: { id: 'docker' },
    manifestHash: 'abc',
    requestedPermissions: ['resources.read'],
    approvedPermissions: null,
    errors: [],
    path: 'docker',
    missing: false,
    note: null,
    ...over,
  });

  it('inserts, finds and lists ordered by id', async () => {
    const created = await repos.plugins.upsert(plugin({ id: 'b', path: 'b' }), t0);
    await repos.plugins.upsert(plugin({ id: 'a', path: 'a' }), t0);
    expect(created).toMatchObject({
      id: 'b',
      state: 'pending-approval',
      manifest: { id: 'docker' },
      requestedPermissions: ['resources.read'],
      approvedPermissions: null,
      missing: false,
      discoveredAt: t0,
      updatedAt: t0,
    });
    expect(await repos.plugins.findById('b')).toEqual(created);
    expect(await repos.plugins.findById('zzz')).toBeUndefined();
    expect((await repos.plugins.list()).map((p) => p.id)).toEqual(['a', 'b']);
  });

  it('upsert replaces the row but keeps discoveredAt', async () => {
    await repos.plugins.upsert(plugin(), t0);
    const updated = await repos.plugins.upsert(
      plugin({ state: 'invalid', manifest: null, errors: ['broken'], missing: true }),
      at(1000),
    );
    expect(updated).toMatchObject({
      state: 'invalid',
      manifest: null,
      errors: ['broken'],
      missing: true,
      discoveredAt: t0,
      updatedAt: at(1000),
    });
    expect(await repos.plugins.list()).toHaveLength(1);
  });

  it('setState is a compare-and-set on the current state', async () => {
    await repos.plugins.upsert(plugin(), t0);
    expect(await repos.plugins.setState('docker', ['approved'], 'enabled', null, at(1))).toBe(
      undefined,
    );
    const denied = await repos.plugins.setState(
      'docker',
      ['pending-approval'],
      'disabled',
      'denied',
      at(2),
    );
    expect(denied).toMatchObject({ state: 'disabled', note: 'denied', updatedAt: at(2) });
    expect(await repos.plugins.setState('nope', ['disabled'], 'enabled', null)).toBeUndefined();
  });

  it('setApproval stores the approved permissions together with the state', async () => {
    await repos.plugins.upsert(plugin(), t0);
    const approved = await repos.plugins.setApproval(
      'docker',
      ['pending-approval'],
      'approved',
      ['resources.read'],
      null,
      at(5),
    );
    expect(approved).toMatchObject({ state: 'approved', approvedPermissions: ['resources.read'] });
    expect(
      await repos.plugins.setApproval('docker', ['pending-approval'], 'approved', [], null),
    ).toBeUndefined();
  });

  it('reset removes everything', async () => {
    await repos.plugins.upsert(plugin(), t0);
    await repos.plugins.reset();
    expect(await repos.plugins.list()).toEqual([]);
  });
});
