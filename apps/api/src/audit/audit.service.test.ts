import { afterEach, beforeEach, describe, expect, it } from 'vitest';
import { FakeClock } from '../auth/test-support.js';
import { SqliteAuditLogRepository } from '../db/repositories/sqlite.js';
import { type AuditLogRepository } from '../db/repositories/types.js';
import { type TempDb, createTempDb } from '../db/test-helpers.js';
import { AuditService } from './audit.service.js';
import { REDACTED } from './redact.js';

let tmp: TempDb;
let repository: AuditLogRepository;
let clock: FakeClock;
let service: AuditService;

beforeEach(() => {
  tmp = createTempDb();
  repository = new SqliteAuditLogRepository(tmp.handle);
  clock = new FakeClock();
  service = new AuditService(repository, clock);
});
afterEach(() => tmp.cleanup());

describe('AuditService.record', () => {
  it('writes an entry for a success', async () => {
    await service.record({
      actor: 'u1',
      action: 'docker.container_stop',
      target: { type: 'container', id: 'abc' },
      result: 'success',
      details: { note: 'x' },
    });
    const [entry] = await repository.list();
    expect(entry).toMatchObject({
      actorUserId: 'u1',
      action: 'docker.container_stop',
      targetType: 'container',
      targetId: 'abc',
      outcome: 'success',
      details: { note: 'x' },
      at: clock.now(),
    });
  });

  it('writes an entry for a failure without actor and target', async () => {
    await service.record({ action: 'access.denied', result: 'failure' });
    const [entry] = await repository.list();
    expect(entry).toMatchObject({
      actorUserId: null,
      targetType: null,
      targetId: null,
      outcome: 'failure',
      details: null,
    });
  });

  it('redacts secrets in details before storing them', async () => {
    await service.record({
      actor: 'u1',
      action: 'user.create',
      result: 'success',
      details: { username: 'bob', password: 'hunter2', nested: { apiKey: 'k-123' } },
    });
    const [entry] = await repository.list();
    expect(entry?.details).toEqual({
      username: 'bob',
      password: REDACTED,
      nested: { apiKey: REDACTED },
    });
    expect(JSON.stringify(await repository.list())).not.toMatch(/hunter2|k-123/);
  });

  it.each([
    ['empty action', { action: '' }],
    ['upper case action', { action: 'Auth.Login' }],
    ['action with spaces', { action: 'auth login' }],
    ['too long action', { action: `a${'b'.repeat(120)}` }],
    ['unknown result', { result: 'maybe' }],
    ['empty target type', { target: { type: '' } }],
    ['too long target id', { target: { type: 't', id: 'x'.repeat(300) } }],
  ])('rejects invalid input: %s', async (_name, override) => {
    const input = { action: 'ok.action', result: 'success', ...override };
    await expect(service.record(input as never)).rejects.toThrow();
    expect(await repository.list()).toEqual([]);
  });

  it('passes write errors on and counts them', async () => {
    const failing: AuditLogRepository = {
      list: (options) => repository.list(options),
      query: (query) => repository.query(query),
      deleteOlderThan: (cutoff) => repository.deleteOlderThan(cutoff),
      append: () => Promise.reject(new Error('disk full')),
    };
    const broken = new AuditService(failing, clock);
    expect(broken.writeFailures).toBe(0);
    await expect(broken.record({ action: 'a.b', result: 'success' })).rejects.toThrow('disk full');
    expect(broken.writeFailures).toBe(1);
  });
});
