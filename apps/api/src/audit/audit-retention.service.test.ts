import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { FakeClock } from '../auth/test-support.js';
import { SqliteAuditLogRepository } from '../db/repositories/sqlite.js';
import { type AuditLogRepository } from '../db/repositories/types.js';
import { type TempDb, createTempDb } from '../db/test-helpers.js';
import {
  CLEANUP_BATCH_SIZE,
  CLEANUP_INTERVAL_MS,
  AuditRetentionService,
} from './audit-retention.service.js';
import { AuditService } from './audit.service.js';

const DAY = 86_400_000;

let tmp: TempDb;
let repository: AuditLogRepository;
let clock: FakeClock;

beforeEach(() => {
  tmp = createTempDb();
  repository = new SqliteAuditLogRepository(tmp.handle);
  clock = new FakeClock();
});
afterEach(() => {
  vi.useRealTimers();
  tmp.cleanup();
});

function make(days: number, repo: AuditLogRepository = repository): AuditRetentionService {
  return new AuditRetentionService(
    repo,
    clock,
    { auditRetentionMs: days * DAY },
    new AuditService(repo, clock),
  );
}

async function seed(id: string, ageDays: number): Promise<void> {
  await repository.append({
    id,
    action: 'x.y',
    outcome: 'success',
    at: new Date(clock.now().getTime() - ageDays * DAY),
  });
}

describe('AuditRetentionService', () => {
  it('deletes old entries, keeps newer ones and audits the cleanup (default 365 days)', async () => {
    await seed('old', 366);
    await seed('edge', 364);
    await seed('new', 1);
    expect(await make(365).runOnce()).toBe(1);
    const entries = await repository.list();
    expect(entries.filter((e) => e.action === 'x.y').map((e) => e.id)).toEqual(['new', 'edge']);
    expect(entries.find((e) => e.action === 'audit.retention.cleanup')).toMatchObject({
      outcome: 'success',
      details: { deleted: 1 },
    });
  });

  it('respects a configured duration', async () => {
    await seed('a', 40);
    await seed('b', 20);
    expect(await make(30).runOnce()).toBe(1);
    expect((await repository.list()).some((e) => e.id === 'b')).toBe(true);
    expect((await repository.list()).some((e) => e.id === 'a')).toBe(false);
  });

  it('writes no entry when nothing was deleted', async () => {
    await seed('new', 1);
    expect(await make(365).runOnce()).toBe(0);
    expect(await repository.list()).toHaveLength(1);
  });

  it('deletes in batches', async () => {
    const spy = vi.spyOn(repository, 'deleteOlderThan');
    const total = CLEANUP_BATCH_SIZE * 2 + 5;
    for (let i = 0; i < total; i++) {
      await repository.append({
        id: `o${i}`,
        action: 'x.y',
        outcome: 'success',
        at: new Date(clock.now().getTime() - 400 * DAY),
      });
    }
    expect(await make(365).runOnce()).toBe(total);
    expect(spy).toHaveBeenCalledTimes(3);
    expect(await repository.list({ limit: 10 })).toHaveLength(1);
  });

  it('survives a failing cleanup', async () => {
    const failing: AuditLogRepository = {
      append: (entry) => repository.append(entry),
      list: (options) => repository.list(options),
      query: (query) => repository.query(query),
      deleteOlderThan: () => Promise.reject(new Error('locked')),
    };
    const service = make(365, failing);
    await expect(service.runOnce()).resolves.toBe(0);
    expect(await repository.list()).toEqual([
      expect.objectContaining({ action: 'audit.retention.cleanup', outcome: 'failure' }),
    ]);
  });

  it('runs at startup and daily, and stops its timer on shutdown', async () => {
    vi.useFakeTimers();
    const service = make(365);
    const run = vi.spyOn(service, 'runOnce');
    await service.onModuleInit();
    expect(run).toHaveBeenCalledTimes(1);
    await vi.advanceTimersByTimeAsync(CLEANUP_INTERVAL_MS);
    expect(run).toHaveBeenCalledTimes(2);
    service.onModuleDestroy();
    await vi.advanceTimersByTimeAsync(3 * CLEANUP_INTERVAL_MS);
    expect(run).toHaveBeenCalledTimes(2);
    expect(vi.getTimerCount()).toBe(0);
  });
});
