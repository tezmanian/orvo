import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { Logger } from '@nestjs/common';
import { type AppConfig } from '../config/config.js';
import { SqliteUserRepository } from '../db/repositories/sqlite.js';
import { createTempDb, type TempDb } from '../db/test-helpers.js';
import { BootstrapService } from './bootstrap.service.js';
import { FakeClock } from './test-support.js';

let tmp: TempDb;
let users: SqliteUserRepository;
let clock: FakeClock;
let logged: string[];
const config = { setupTokenTtlMs: 60 * 60_000 } as AppConfig;

beforeEach(() => {
  tmp = createTempDb();
  users = new SqliteUserRepository(tmp.handle);
  clock = new FakeClock();
  logged = [];
  vi.spyOn(Logger.prototype, 'warn').mockImplementation((message: unknown) => {
    logged.push(String(message));
  });
});
afterEach(() => {
  vi.restoreAllMocks();
  tmp.cleanup();
});

const tokenFrom = (line: string | undefined): string => line?.split(': ').at(-1) ?? '';

describe('BootstrapService', () => {
  it('prints exactly one token when no user exists, and the token works once', async () => {
    const service = new BootstrapService(users, config, clock);
    expect(await service.issueIfNeeded()).toBe(true);
    expect(logged).toHaveLength(1);
    const token = tokenFrom(logged[0]);
    expect(token.length).toBeGreaterThanOrEqual(40);

    expect(service.consume('wrong-token')).toBe(false);
    expect(service.consume(token)).toBe(true);
    expect(service.consume(token)).toBe(false);
  });

  it('does not issue a token once a user exists', async () => {
    await users.create({ id: 'u1', username: 'admin', passwordHash: 'x', role: 'admin' });
    const service = new BootstrapService(users, config, clock);
    expect(await service.issueIfNeeded()).toBe(false);
    expect(logged).toHaveLength(0);
    expect(service.consume('anything')).toBe(false);
  });

  it('expires the token and issues a new one on the next start', async () => {
    const service = new BootstrapService(users, config, clock);
    await service.issueIfNeeded();
    const old = tokenFrom(logged[0]);
    clock.advance(60 * 60_000);
    expect(service.consume(old)).toBe(false);

    const restarted = new BootstrapService(users, config, clock);
    await restarted.issueIfNeeded();
    const fresh = tokenFrom(logged[1]);
    expect(fresh).not.toBe(old);
    expect(restarted.consume(old)).toBe(false);
    expect(restarted.consume(fresh)).toBe(true);
  });

  it('can be invalidated', async () => {
    const service = new BootstrapService(users, config, clock);
    await service.issueIfNeeded();
    const token = tokenFrom(logged[0]);
    service.invalidate();
    expect(service.consume(token)).toBe(false);
  });
});
