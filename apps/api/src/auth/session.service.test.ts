import { afterEach, beforeEach, describe, expect, it } from 'vitest';
import { type AppConfig } from '../config/config.js';
import { SqliteSessionRepository, SqliteUserRepository } from '../db/repositories/sqlite.js';
import { createTempDb, type TempDb } from '../db/test-helpers.js';
import { SessionService } from './session.service.js';
import { FakeClock } from './test-support.js';
import { hashToken } from './token.js';

let tmp: TempDb;
let users: SqliteUserRepository;
let sessions: SqliteSessionRepository;
let clock: FakeClock;
let service: SessionService;
const MIN = 60_000;
const config = { sessionIdleMs: 30 * MIN, sessionMaxMs: 12 * 60 * MIN } as AppConfig;

beforeEach(async () => {
  tmp = createTempDb();
  users = new SqliteUserRepository(tmp.handle);
  sessions = new SqliteSessionRepository(tmp.handle);
  clock = new FakeClock();
  service = new SessionService(sessions, users, config, clock);
  await users.create({ id: 'u1', username: 'alice', passwordHash: 'x', role: 'viewer' });
});
afterEach(() => tmp.cleanup());

describe('SessionService', () => {
  it('stores only the token hash and resolves the session', async () => {
    const { token, session } = await service.create('u1', { ip: '127.0.0.1' });
    expect(session.tokenHash).toBe(hashToken(token));
    expect(session.tokenHash).not.toBe(token);
    const resolved = await service.resolve(token);
    expect(resolved?.user.username).toBe('alice');
    expect(await service.resolve('unknown')).toBeUndefined();
    expect(await service.resolve(undefined)).toBeUndefined();
  });

  it('issues a different token for every login', async () => {
    const a = await service.create('u1', {});
    const b = await service.create('u1', {});
    expect(a.token).not.toBe(b.token);
  });

  it('expires after the idle timeout, but activity keeps it alive', async () => {
    const { token } = await service.create('u1', {});
    clock.advance(29 * MIN);
    expect(await service.resolve(token)).toBeDefined();
    clock.advance(29 * MIN);
    expect(await service.resolve(token)).toBeDefined();
    clock.advance(30 * MIN);
    expect(await service.resolve(token)).toBeUndefined();
    // The expired session is gone from the database.
    expect(await sessions.findByTokenHash(hashToken(token))).toBeUndefined();
  });

  it('expires at the absolute timeout despite activity', async () => {
    const { token } = await service.create('u1', {});
    for (let i = 0; i < 24; i++) {
      clock.advance(29 * MIN);
      expect(await service.resolve(token)).toBeDefined();
    }
    clock.advance(29 * MIN); // 25 * 29 min = 12 h 5 min
    expect(await service.resolve(token)).toBeUndefined();
  });

  it('rejects sessions of disabled users and unknown roles', async () => {
    const { token } = await service.create('u1', {});
    await users.setDisabled('u1', true);
    expect(await service.resolve(token)).toBeUndefined();

    await users.setDisabled('u1', false);
    const second = await service.create('u1', {});
    await users.create({ id: 'u2', username: 'bob', passwordHash: 'x', role: 'root' });
    const odd = await service.create('u2', {});
    expect(await service.resolve(second.token)).toBeDefined();
    expect(await service.resolve(odd.token)).toBeUndefined();
  });

  it('destroys sessions', async () => {
    const { token, session } = await service.create('u1', {});
    await service.destroy(session.id);
    expect(await service.resolve(token)).toBeUndefined();
  });
});
