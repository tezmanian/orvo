import 'reflect-metadata';
import { Test } from '@nestjs/testing';
import { afterEach, describe, expect, it } from 'vitest';
import { type AppConfig } from '../config/config.js';
import { ConfigModule } from '../config/config.module.js';
import { DatabaseHandle } from './database.js';
import { DbHealth } from './db-health.js';
import { DbModule } from './db.module.js';
import { JOB_QUEUE, USER_REPOSITORY, type UserRepository } from './repositories/types.js';
import { createTempDb, type TempDb } from './test-helpers.js';

let tmp: TempDb | undefined;
afterEach(() => {
  tmp?.cleanup();
  tmp = undefined;
});

describe('DbModule', () => {
  it('migrates on start, wires repositories and closes the connection on shutdown', async () => {
    tmp = createTempDb(false);
    tmp.handle.close();
    const config = { databaseUrl: tmp.url } as AppConfig;
    const moduleRef = await Test.createTestingModule({
      imports: [ConfigModule.forRoot(config), DbModule],
    }).compile();
    await moduleRef.init();

    const users = moduleRef.get<UserRepository>(USER_REPOSITORY);
    expect(await users.count()).toBe(0);
    expect(moduleRef.get(JOB_QUEUE)).toBeDefined();
    expect(moduleRef.get(DbHealth).check()).toBe('ok');

    const handle = moduleRef.get(DatabaseHandle);
    await moduleRef.close();
    expect(handle.isOpen).toBe(false);
    expect(moduleRef.get(DbHealth).check()).toBe('error');
  });

  it('allows feature code to run against mocked repositories', async () => {
    const mock: Partial<UserRepository> = { count: () => Promise.resolve(42) };
    const moduleRef = await Test.createTestingModule({
      providers: [{ provide: USER_REPOSITORY, useValue: mock }],
    }).compile();
    expect(await moduleRef.get<UserRepository>(USER_REPOSITORY).count()).toBe(42);
  });
});
