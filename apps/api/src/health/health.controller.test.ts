import 'reflect-metadata';
import { ServiceUnavailableException } from '@nestjs/common';
import { Test } from '@nestjs/testing';
import { describe, expect, it } from 'vitest';
import { DbHealth, type DbStatus } from '../db/db-health.js';
import { HealthController } from './health.controller.js';

async function controllerWith(status: DbStatus): Promise<HealthController> {
  const moduleRef = await Test.createTestingModule({
    controllers: [HealthController],
    providers: [{ provide: DbHealth, useValue: { check: () => status } }],
  }).compile();
  return moduleRef.get(HealthController);
}

describe('HealthController', () => {
  it('reports ok when the database is reachable', async () => {
    const controller = await controllerWith('ok');
    expect(controller.check()).toEqual({ status: 'ok', service: 'api', db: 'ok' });
  });

  it('answers 503 with db "error" when the database check fails', async () => {
    const controller = await controllerWith('error');
    let thrown: unknown;
    try {
      controller.check();
    } catch (error) {
      thrown = error;
    }
    expect(thrown).toBeInstanceOf(ServiceUnavailableException);
    const exception = thrown as ServiceUnavailableException;
    expect(exception.getStatus()).toBe(503);
    expect(exception.getResponse()).toEqual({ status: 'error', service: 'api', db: 'error' });
  });
});
