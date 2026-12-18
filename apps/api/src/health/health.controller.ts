import { Controller, Get, ServiceUnavailableException } from '@nestjs/common';
import { Public } from '../auth/decorators.js';
import { type DbStatus, DbHealth } from '../db/db-health.js';

export interface HealthStatus {
  status: 'ok' | 'error';
  service: 'api';
  db: DbStatus;
}

@Public()
@Controller('health')
export class HealthController {
  constructor(private readonly dbHealth: DbHealth) {}

  /** 200 with `db: "ok"`, otherwise 503 (so container health checks fail). */
  @Get()
  check(): HealthStatus {
    const db = this.dbHealth.check();
    if (db !== 'ok') {
      const body: HealthStatus = { status: 'error', service: 'api', db: 'error' };
      throw new ServiceUnavailableException(body);
    }
    return { status: 'ok', service: 'api', db: 'ok' };
  }
}
