import { Module } from '@nestjs/common';
import { APP_FILTER, APP_INTERCEPTOR } from '@nestjs/core';
import { CLOCK, systemClock } from '../auth/clock.js';
import { DbModule } from '../db/db.module.js';
import { AuditController } from './audit.controller.js';
import { AuditDenialFilter } from './audit-denial.filter.js';
import { AuditInterceptor } from './audit.interceptor.js';
import { AuditRetentionService } from './audit-retention.service.js';
import { AuditService } from './audit.service.js';

/**
 * Audit trail: `AuditService`, the global `AuditInterceptor` (every mutating
 * endpoint, opt out with `@SkipAudit('reason')`), the denial filter, the
 * admin-only `GET /api/audit` and the retention cleanup. Importing the module
 * more than once is fine; it is a singleton.
 */
@Module({
  imports: [DbModule],
  controllers: [AuditController],
  providers: [
    { provide: CLOCK, useValue: systemClock },
    AuditService,
    AuditRetentionService,
    { provide: APP_INTERCEPTOR, useClass: AuditInterceptor },
    { provide: APP_FILTER, useClass: AuditDenialFilter },
  ],
  exports: [AuditService],
})
export class AuditModule {}
