import {
  Inject,
  Injectable,
  Logger,
  type OnModuleDestroy,
  type OnModuleInit,
} from '@nestjs/common';
import { CLOCK, type Clock } from '../auth/clock.js';
import { type AppConfig } from '../config/config.js';
import { APP_CONFIG } from '../config/config.module.js';
import { AUDIT_LOG_REPOSITORY, type AuditLogRepository } from '../db/repositories/types.js';
import { AuditService } from './audit.service.js';

export const CLEANUP_INTERVAL_MS = 24 * 3_600_000;
export const CLEANUP_BATCH_SIZE = 1000;

/**
 * Deletes audit entries older than `ORVO_AUDIT_RETENTION_DAYS` once at
 * startup and then daily. Plain timer, no scheduler dependency (ADR 0012).
 * Deletes in batches so one run never holds the SQLite writer for long. The
 * deletion is itself audited (`audit.retention.cleanup`, with the count).
 */
@Injectable()
export class AuditRetentionService implements OnModuleInit, OnModuleDestroy {
  private readonly logger = new Logger(AuditRetentionService.name);
  private timer: NodeJS.Timeout | undefined;

  constructor(
    @Inject(AUDIT_LOG_REPOSITORY) private readonly repository: AuditLogRepository,
    @Inject(CLOCK) private readonly clock: Clock,
    @Inject(APP_CONFIG) private readonly config: Pick<AppConfig, 'auditRetentionMs'>,
    private readonly audit: AuditService,
  ) {}

  async onModuleInit(): Promise<void> {
    await this.runOnce();
    this.timer = setInterval(() => void this.runOnce(), CLEANUP_INTERVAL_MS);
    this.timer.unref();
  }

  onModuleDestroy(): void {
    if (this.timer) {
      clearInterval(this.timer);
      this.timer = undefined;
    }
  }

  /** One cleanup run. Never throws: a failing cleanup must not stop the API. */
  async runOnce(): Promise<number> {
    const cutoff = new Date(this.clock.now().getTime() - this.config.auditRetentionMs);
    let deleted = 0;
    try {
      for (;;) {
        const batch = await this.repository.deleteOlderThan(cutoff, CLEANUP_BATCH_SIZE);
        deleted += batch;
        if (batch < CLEANUP_BATCH_SIZE) {
          break;
        }
      }
    } catch (error) {
      this.logger.error(
        `Audit retention cleanup failed: ${error instanceof Error ? error.name : 'unknown error'}`,
      );
      await this.write('failure', { deleted, cutoff: cutoff.toISOString() });
      return deleted;
    }
    if (deleted > 0) {
      await this.write('success', { deleted, cutoff: cutoff.toISOString() });
    }
    return deleted;
  }

  private async write(result: 'success' | 'failure', details: Record<string, unknown>) {
    try {
      await this.audit.record({ action: 'audit.retention.cleanup', result, details });
    } catch (error) {
      this.logger.error(
        `AUDIT WRITE FAILED action=audit.retention.cleanup error=${
          error instanceof Error ? error.name : 'unknown'
        }`,
      );
    }
  }
}
