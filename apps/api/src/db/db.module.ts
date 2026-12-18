import { Module } from '@nestjs/common';
import { APP_CONFIG } from '../config/config.module.js';
import { type AppConfig } from '../config/config.js';
import { DatabaseHandle, migrateDatabase, openDatabase } from './database.js';
import { DbHealth } from './db-health.js';
import {
  SqliteAuditLogRepository,
  SqliteJobQueue,
  SqlitePluginRepository,
  SqliteSessionRepository,
  SqliteUserRepository,
} from './repositories/sqlite.js';
import {
  AUDIT_LOG_REPOSITORY,
  JOB_QUEUE,
  PLUGIN_REPOSITORY,
  SESSION_REPOSITORY,
  USER_REPOSITORY,
} from './repositories/types.js';

/**
 * Opens the database, applies pending migrations (idempotent, folder resolved
 * relative to the package) and provides the repositories. The connection is
 * closed on shutdown.
 */
@Module({
  providers: [
    {
      provide: DatabaseHandle,
      inject: [APP_CONFIG],
      useFactory: (config: AppConfig): DatabaseHandle => {
        const handle = openDatabase(config.databaseUrl);
        try {
          migrateDatabase(handle);
        } catch (error) {
          handle.close();
          throw error;
        }
        return handle;
      },
    },
    DbHealth,
    {
      provide: USER_REPOSITORY,
      inject: [DatabaseHandle],
      useFactory: (h: DatabaseHandle) => new SqliteUserRepository(h),
    },
    {
      provide: SESSION_REPOSITORY,
      inject: [DatabaseHandle],
      useFactory: (h: DatabaseHandle) => new SqliteSessionRepository(h),
    },
    {
      provide: AUDIT_LOG_REPOSITORY,
      inject: [DatabaseHandle],
      useFactory: (h: DatabaseHandle) => new SqliteAuditLogRepository(h),
    },
    {
      provide: JOB_QUEUE,
      inject: [DatabaseHandle],
      useFactory: (h: DatabaseHandle) => new SqliteJobQueue(h),
    },
    {
      provide: PLUGIN_REPOSITORY,
      inject: [DatabaseHandle],
      useFactory: (h: DatabaseHandle) => new SqlitePluginRepository(h),
    },
  ],
  exports: [
    DbHealth,
    USER_REPOSITORY,
    SESSION_REPOSITORY,
    AUDIT_LOG_REPOSITORY,
    JOB_QUEUE,
    PLUGIN_REPOSITORY,
  ],
})
export class DbModule {}
