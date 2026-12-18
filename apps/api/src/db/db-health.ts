import { Injectable, Logger } from '@nestjs/common';
import { DatabaseHandle, describeError } from './database.js';

export type DbStatus = 'ok' | 'error';

/** Database connectivity check for the health endpoint (fixed `SELECT 1`, no arbitrary SQL). */
@Injectable()
export class DbHealth {
  private readonly logger = new Logger(DbHealth.name);

  constructor(private readonly handle: DatabaseHandle) {}

  check(): DbStatus {
    try {
      if (!this.handle.isOpen) {
        return 'error';
      }
      this.handle.client.prepare('SELECT 1').get();
      return 'ok';
    } catch (error) {
      // Only the error code/class: messages may contain file paths.
      this.logger.warn(`Database health check failed (${describeError(error)})`);
      return 'error';
    }
  }
}
