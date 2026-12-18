import { randomUUID } from 'node:crypto';
import { Inject, Injectable } from '@nestjs/common';
import {
  AUDIT_LOG_REPOSITORY,
  type AuditLogRepository,
  type AuditOutcome,
} from '../db/repositories/types.js';
import { CLOCK, type Clock } from './clock.js';

export interface AuthAuditEvent {
  action: string;
  outcome: AuditOutcome;
  actorUserId?: string | null;
  targetType?: string;
  targetId?: string;
  /** Must never contain passwords, tokens, TOTP codes or secrets. */
  details?: Record<string, unknown>;
}

/**
 * The single place where the auth module writes audit entries. It talks to
 * `AuditLogRepository` directly; ticket #6 replaces the body with the
 * AuditService, so no other code in this module needs to change.
 */
@Injectable()
export class AuthAudit {
  constructor(
    @Inject(AUDIT_LOG_REPOSITORY) private readonly repository: AuditLogRepository,
    @Inject(CLOCK) private readonly clock: Clock,
  ) {}

  async record(event: AuthAuditEvent): Promise<void> {
    await this.repository.append({
      id: randomUUID(),
      at: this.clock.now(),
      actorUserId: event.actorUserId ?? null,
      action: event.action,
      outcome: event.outcome,
      targetType: event.targetType ?? null,
      targetId: event.targetId ?? null,
      details: event.details ?? null,
    });
  }
}
