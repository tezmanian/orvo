import { randomUUID } from 'node:crypto';
import { Inject, Injectable } from '@nestjs/common';
import { z } from 'zod';
import { CLOCK, type Clock } from '../auth/clock.js';
import { AUDIT_LOG_REPOSITORY, type AuditLogRepository } from '../db/repositories/types.js';
import { redactDetails } from './redact.js';

/** `auth.login`, `docker.container_stop`: lower-case words separated by dots. */
export const ACTION_PATTERN = /^[a-z][a-z0-9_]*(\.[a-z0-9_]+)*$/;

const recordSchema = z.object({
  actor: z.string().min(1).max(200).nullish(),
  action: z.string().max(100).regex(ACTION_PATTERN, 'invalid action name'),
  target: z
    .object({
      type: z.string().min(1).max(100),
      id: z.string().min(1).max(200).nullish(),
    })
    .nullish(),
  result: z.enum(['success', 'failure']),
  details: z.record(z.string(), z.unknown()).nullish(),
});

export interface AuditRecordInput {
  /** User id of the actor; null/undefined for anonymous or system actions. */
  actor?: string | null;
  action: string;
  target?: { type: string; id?: string | null } | null;
  result: 'success' | 'failure';
  /** Redacted before it is stored; still keep secrets out on purpose. */
  details?: Record<string, unknown> | null;
}

/**
 * The one place that writes audit entries (SPEC.md: everything that changes
 * state is audited). Input is validated, `details` always pass through the
 * redaction helper. A failed write is counted and rethrown; the caller decides
 * between fail open (interceptor, ADR 0012) and fail closed (auth service).
 */
@Injectable()
export class AuditService {
  private failures = 0;

  constructor(
    @Inject(AUDIT_LOG_REPOSITORY) private readonly repository: AuditLogRepository,
    @Inject(CLOCK) private readonly clock: Clock,
  ) {}

  /** Number of audit entries that could not be written since startup (health hint). */
  get writeFailures(): number {
    return this.failures;
  }

  async record(input: AuditRecordInput): Promise<void> {
    try {
      const entry = recordSchema.parse(input);
      await this.repository.append({
        id: randomUUID(),
        at: this.clock.now(),
        actorUserId: entry.actor ?? null,
        action: entry.action,
        outcome: entry.result,
        targetType: entry.target?.type ?? null,
        targetId: entry.target?.id ?? null,
        details: entry.details ? redactDetails(entry.details) : null,
      });
    } catch (error) {
      this.failures += 1;
      throw error;
    }
  }
}
