import { Controller, Get, Inject, Query } from '@nestjs/common';
import { Roles } from '../auth/decorators.js';
import { AUDIT_LOG_REPOSITORY, type AuditLogRepository } from '../db/repositories/types.js';
import { parseAuditQuery } from './dto.js';

export interface AuditEntryDto {
  id: string;
  at: string;
  actor: string | null;
  action: string;
  targetType: string | null;
  targetId: string | null;
  result: 'success' | 'failure';
  details: Record<string, unknown> | null;
}

export interface AuditPage {
  items: AuditEntryDto[];
  total: number;
  limit: number;
  offset: number;
}

/** Read-only view of the audit log. There is no write or delete endpoint. */
@Controller('audit')
@Roles('admin')
export class AuditController {
  constructor(@Inject(AUDIT_LOG_REPOSITORY) private readonly repository: AuditLogRepository) {}

  @Get()
  async list(@Query() rawQuery: unknown): Promise<AuditPage> {
    const query = parseAuditQuery(rawQuery);
    const prefix = query.action?.endsWith('.*') ? query.action.slice(0, -1) : undefined;
    const { items, total } = await this.repository.query({
      actorUserId: query.actor,
      action: prefix === undefined ? query.action : undefined,
      actionPrefix: prefix,
      from: query.from,
      to: query.to,
      limit: query.limit,
      offset: query.offset,
    });
    return {
      items: items.map((entry) => ({
        id: entry.id,
        at: entry.at.toISOString(),
        actor: entry.actorUserId,
        action: entry.action,
        targetType: entry.targetType,
        targetId: entry.targetId,
        result: entry.outcome,
        details: entry.details,
      })),
      total,
      limit: query.limit,
      offset: query.offset,
    };
  }
}
