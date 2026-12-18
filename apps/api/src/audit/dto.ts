import { BadRequestException } from '@nestjs/common';
import { z } from 'zod';

const isoDate = z.iso
  .datetime({ offset: true, error: 'must be an ISO-8601 timestamp, e.g. 2026-01-31T12:00:00Z' })
  .transform((value) => new Date(value));

export const DEFAULT_LIMIT = 50;
export const MAX_LIMIT = 200;

/**
 * `GET /api/audit` query. `action` is an exact name, or a prefix when it ends
 * in `.*` (`auth.*`). Unknown parameters are rejected.
 */
export const auditQuerySchema = z
  .object({
    actor: z.string().min(1).max(200).optional(),
    action: z
      .string()
      .min(1)
      .max(100)
      .regex(/^[a-z0-9_.]+(\.\*)?$/, 'must be an action name, optionally ending in ".*"')
      .optional(),
    from: isoDate.optional(),
    to: isoDate.optional(),
    limit: z.coerce.number().int().min(1).max(MAX_LIMIT).default(DEFAULT_LIMIT),
    offset: z.coerce.number().int().min(0).max(1_000_000_000).default(0),
  })
  .strict()
  .refine((q) => q.from === undefined || q.to === undefined || q.from <= q.to, {
    message: '"from" must not be after "to"',
    path: ['from'],
  });

export type AuditQueryInput = z.infer<typeof auditQuerySchema>;

export function parseAuditQuery(query: unknown): AuditQueryInput {
  const result = auditQuerySchema.safeParse(query);
  if (!result.success) {
    throw new BadRequestException({
      statusCode: 400,
      code: 'invalid_request',
      message: 'Invalid query',
      issues: result.error.issues.map((i) => ({ path: i.path.join('.'), message: i.message })),
    });
  }
  return result.data;
}
