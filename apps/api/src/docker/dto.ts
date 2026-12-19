import { BadRequestException } from '@nestjs/common';
import { z } from 'zod';

/** Docker endpoint names as the executor configures them (lower case there; the API is lenient and the executor decides). */
export const HOST_PATTERN = /^[A-Za-z0-9][A-Za-z0-9_.-]{0,63}$/;
/** Same pattern as the executor's `containerIDRE` (container ID or name). */
export const CONTAINER_ID_PATTERN = /^[A-Za-z0-9][A-Za-z0-9_.-]*$/;

export const hostSchema = z.string().regex(HOST_PATTERN, 'invalid host');
export const containerIdSchema = z
  .string()
  .max(128)
  .regex(CONTAINER_ID_PATTERN, 'invalid container id');

/** `?all=true|false|1|0`; absent means false. */
export const listQuerySchema = z
  .object({
    all: z
      .enum(['true', 'false', '1', '0'])
      .optional()
      .transform((value) => value === 'true' || value === '1'),
  })
  .strict();

export const confirmationRequestSchema = z.object({ action: z.enum(['stop', 'restart']) }).strict();

/** The token is opaque; the limit only protects against oversized bodies. */
export const confirmedActionSchema = z
  .object({ confirmationToken: z.string().min(1).max(256) })
  .strict();

/**
 * Validates untrusted input. The error lists field paths and rule codes only -
 * never values, which may be a confirmation token.
 */
export function parseInput<T extends z.ZodType>(schema: T, input: unknown): z.infer<T> {
  const result = schema.safeParse(input ?? {});
  if (!result.success) {
    throw new BadRequestException({
      statusCode: 400,
      code: 'invalid_request',
      message: 'Invalid request',
      issues: result.error.issues.map((issue) => ({
        path: issue.path.join('.'),
        rule: issue.code,
      })),
    });
  }
  return result.data;
}

/** Same bounds as the executor's `docker.container.logs` schema (tail 0..5000, since 0..4102444800). */
export const LOG_TAIL_DEFAULT = 100;
export const LOG_TAIL_MAX = 5000;
export const LOG_SINCE_MAX = 4102444800;

const integerString = /^\d{1,10}$/;

/** `?tail=&follow=&since=`; unknown keys are rejected. */
export const logsQuerySchema = z
  .object({
    tail: z
      .string()
      .regex(integerString)
      .transform(Number)
      .pipe(z.number().int().min(0).max(LOG_TAIL_MAX))
      .optional()
      .transform((value) => value ?? LOG_TAIL_DEFAULT),
    follow: z
      .enum(['true', 'false', '1', '0'])
      .optional()
      .transform((value) => value === 'true' || value === '1'),
    since: z
      .string()
      .regex(integerString)
      .transform(Number)
      .pipe(z.number().int().min(0).max(LOG_SINCE_MAX))
      .optional(),
  })
  .strict();

export type LogsQuery = z.infer<typeof logsQuerySchema>;
