import { BadRequestException } from '@nestjs/common';
import { z } from 'zod';

const MAX_PASSWORD = 1024;
export const MIN_PASSWORD_LENGTH = 12;

const normalisedUsername = z
  .string()
  .trim()
  .min(1)
  .max(64)
  .transform((value) => value.toLowerCase());

export const setupSchema = z
  .object({
    token: z.string().min(1).max(256),
    username: z
      .string()
      .trim()
      .min(3)
      .max(64)
      .regex(/^[A-Za-z0-9._-]+$/, 'must contain only letters, digits, ".", "_" and "-"')
      .transform((value) => value.toLowerCase()),
    password: z.string().min(MIN_PASSWORD_LENGTH).max(MAX_PASSWORD),
  })
  .strict();

export const loginSchema = z
  .object({
    username: normalisedUsername,
    password: z.string().min(1).max(MAX_PASSWORD),
    totpCode: z
      .string()
      .trim()
      .regex(/^\d{6}$/, 'must be 6 digits')
      .optional(),
  })
  .strict();

export const totpVerifySchema = z
  .object({
    code: z
      .string()
      .trim()
      .regex(/^\d{6}$/, 'must be 6 digits'),
  })
  .strict();

/**
 * Validates an untrusted body. The error lists field paths and rule messages
 * only - never the submitted values (they may be passwords or codes).
 */
export function parseBody<T extends z.ZodType>(schema: T, body: unknown): z.infer<T> {
  const result = schema.safeParse(body ?? {});
  if (!result.success) {
    throw new BadRequestException({
      statusCode: 400,
      code: 'invalid_request',
      message: 'Invalid request',
      issues: result.error.issues.map((issue) => ({
        path: issue.path.join('.'),
        message: issue.message,
      })),
    });
  }
  return result.data;
}
