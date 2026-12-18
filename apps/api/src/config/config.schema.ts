import { z } from 'zod';

const EXECUTOR_DEFAULT_URL = 'http://127.0.0.1:4100';

const httpUrl = (name: string, originOnly: boolean) =>
  z.string().refine(
    (value) => {
      try {
        const url = new URL(value);
        if (url.protocol !== 'http:' && url.protocol !== 'https:') return false;
        if (originOnly) {
          return (
            (url.pathname === '/' || url.pathname === '') &&
            url.search === '' &&
            url.hash === '' &&
            url.username === '' &&
            url.password === ''
          );
        }
        return true;
      } catch {
        return false;
      }
    },
    {
      message: originOnly
        ? `${name} must be an http(s) origin without path, e.g. http://127.0.0.1:3000`
        : `${name} must be a valid http(s) URL, e.g. ${EXECUTOR_DEFAULT_URL}`,
    },
  );

/**
 * DATABASE_URL is deliberately never echoed in messages: later PostgreSQL URLs
 * may contain passwords (ADR 0005).
 */
const databaseUrl = z.string().superRefine((value, ctx) => {
  if (/^postgres(ql)?:\/\//i.test(value)) {
    ctx.addIssue({
      code: 'custom',
      message: 'DATABASE_URL: PostgreSQL is not supported yet (ADR 0005)',
    });
    return;
  }
  if (!value.startsWith('file:') || value.slice('file:'.length).trim() === '') {
    ctx.addIssue({
      code: 'custom',
      message: 'DATABASE_URL must be a SQLite file URL like file:./data/orvo.db',
    });
  }
});

export const envSchema = z.object({
  ORVO_API_HOST: z.string().min(1, 'ORVO_API_HOST must not be empty').default('127.0.0.1'),
  ORVO_API_PORT: z.coerce
    .number({ error: 'ORVO_API_PORT must be an integer between 1 and 65535' })
    .int('ORVO_API_PORT must be an integer between 1 and 65535')
    .min(1, 'ORVO_API_PORT must be an integer between 1 and 65535')
    .max(65535, 'ORVO_API_PORT must be an integer between 1 and 65535')
    .default(4000),
  ORVO_DATA_DIR: z.string().min(1, 'ORVO_DATA_DIR must not be empty').default('./data'),
  DATABASE_URL: databaseUrl.optional(),
  ORVO_WEB_ORIGIN: httpUrl('ORVO_WEB_ORIGIN', true).default('http://127.0.0.1:3000'),
  ORVO_EXECUTOR_URL: httpUrl('ORVO_EXECUTOR_URL', false).default(EXECUTOR_DEFAULT_URL),
});

export type RawEnv = z.infer<typeof envSchema>;
