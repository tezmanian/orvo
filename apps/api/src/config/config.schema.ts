import { z } from 'zod';

const EXECUTOR_DEFAULT_URL = 'https://127.0.0.1:4100';

const isOrigin = (url: URL): boolean =>
  (url.pathname === '/' || url.pathname === '') &&
  url.search === '' &&
  url.hash === '' &&
  url.username === '' &&
  url.password === '';

const parseUrl = (value: string): URL | undefined => {
  try {
    return new URL(value);
  } catch {
    return undefined;
  }
};

const webOrigin = z.string().refine(
  (value) => {
    const url = parseUrl(value);
    return (
      url !== undefined && (url.protocol === 'http:' || url.protocol === 'https:') && isOrigin(url)
    );
  },
  { message: 'ORVO_WEB_ORIGIN must be an http(s) origin without path, e.g. http://127.0.0.1:3000' },
);

/**
 * The executor serves mutual TLS only (ADR 0002), so plain http:// is
 * rejected. Only the origin is accepted: the client needs nothing else.
 */
const executorUrl = z.string().superRefine((value, ctx) => {
  const url = parseUrl(value);
  if (url === undefined) {
    ctx.addIssue({
      code: 'custom',
      message: `ORVO_EXECUTOR_URL must be a valid https URL, e.g. ${EXECUTOR_DEFAULT_URL}`,
    });
  } else if (url.protocol === 'http:') {
    ctx.addIssue({
      code: 'custom',
      message: `ORVO_EXECUTOR_URL must use https:// - the executor only serves mutual TLS, plain http:// is not supported (e.g. ${EXECUTOR_DEFAULT_URL})`,
    });
  } else if (url.protocol !== 'https:' || !isOrigin(url)) {
    ctx.addIssue({
      code: 'custom',
      message: `ORVO_EXECUTOR_URL must be an https origin without path or credentials, e.g. ${EXECUTOR_DEFAULT_URL}`,
    });
  }
});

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
  ORVO_WEB_ORIGIN: webOrigin.default('http://127.0.0.1:3000'),
  ORVO_EXECUTOR_URL: executorUrl.default(EXECUTOR_DEFAULT_URL),
  ORVO_EXECUTOR_CLIENT_CERT: z.string().min(1).optional(),
  ORVO_EXECUTOR_CLIENT_KEY: z.string().min(1).optional(),
  ORVO_EXECUTOR_CA_CERT: z.string().min(1).optional(),
});

export type RawEnv = z.infer<typeof envSchema>;
