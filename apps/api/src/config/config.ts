import { existsSync, mkdirSync, statSync } from 'node:fs';
import { dirname, isAbsolute, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import { envSchema } from './config.schema.js';

export interface AppConfig {
  host: string;
  port: number;
  /** Absolute path of the data directory. */
  dataDir: string;
  /** Absolute path of the plugin base directory (ADR 0003); only configuration decides it. */
  pluginsDir: string;
  /** SQLite URL with an absolute path (`file:/abs/path`). */
  databaseUrl: string;
  /** Origin allowed for CORS / cookies. */
  webOrigin: string;
  /** Session cookie gets the `Secure` attribute (false only for local http development). */
  cookieSecure: boolean;
  /** Session idle timeout in milliseconds. */
  sessionIdleMs: number;
  /** Absolute session lifetime in milliseconds. */
  sessionMaxMs: number;
  /** Lifetime of the first-start setup token in milliseconds. */
  setupTokenTtlMs: number;
  /** Audit entries older than this are deleted by the daily cleanup, in milliseconds. */
  auditRetentionMs: number;
  /** https origin of the executor (mutual TLS only). */
  executorUrl: string;
  /** Absolute paths of the mTLS material used by the ExecutorClient. */
  executorClientCert: string;
  executorClientKey: string;
  executorCaCert: string;
}

export class ConfigError extends Error {
  constructor(readonly problems: string[]) {
    super(`Invalid configuration:\n${problems.map((p) => `  - ${p}`).join('\n')}`);
    this.name = 'ConfigError';
  }
}

/**
 * Repository root: relative paths in the configuration are resolved against
 * it (not against the working directory of a package script). Works for
 * src/config and dist/config alike (apps/api/<src|dist>/config).
 */
export const REPO_ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '../../../..');

export function loadConfig(
  env: Record<string, string | undefined>,
  baseDir: string = REPO_ROOT,
): AppConfig {
  // Treat empty strings like unset variables (common in .env files).
  const input = Object.fromEntries(
    Object.entries(env).filter(([, v]) => v !== undefined && v !== ''),
  );
  const result = envSchema.safeParse(input);
  if (!result.success) {
    // Only the issue messages are used, never the input values.
    throw new ConfigError(
      result.error.issues.map((issue) => {
        const name = String(issue.path[0] ?? '');
        return issue.message.startsWith(name) ? issue.message : `${name}: ${issue.message}`;
      }),
    );
  }
  const raw = result.data;
  const dataDir = resolve(baseDir, raw.ORVO_DATA_DIR);
  const databaseUrl = raw.DATABASE_URL
    ? `file:${resolveFilePath(raw.DATABASE_URL.slice('file:'.length), baseDir)}`
    : `file:${resolve(dataDir, 'orvo.db')}`;
  const executorClientDir = resolve(dataDir, 'executor-client');
  return {
    host: raw.ORVO_API_HOST,
    port: raw.ORVO_API_PORT,
    dataDir,
    pluginsDir: resolveFilePath(raw.ORVO_PLUGINS_DIR ?? 'plugins', baseDir),
    databaseUrl,
    webOrigin: new URL(raw.ORVO_WEB_ORIGIN).origin,
    cookieSecure: raw.ORVO_COOKIE_SECURE,
    sessionIdleMs: raw.ORVO_SESSION_IDLE_MINUTES * 60_000,
    sessionMaxMs: raw.ORVO_SESSION_MAX_HOURS * 3_600_000,
    setupTokenTtlMs: raw.ORVO_SETUP_TOKEN_MINUTES * 60_000,
    auditRetentionMs: raw.ORVO_AUDIT_RETENTION_DAYS * 86_400_000,
    executorUrl: raw.ORVO_EXECUTOR_URL,
    executorClientCert: resolveOptional(
      raw.ORVO_EXECUTOR_CLIENT_CERT,
      baseDir,
      executorClientDir,
      'api-client.crt',
    ),
    executorClientKey: resolveOptional(
      raw.ORVO_EXECUTOR_CLIENT_KEY,
      baseDir,
      executorClientDir,
      'api-client.key',
    ),
    executorCaCert: resolveOptional(
      raw.ORVO_EXECUTOR_CA_CERT,
      baseDir,
      executorClientDir,
      'ca.crt',
    ),
  };
}

function resolveOptional(
  value: string | undefined,
  baseDir: string,
  defaultDir: string,
  defaultName: string,
): string {
  return value === undefined ? resolve(defaultDir, defaultName) : resolveFilePath(value, baseDir);
}

function resolveFilePath(path: string, baseDir: string): string {
  return isAbsolute(path) ? path : resolve(baseDir, path);
}

/**
 * Creates the data directory with mode 0700. An existing directory is left
 * untouched (Orvo did not necessarily create it); too open permissions only
 * produce a warning.
 */
export function ensureDataDir(
  dataDir: string,
  warn: (message: string) => void = console.warn,
): void {
  if (existsSync(dataDir)) {
    if (process.platform !== 'win32' && (statSync(dataDir).mode & 0o077) !== 0) {
      warn(`Data directory ${dataDir} is accessible by other users; consider chmod 700.`);
    }
    return;
  }
  mkdirSync(dataDir, { recursive: true, mode: 0o700 });
}

/** Testable startup path: returns the config or an exit code with a message. */
export function loadConfigOrExit(
  env: Record<string, string | undefined>,
  io: { error: (message: string) => void; exit: (code: number) => never },
): AppConfig {
  try {
    return loadConfig(env);
  } catch (error) {
    if (error instanceof ConfigError) {
      io.error(error.message);
      return io.exit(1);
    }
    throw error;
  }
}
