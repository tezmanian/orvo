import { mkdirSync, mkdtempSync, statSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { describe, expect, it, vi } from 'vitest';
import { ConfigError, ensureDataDir, loadConfig, loadConfigOrExit } from './config.js';

const BASE = '/repo';

function messages(env: Record<string, string>): string {
  try {
    loadConfig(env, BASE);
  } catch (e) {
    expect(e).toBeInstanceOf(ConfigError);
    return (e as ConfigError).message;
  }
  throw new Error('expected ConfigError');
}

describe('loadConfig', () => {
  it('applies defaults for an empty environment', () => {
    expect(loadConfig({}, BASE)).toEqual({
      host: '127.0.0.1',
      port: 4000,
      dataDir: '/repo/data',
      pluginsDir: '/repo/plugins',
      databaseUrl: 'file:/repo/data/orvo.db',
      webOrigin: 'http://127.0.0.1:3000',
      cookieSecure: true,
      sessionIdleMs: 30 * 60_000,
      sessionMaxMs: 12 * 3_600_000,
      setupTokenTtlMs: 60 * 60_000,
      auditRetentionMs: 365 * 86_400_000,
      executorUrl: 'https://127.0.0.1:4100',
      executorClientCert: '/repo/data/executor-client/api-client.crt',
      executorClientKey: '/repo/data/executor-client/api-client.key',
      executorCaCert: '/repo/data/executor-client/ca.crt',
    });
  });

  it('resolves ORVO_PLUGINS_DIR against the base directory', () => {
    expect(loadConfig({ ORVO_PLUGINS_DIR: 'extra/plugins' }, BASE).pluginsDir).toBe(
      '/repo/extra/plugins',
    );
    expect(loadConfig({ ORVO_PLUGINS_DIR: '/opt/orvo-plugins' }, BASE).pluginsDir).toBe(
      '/opt/orvo-plugins',
    );
  });

  it('reads cookie, session and setup token settings', () => {
    const cfg = loadConfig(
      {
        ORVO_COOKIE_SECURE: 'false',
        ORVO_SESSION_IDLE_MINUTES: '5',
        ORVO_SESSION_MAX_HOURS: '2',
        ORVO_SETUP_TOKEN_MINUTES: '10',
      },
      BASE,
    );
    expect(cfg.cookieSecure).toBe(false);
    expect(cfg.sessionIdleMs).toBe(5 * 60_000);
    expect(cfg.sessionMaxMs).toBe(2 * 3_600_000);
    expect(cfg.setupTokenTtlMs).toBe(10 * 60_000);
  });

  it('reads the audit retention in days', () => {
    expect(loadConfig({ ORVO_AUDIT_RETENTION_DAYS: '30' }, BASE).auditRetentionMs).toBe(
      30 * 86_400_000,
    );
    expect(loadConfig({ ORVO_AUDIT_RETENTION_DAYS: '3650' }, BASE).auditRetentionMs).toBe(
      3650 * 86_400_000,
    );
  });

  it.each(['0', '-1', '3651', 'abc', '1.5'])('rejects ORVO_AUDIT_RETENTION_DAYS=%s', (value) => {
    const text = messages({ ORVO_AUDIT_RETENTION_DAYS: value });
    expect(text).toContain('ORVO_AUDIT_RETENTION_DAYS must be an integer between 1 and 3650');
  });

  it('rejects invalid cookie and timeout settings', () => {
    const text = messages({
      ORVO_COOKIE_SECURE: 'maybe',
      ORVO_SESSION_IDLE_MINUTES: '0',
      ORVO_SESSION_MAX_HOURS: 'abc',
      ORVO_SETUP_TOKEN_MINUTES: '-3',
    });
    expect(text).toContain('ORVO_COOKIE_SECURE must be "true" or "false"');
    expect(text).toContain('ORVO_SESSION_IDLE_MINUTES must be an integer');
    expect(text).toContain('ORVO_SESSION_MAX_HOURS must be an integer');
    expect(text).toContain('ORVO_SETUP_TOKEN_MINUTES must be an integer');
    expect(text).not.toContain('maybe');
  });

  it('accepts a valid configuration', () => {
    const cfg = loadConfig(
      {
        ORVO_API_HOST: '0.0.0.0',
        ORVO_API_PORT: '8080',
        ORVO_DATA_DIR: '/var/lib/orvo',
        DATABASE_URL: 'file:/var/lib/orvo/x.db',
        ORVO_WEB_ORIGIN: 'https://orvo.lan',
        ORVO_EXECUTOR_URL: 'https://127.0.0.1:4100',
      },
      BASE,
    );
    expect(cfg.port).toBe(8080);
    expect(cfg.databaseUrl).toBe('file:/var/lib/orvo/x.db');
    expect(cfg.executorUrl).toBe('https://127.0.0.1:4100');
  });

  it('derives the default database path from ORVO_DATA_DIR and resolves relative paths against the base', () => {
    expect(loadConfig({ ORVO_DATA_DIR: 'var' }, BASE).databaseUrl).toBe('file:/repo/var/orvo.db');
    expect(loadConfig({ DATABASE_URL: 'file:./a/b.db' }, BASE).databaseUrl).toBe(
      'file:/repo/a/b.db',
    );
  });

  it('treats empty values as unset', () => {
    expect(loadConfig({ ORVO_API_PORT: '' }, BASE).port).toBe(4000);
  });

  it.each(['0', '70000', 'abc', '1.5'])('rejects port %s', (port) => {
    expect(messages({ ORVO_API_PORT: port })).toContain('ORVO_API_PORT');
  });

  it('rejects invalid web origin and executor URL', () => {
    expect(messages({ ORVO_WEB_ORIGIN: 'http://x/path' })).toContain('ORVO_WEB_ORIGIN');
    expect(messages({ ORVO_WEB_ORIGIN: 'ftp://x' })).toContain('ORVO_WEB_ORIGIN');
    expect(messages({ ORVO_EXECUTOR_URL: 'nope' })).toContain('ORVO_EXECUTOR_URL');
  });

  it('rejects plain http for the executor URL with a clear message', () => {
    const msg = messages({ ORVO_EXECUTOR_URL: 'http://127.0.0.1:4100' });
    expect(msg).toContain('ORVO_EXECUTOR_URL');
    expect(msg).toContain('https://');
    expect(msg).toContain('mutual TLS');
  });

  it('rejects executor URLs with path or credentials', () => {
    expect(messages({ ORVO_EXECUTOR_URL: 'https://x:4100/api' })).toContain('ORVO_EXECUTOR_URL');
    expect(messages({ ORVO_EXECUTOR_URL: 'https://u:p@x:4100' })).toContain('ORVO_EXECUTOR_URL');
  });

  it('resolves the executor client paths (relative to the base, defaults under the data dir)', () => {
    const cfg = loadConfig(
      {
        ORVO_EXECUTOR_CLIENT_CERT: 'certs/c.crt',
        ORVO_EXECUTOR_CLIENT_KEY: '/abs/c.key',
        ORVO_DATA_DIR: '/var/orvo',
      },
      BASE,
    );
    expect(cfg.executorClientCert).toBe('/repo/certs/c.crt');
    expect(cfg.executorClientKey).toBe('/abs/c.key');
    expect(cfg.executorCaCert).toBe('/var/orvo/executor-client/ca.crt');
  });

  it('reports several errors at once', () => {
    const msg = messages({ ORVO_API_PORT: '0', ORVO_WEB_ORIGIN: 'x', ORVO_EXECUTOR_URL: 'y' });
    expect(msg).toContain('ORVO_API_PORT');
    expect(msg).toContain('ORVO_WEB_ORIGIN');
    expect(msg).toContain('ORVO_EXECUTOR_URL');
  });

  it.each(['postgres://u:secret@h/db', 'postgresql://u:secret@h/db'])(
    'rejects %s without leaking it',
    (url) => {
      const msg = messages({ DATABASE_URL: url });
      expect(msg).toContain('PostgreSQL is not supported yet');
      expect(msg).not.toContain('secret');
    },
  );

  it('rejects other schemes without echoing the value', () => {
    const msg = messages({ DATABASE_URL: 'mysql://u:secret@h/db' });
    expect(msg).toContain('DATABASE_URL');
    expect(msg).not.toContain('secret');
  });
});

describe('ensureDataDir', () => {
  it.skipIf(process.platform === 'win32')('creates the directory with mode 0700', () => {
    const dir = join(mkdtempSync(join(tmpdir(), 'orvo-')), 'a', 'data');
    const warn = vi.fn();
    ensureDataDir(dir, warn);
    expect(statSync(dir).mode & 0o777).toBe(0o700);
    expect(statSync(dir).mode & 0o077).toBe(0);
    expect(warn).not.toHaveBeenCalled();
  });

  it.skipIf(process.platform === 'win32')(
    'warns but does not chmod an open existing directory',
    () => {
      const dir = mkdtempSync(join(tmpdir(), 'orvo-'));
      mkdirSync(join(dir, 'open'), { mode: 0o755 });
      const open = join(dir, 'open');
      const warn = vi.fn();
      ensureDataDir(open, warn);
      expect(warn).toHaveBeenCalledOnce();
      expect(statSync(open).mode & 0o777).toBe(
        (0o755 & ~process.umask()) | (statSync(open).mode & 0o777),
      );
      expect(statSync(open).mode & 0o044).not.toBe(0);
    },
  );
});

describe('loadConfigOrExit', () => {
  it('prints the error and exits with code 1 on invalid config', () => {
    const error = vi.fn();
    const exit = vi.fn((code: number): never => {
      throw new Error(`exit ${code}`);
    });
    expect(() => loadConfigOrExit({ ORVO_API_PORT: 'abc' }, { error, exit })).toThrow('exit 1');
    expect(error).toHaveBeenCalledWith(expect.stringContaining('ORVO_API_PORT'));
  });
});
