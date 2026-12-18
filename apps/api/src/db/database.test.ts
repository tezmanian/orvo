import { execFileSync } from 'node:child_process';
import { existsSync, readdirSync, statSync } from 'node:fs';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { afterEach, describe, expect, it } from 'vitest';
import { MIGRATIONS_FOLDER, migrateDatabase, openDatabase, sqlitePathFromUrl } from './database.js';
import { DbHealth } from './db-health.js';
import { createTempDb, type TempDb } from './test-helpers.js';

let tmp: TempDb | undefined;
afterEach(() => {
  tmp?.cleanup();
  tmp = undefined;
});

function tables(db: TempDb): string[] {
  return db.handle.client
    .prepare(
      "SELECT name FROM sqlite_master WHERE type='table' AND name NOT LIKE '%drizzle%' AND name NOT LIKE 'sqlite_%' ORDER BY name",
    )
    .all()
    .map((row) => String(row.name));
}

describe('database', () => {
  it('applies migrations on an empty database', () => {
    tmp = createTempDb();
    expect(tables(tmp)).toEqual(['audit_log', 'jobs', 'plugins', 'sessions', 'users']);
  });

  it('applies migrations idempotently', () => {
    tmp = createTempDb();
    expect(() => migrateDatabase(tmp!.handle)).not.toThrow();
    expect(tables(tmp)).toHaveLength(5);
  });

  it('sets WAL, foreign keys and busy timeout', () => {
    tmp = createTempDb();
    const pragma = (name: string): unknown =>
      Object.values(tmp!.handle.client.prepare(`PRAGMA ${name}`).get()!)[0];
    expect(pragma('journal_mode')).toBe('wal');
    expect(pragma('foreign_keys')).toBe(1);
    expect(pragma('busy_timeout')).toBe(5000);
  });

  it.skipIf(process.platform === 'win32')('creates the database file with mode 0600', () => {
    tmp = createTempDb();
    expect(statSync(sqlitePathFromUrl(tmp.url)).mode & 0o777).toBe(0o600);
  });

  it('resolves the migration folder relative to the package', () => {
    expect(MIGRATIONS_FOLDER).toBe(join(dirname(fileURLToPath(import.meta.url)), '../../drizzle'));
    expect(existsSync(MIGRATIONS_FOLDER)).toBe(true);
  });

  it('never prints the database path in errors', () => {
    const url = 'file:/nonexistent-secret-dir/sub/orvo.db';
    expect(() => sqlitePathFromUrl('postgres://user:pw@host/db')).toThrow(/SQLite file URL/);
    try {
      openDatabase(url + '\0bad');
    } catch (error) {
      expect(String(error)).not.toContain('secret-dir');
    }
    try {
      sqlitePathFromUrl('postgres://user:hunter2@host/db');
    } catch (error) {
      expect(String(error)).not.toContain('hunter2');
    }
  });

  it('reports db health ok, and error after the connection is closed', () => {
    tmp = createTempDb();
    const health = new DbHealth(tmp.handle);
    expect(health.check()).toBe('ok');
    tmp.handle.close();
    expect(health.check()).toBe('error');
  });

  it('keeps the committed migrations in sync with the schema', () => {
    const cwd = join(dirname(fileURLToPath(import.meta.url)), '../..');
    // `drizzle-kit check` validates the migration folder; `generate` must find nothing new.
    const before = readdirSync(join(cwd, 'drizzle')).sort();
    const out = execFileSync('pnpm', ['exec', 'drizzle-kit', 'generate', '--name', 'drift_check'], {
      cwd,
      encoding: 'utf8',
    });
    const after = readdirSync(join(cwd, 'drizzle')).sort();
    expect(after, out).toEqual(before);
    expect(out).toMatch(/nothing to migrate/i);
  }, 60_000);
});
