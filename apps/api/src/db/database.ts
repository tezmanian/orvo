import { closeSync, existsSync, mkdirSync, openSync } from 'node:fs';
import { dirname, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import { DatabaseSync } from 'node:sqlite';
import { drizzle } from 'drizzle-orm/node-sqlite';
import { migrate } from 'drizzle-orm/node-sqlite/migrator';

export type OrmDatabase = ReturnType<typeof createOrm>;

function createOrm(client: DatabaseSync) {
  return drizzle({ client });
}

/**
 * Migration folder, resolved relative to the package (works for src/db and
 * dist/db alike: apps/api/<src|dist>/db -> apps/api/drizzle), never the cwd.
 */
export const MIGRATIONS_FOLDER = resolve(dirname(fileURLToPath(import.meta.url)), '../../drizzle');

export const BUSY_TIMEOUT_MS = 5000;

/** Open connection plus the Drizzle instance on top of it. */
export class DatabaseHandle {
  private closed = false;

  constructor(
    readonly client: DatabaseSync,
    readonly orm: OrmDatabase,
  ) {}

  get isOpen(): boolean {
    return !this.closed && this.client.isOpen;
  }

  close(): void {
    if (this.isOpen) {
      this.client.close();
    }
    this.closed = true;
  }

  onModuleDestroy(): void {
    this.close();
  }
}

/** Converts `file:/abs/path` (see AppConfig.databaseUrl) into a file path. */
export function sqlitePathFromUrl(databaseUrl: string): string {
  if (!databaseUrl.startsWith('file:') || databaseUrl.length === 'file:'.length) {
    // The value is deliberately not part of the message (ADR 0007).
    throw new Error('DATABASE_URL must be a SQLite file URL like file:./data/orvo.db');
  }
  return databaseUrl.slice('file:'.length);
}

/**
 * Opens the SQLite database (ADR 0005): WAL, foreign keys on, busy timeout.
 * A new database file is created with mode 0600. Error messages never contain
 * the database URL or path (ADR 0007).
 */
export function openDatabase(databaseUrl: string): DatabaseHandle {
  const path = sqlitePathFromUrl(databaseUrl);
  let client: DatabaseSync | undefined;
  try {
    if (!existsSync(path)) {
      mkdirSync(dirname(path), { recursive: true, mode: 0o700 });
      // 'wx' creates the file with 0600 before SQLite touches it.
      closeSync(openSync(path, 'wx', 0o600));
    }
    client = new DatabaseSync(path);
    client.exec(`PRAGMA busy_timeout = ${BUSY_TIMEOUT_MS}`);
    client.exec('PRAGMA journal_mode = WAL');
    client.exec('PRAGMA foreign_keys = ON');
    return new DatabaseHandle(client, createOrm(client));
  } catch (error) {
    if (client?.isOpen) {
      client.close();
    }
    throw new Error(`Could not open the database (${describeError(error)})`, { cause: error });
  }
}

/** Applies all pending migrations. Idempotent: applied ones are skipped. */
export function migrateDatabase(handle: DatabaseHandle, folder: string = MIGRATIONS_FOLDER): void {
  try {
    migrate(handle.orm, { migrationsFolder: folder });
  } catch (error) {
    throw new Error(`Database migration failed (${describeError(error)})`, { cause: error });
  }
}

/** Error code or class name only: messages may contain paths. */
export function describeError(error: unknown): string {
  if (error instanceof Error) {
    const code = (error as { code?: unknown }).code;
    return typeof code === 'string' ? code : error.name;
  }
  return 'unknown error';
}
