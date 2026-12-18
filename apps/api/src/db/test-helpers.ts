import { mkdtempSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { type DatabaseHandle, migrateDatabase, openDatabase } from './database.js';

export interface TempDb {
  handle: DatabaseHandle;
  url: string;
  dir: string;
  cleanup: () => void;
}

/** Temporary, migrated SQLite database (no network, no external services). */
export function createTempDb(migrate = true): TempDb {
  const dir = mkdtempSync(join(tmpdir(), 'orvo-db-'));
  const url = `file:${join(dir, 'test.db')}`;
  const handle = openDatabase(url);
  if (migrate) {
    migrateDatabase(handle);
  }
  return {
    handle,
    url,
    dir,
    cleanup: () => {
      handle.close();
      rmSync(dir, { recursive: true, force: true });
    },
  };
}
