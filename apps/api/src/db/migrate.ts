import { loadConfig, ensureDataDir } from '../config/config.js';
import { migrateDatabase, openDatabase } from './database.js';

/** Manual migration run: `pnpm --filter @orvo/api db:migrate`. */
function main(): void {
  const config = loadConfig(process.env);
  ensureDataDir(config.dataDir);
  const handle = openDatabase(config.databaseUrl);
  try {
    migrateDatabase(handle);
    process.stdout.write('Database migrations applied.\n');
  } finally {
    handle.close();
  }
}

try {
  main();
} catch (error) {
  console.error(error instanceof Error ? error.message : 'Migration failed');
  process.exit(1);
}
