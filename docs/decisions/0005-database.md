# 0005 - Database: SQLite first, PostgreSQL later

## Status

Accepted

## Context

Orvo targets homelabs: one instance, a few users, low write volume. A separate
database server is extra work to run, update and back up. Other people may want
to run Orvo on an existing PostgreSQL server, so PostgreSQL support should be
possible later without rewriting features.

## Decision

1. **SQLite is the default and, for now, the only supported database.** One
   file in the API data directory, WAL mode, foreign keys on, busy timeout set.
2. Driver: Node's built-in `node:sqlite` via Drizzle ORM
   (`drizzle-orm/node-sqlite`). No native npm module, so no install scripts
   (ADR 0004).
3. **PostgreSQL comes later as a second dialect** in its own ticket, not in
   every feature ticket. Until then, a `postgres://` `DATABASE_URL` fails at
   startup with a clear "not supported yet" message.
4. To keep that later step small, all code follows these **portability rules**:
   - Database access only through repositories in `apps/api/src/db`. Feature
     code depends on repository interfaces, never on Drizzle or SQL directly.
   - Schema in one place per dialect (`schema.sqlite.ts`, later
     `schema.pg.ts`) with the same table and column names. Migrations are
     generated per dialect.
   - Portable column types only: IDs are text UUIDs generated in the app;
     timestamps are stored as integer milliseconds (UTC) and mapped to `Date` in
     repositories; booleans as integers in SQLite; JSON as text, parsed and
     validated with zod in the repository.
   - No dialect-specific SQL in feature code: no `INSERT OR REPLACE`, no
     `rowid`, no SQLite JSON functions in queries. Upserts via Drizzle's
     `onConflictDoUpdate`, which exists in both dialects.
   - Transactions through a repository helper, never by raw `BEGIN`.
   - Repository tests are written as contract tests against the interface, so
     the same suite can later run against PostgreSQL.
   - The job queue sits behind a `JobQueue` interface (SQLite: single-writer
     polling; PostgreSQL later: `FOR UPDATE SKIP LOCKED`).

## Consequences

- No database container in development or deployment; backup is the SQLite
  file plus the executor data directory.
- A little more structure (repositories, contract tests) from the start.
- `node:sqlite` is still marked experimental in Node 22 (it prints a warning).
  The repository layer limits the impact of API changes; if it becomes a
  problem, `@libsql/client` (prebuilt binaries, no install scripts) is the
  fallback driver.
- Adding PostgreSQL later means: second schema file, migrations, a driver, and
  running the contract tests in CI against both - no feature changes.

## Addendum 2026-12-18: implementation details of the database layer

1. `drizzle-orm/node-sqlite` only exists in the Drizzle 1.0 line.
   `drizzle-orm` and `drizzle-kit` are pinned to an exact 1.0 release candidate
   (`1.0.0-rc.N`; no beta, no tagged preview build) that satisfies
   `minimumReleaseAge` (3 days). All Drizzle imports stay inside
   `apps/api/src/db`, so the driver remains replaceable (fallback see above).
2. `drizzle-kit` pulls in `esbuild`, which has a postinstall script. It is not
   allowed: `esbuild: false` in `allowBuilds` (the prebuilt binary comes from
   optional dependencies). `drizzle-kit` is a devDependency only.
3. Besides `users`, `sessions` and `audit_log`, the layer includes a `jobs`
   table and a `JobQueue` interface with a SQLite implementation (enqueue,
   claim the next due job, complete, fail with retry/backoff), covered by
   contract tests. There is no worker loop beyond what the tests need.
4. Migrations run automatically and idempotently on API start (homelab: no
   extra step). The migrations folder is resolved relative to the package, not
   the cwd. `db:migrate` remains available as a script for manual use.
5. `/api/health` returns HTTP 503 with
   `{status:"error", service:"api", db:"error"}` when the database check
   fails, otherwise 200 with `db:"ok"`, so container health checks work.
6. The database file is created with mode 0600; values of `DATABASE_URL` are
   never included in error messages (ADR 0007).
