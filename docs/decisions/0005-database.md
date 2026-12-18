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

## Nachtrag 2026-12-18 (Aufgabe API: database layer with Drizzle ORM and migrations)

Der Operator hat bei der Freigabe des Plans Folgendes festgelegt:

1. `drizzle-orm/node-sqlite` gibt es nur in der 1.0-Linie. `drizzle-orm` und
   `drizzle-kit` werden exakt auf den neuesten 1.0-Release-Candidate
   (`1.0.0-rc.N`, keine Beta, kein getaggter Preview-Build) gepinnt, der
   `minimumReleaseAge` (3 Tage) erfüllt. Alle Drizzle-Imports bleiben in
   `apps/api/src/db`, damit der Treiber austauschbar bleibt (Fallback siehe
   oben).
2. `drizzle-kit` zieht `esbuild` nach, das ein postinstall-Skript hat. Es wird
   nicht erlaubt: `esbuild: false` in `allowBuilds` (das vorgebaute Binary
   kommt über optionale Abhängigkeiten). `drizzle-kit` ist nur
   devDependency.
3. Umfang aus dem GitHub-Issue #4: zusätzlich die Tabelle `jobs` und ein
   `JobQueue`-Interface mit SQLite-Implementierung (einreihen, nächsten
   fälligen Job beanspruchen, abschließen, fehlschlagen mit Retry/Backoff),
   abgedeckt durch Contract-Tests. Noch keine Worker-Schleife über das
   hinaus, was die Tests brauchen.
4. Migrationen laufen beim API-Start automatisch und idempotent (Homelab: kein
   zusätzlicher Schritt); der Migrationsordner wird relativ zum Paket
   aufgelöst, nicht zum cwd. `db:migrate` bleibt als Skript für den manuellen
   Gebrauch.
5. `/api/health` liefert HTTP 503 mit
   `{status:"error", service:"api", db:"error"}`, wenn die Datenbankprüfung
   fehlschlägt, sonst 200 mit `db:"ok"`, damit Container-Healthchecks
   funktionieren. Das wird dokumentiert.
6. Die Datenbankdatei wird mit Modus 0600 angelegt; Werte von `DATABASE_URL`
   werden nie in Fehlermeldungen ausgegeben (ADR 0007).
7. Kein neuer Decision Record nötig; falls doch einer angelegt wird, die
   nächste freie Nummer (0009), auf Englisch, mit Eintrag in
   `docs/decisions/README.md`.
