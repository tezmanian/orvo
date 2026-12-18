# 0007 - Local development and configuration

## Status

Accepted

## Context

The ticket "Local dev environment" mentioned Docker Compose and PostgreSQL.
When approving the plan (2026-12-18), the operator decided that ADR 0005 stays
binding.

## Decision

1. There is no Compose file and no database container.
2. One origin for paths: `DATABASE_URL` defaults to
   `file:<ORVO_DATA_DIR>/orvo.db`. Relative paths are resolved against the
   repository root (not the working directory of a package script) and are
   documented in `.env.example`.
3. Error messages name the variable and the problem but never print the value
   of `DATABASE_URL` (later PostgreSQL URLs can contain passwords).
4. The data directory is created with mode 0700. If an existing directory is
   more open, Orvo logs a warning; it does not silently chmod a directory it
   did not create.
5. Executor address: default `http://127.0.0.1:4100` as in
   `services/executor`; the config also accepts `https://` (mTLS comes in #8).
6. zod uses the same major version as `packages/plugin-sdk` (no second zod
   major in the lockfile).

## Consequences

- The Compose acceptance criteria of the ticket are deliberately not
  implemented.
- PostgreSQL support is left to a later ticket (#24).
