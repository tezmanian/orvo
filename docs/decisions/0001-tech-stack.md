# 0001 - Tech stack

## Status

Accepted

## Context

Orvo is a homelab tool built mostly by one developer (PHP background, at home in
React/Next.js) together with coding agents. It needs a rich web UI, long-lived
connections (logs, consoles, live status), background jobs and a plugin system.

## Decision

- **Web UI**: Next.js (App Router), React, Tailwind CSS, shadcn/ui, xterm.js
  for terminals. UI only.
- **API**: NestJS as a separate service (not Next.js route handlers), because
  it needs WebSockets, long jobs and running plugins.
- **Database**: SQLite by default, PostgreSQL as a later option (see ADR
  0005). **Jobs**: a small job table in the same database, so a homelab install
  needs no Redis and no extra database server.
- **Executor**: Go, standard library first (see ADR 0002).
- **Monorepo**: pnpm workspaces, Node >= 22.13, TypeScript strict, Vitest,
  ESLint, Prettier.

## Consequences

- Two languages (TypeScript and Go). Go is kept small and stdlib-first so it
  stays easy to learn and to review.
- Next.js and NestJS are deployed as two processes (plus the executor).
