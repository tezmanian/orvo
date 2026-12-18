# Orvo Constitution

This constitution does not restate Orvo's rules; it points to the documents that hold them, so there is a single
source of truth. Spec Kit commands (`/speckit-specify`, `/speckit-plan`, `/speckit-tasks`, ...) must read and follow
them, and a plan or task that conflicts with them is wrong, not the rule.

## Sources of truth (binding, in this order)

1. **Decision records** in `docs/decisions/` - accepted decisions are binding. A feature that needs to change one says
   so explicitly in its plan instead of silently deviating.
2. **`AGENTS.md`** - repository layout, commands, and the rules for scope, security, dependencies, code style,
   commits and PRs.
3. **`SPEC.md`** (what Orvo does) and **`ARCHITECTURE.md`** (how it is built).

## Core principles (summary; the documents above win on any difference)

### I. Credentials live only in the executor

Infrastructure credentials (tokens, kubeconfigs, socket access, API keys) belong to `services/executor` and nowhere
else - not in `apps/web`, `apps/api` or any plugin (ADR 0002).

### II. No arbitrary execution

No endpoint, in any component, executes arbitrary commands or arbitrary HTTP requests. Every action is a fixed,
registered action.

### III. Validate, audit, confirm

All external input is validated with a schema. Every state-changing operation writes an audit log entry. Destructive
operations require explicit confirmation and are marked `destructive`.

### IV. Secure by default

Services bind to `127.0.0.1` by default; LAN exposure is an explicit option. Secrets are never logged or committed.

### V. Small, tested, focused changes

One ticket = one focused pull request. Every behaviour change comes with tests that do not need real infrastructure
or network access. `pnpm check` must pass.

### VI. Few, hardened dependencies

pnpm only, lockfile committed, supply-chain settings unchanged (ADR 0004); the Go executor uses the standard library
unless a decision allows a module.

## Use in Quine runs

Quine runs Spec Kit non-interactively: nobody answers questions during a run. Make the most reasonable assumption,
record it in the spec's assumptions or open questions, and continue. Do not create or switch git branches. Files under
`specs/` written during planning are working material; the plan Quine returns is the result.

## Governance

Changes to this constitution follow the same review as `AGENTS.md`. When the documents above change, this file is
updated only if a reference becomes wrong.

**Version**: 1.0.0 | **Ratified**: 2026-12-18 | **Last Amended**: 2026-12-18
