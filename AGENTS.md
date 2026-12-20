# Instructions for coding agents

This file is read by coding agents (Quine, Claude Code, ...). Humans: see
[README.md](README.md).

Read [SPEC.md](SPEC.md) and [ARCHITECTURE.md](ARCHITECTURE.md) before planning.
Decisions in [docs/decisions](docs/decisions) are binding; if a task needs to
change one, say so in the plan instead of silently deviating.

## Repository layout

- `apps/web` - Next.js UI (App Router, Tailwind). No credentials, no direct
  calls to infrastructure.
- `apps/api` - NestJS API. Holds no infrastructure credentials.
- `packages/plugin-sdk` - plugin manifest schema/types (changes need human
  review).
- `plugins/*` - plugins, one package per plugin.
- `services/executor` - Go service, the only place for credentials and
  upstream API calls.
- `services/agent` - Go host agent, standard library only. Its only credential
  is its own client certificate. No shell; the only process call is the fixed
  `systemctl show`.
- `scripts` - shell scripts for checks, the agent installer and releases.

## Commands

Run from the repository root.

| What                   | Command                                       |
| ---------------------- | --------------------------------------------- |
| Install                | `pnpm install --frozen-lockfile`              |
| Everything (before PR) | `pnpm check`                                  |
| Single package tests   | `pnpm --filter @orvo/api test`                |
| Typecheck              | `pnpm typecheck`                              |
| Lint / format          | `pnpm lint`, `pnpm format`                    |
| Go executor and agent  | `pnpm check:go` (gofmt, go vet, go test)      |
| Shell checks           | `pnpm check:sh` (shellcheck, installer tests) |
| Agent release          | `pnpm release:agent`                          |
| Build                  | `pnpm build`                                  |

`pnpm check:go` skips with a notice if Go is not installed; CI always runs it.
If you change Go code and cannot run Go locally, say so in the PR description.

Packages that import `@orvo/plugin-sdk` need it built first
(`pnpm --filter @orvo/plugin-sdk build`), or use `pnpm -r build`.

## Rules

### Scope

- One ticket = one focused pull request. Do not refactor unrelated code.
- Keep the build green: `pnpm check` must pass before you push.
- Add or update tests for every behaviour change. Prefer unit tests; mock
  upstream APIs (Docker, Proxmox, ...) - tests must not need real
  infrastructure or network access.
- Update SPEC.md or ARCHITECTURE.md when behaviour or structure changes.

### Security (non-negotiable)

- Never put infrastructure credentials (tokens, kubeconfigs, socket access,
  API keys) into `apps/web`, `apps/api` or a plugin. They belong to the
  executor.
- No endpoint that executes arbitrary commands or arbitrary HTTP requests,
  in any component.
- Validate all external input (HTTP bodies, query params, plugin manifests,
  upstream responses) with a schema (zod in TypeScript, explicit structs and
  checks in Go).
- Every state-changing operation writes an audit log entry.
- Destructive operations (delete, stop, reboot, ...) require an explicit
  confirmation and are marked `destructive` in plugin manifests.
- Never log secrets. Never commit `.env` files, keys or certificates.
- Bind services to `127.0.0.1` by default; making something reachable from the
  LAN is an explicit configuration option.

### Dependencies

- Prefer the standard library and existing dependencies. A new dependency
  needs a short justification in the PR description.
- Go executor and agent: standard library only unless a decision record allows a module.
- pnpm refuses package versions younger than 3 days (`minimumReleaseAge`) and
  dependency build scripts (`strictDepBuilds`). Do not weaken these settings;
  if a package really needs a build script, add it to `allowBuilds` and explain
  why in the PR.
- Use `pnpm`, never `npm` or `yarn`. Commit `pnpm-lock.yaml` changes.

### Scripts

- Start shell scripts with `set -euo pipefail` and quote all variables.
- Never pipe a download into a shell. Verify checksums (and signatures once
  releases are signed, see #64) before changing a system.

### Code style

- TypeScript strict, ESM, no `any` without a comment explaining why.
- Prettier formatting (`pnpm format`), ESLint clean.
- Go: `gofmt`, small packages under `internal/`, errors wrapped with context.
- English for code, comments, commit messages and docs.

### Commits and PRs

- Conventional commit style: `feat(api): ...`, `fix(web): ...`,
  `chore: ...`, `docs: ...`.
- PR description: what and why, how it was tested, security considerations.
