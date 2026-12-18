# 0004 - Supply-chain hardening

## Status

Accepted

## Context

Since 2025 the npm registry has been hit by repeated self-spreading attacks
(Shai-Hulud and variants) that run code in install scripts and steal tokens.
Orvo's credentials are valuable targets.

## Decision

- **pnpm only**, lockfile committed, CI installs with `--frozen-lockfile`.
- `minimumReleaseAge: 4320` (3 days): freshly published versions are not
  installed; most malicious versions are removed within that window.
- `strictDepBuilds: true` with an explicit `allowBuilds` list: dependency
  install scripts do not run unless allowed in a reviewed PR.
- GitHub Actions are pinned to commit SHAs; workflows run with
  `permissions: contents: read` and `persist-credentials: false`.
- Few dependencies; the Go executor is standard-library first.
- Credentials are isolated in the executor (ADR 0002), so a compromised npm
  package cannot read them.

## Consequences

- Brand-new releases (including security fixes) arrive with a delay; urgent
  fixes can be allowed explicitly via `minimumReleaseAgeExclude` in a PR.
- Packages that truly need a build script must be justified.
