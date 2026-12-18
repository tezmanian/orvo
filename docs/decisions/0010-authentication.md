# 0010 - Authentication: local accounts, sessions and TOTP

## Status

Accepted

## Context

The ticket "API: local admin account, sessions and TOTP two-factor login"
introduces authentication for the API (SPEC.md, security baseline). The ticket
text names PostgreSQL for the sessions; ADR 0005 allows SQLite only. When
approving the plan (2026-12-18), the operator confirmed SQLite and set the
requirements below.

## Decision

1. **Sessions live in SQLite** (table `sessions`, ADR 0005), not PostgreSQL.
   The ticket text about PostgreSQL is outdated.
2. **Roles** are `viewer` < `operator` < `admin`, exactly as in ADR 0009.
   `@Roles('operator')` means operator or admin.
3. **Setup token**: the first-start token also expires (default 60 minutes,
   configurable). After expiry a restart prints a new one. Only its hash is
   stored.
4. **Audit**: the auth operations write to `AuditLogRepository` directly,
   through one small helper. Ticket #6 (blocked by this ticket) introduces
   `AuditService` and switches these calls over.
5. **One guard implementation**: `AuthGuard`, `RolesGuard`, `@Roles` and
   `@Public` plus the request user type are exported from the auth module and
   reused by #6 and later tickets. There is no second guard implementation
   anywhere.
6. **Password hashing** uses `@node-rs/argon2` (Argon2id). It must install
   without build scripts under `strictDepBuilds`; if it ever needs one, stop
   and explain it in the PR instead of adding it to `allowBuilds`.
7. **TOTP** (RFC 6238) is implemented in the API with `node:crypto`, without an
   additional dependency.
8. **TOTP secrets are encrypted at rest** (AES-256-GCM) with a key file in the
   data directory.
9. The change is large; commits are structured (schema/repositories, services,
   endpoints/guards, docs) to ease review.

## Consequences

- A second DBMS is not needed for authentication; moving to PostgreSQL later
  needs a repository implementation for the second dialect first (ADR 0005).
- The encryption key sits next to the database file: it protects against theft
  of the database file alone, not against full access to the data directory.
- The own TOTP implementation is security-relevant and is covered by the RFC
  6238 test vectors, replay and window tests.
- The setup token is the one deliberate exception to "never log tokens": it is
  printed once to the log, is single-use and expires. Log access is therefore
  trusted until the admin exists.
- Rate limiting is in memory: it is per instance and reset by a restart.

## Nachtrag 2026-12-18 (Aufgabe API: audit log for all state-changing actions)

Punkt 4 ist umgesetzt: `AuditService` ersetzt den Auth-Helper `AuthAudit`
(siehe [0012](0012-audit.md)). Der Auth-Service schreibt seine eigenen,
feingranularen Einträge weiterhin selbst; die Auth-Endpunkte sind dafür mit
`@SkipAudit` mit Begründung vom Standard-Audit ausgenommen. Anders als beim
Interceptor (fail open) bleibt es dort dabei, dass ein fehlgeschlagener
Audit-Eintrag die Auth-Operation fehlschlagen lässt.
