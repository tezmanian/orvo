# 0012 - Audit log for all state-changing actions

## Status

Accepted

## Context

The ticket "API: audit log for all state-changing actions" implements the
SPEC.md rule that every state change is audited (who, what, target, result,
including denials). ADR 0010 point 4 announced `AuditService` as the
replacement for the auth helper. When approving the plan (2026-12-18), the
operator changed the failure behaviour to fail open, set this record's number
(0011 is taken by the streaming actions) and confirmed the rest of the plan.

## Decision

1. **`AuditService.record({ actor, action, target, result, details })`** is the
   only writer of `audit_log` (ADR 0010 point 4 is implemented: `AuthAudit` is
   removed). Input is validated with zod (action names look like
   `docker.container_stop`). The repository columns keep their names
   (`actorUserId`, `outcome`); the service maps `actor`/`result` onto them.
2. **Auditing is the default for mutating endpoints.** A global
   `AuditInterceptor` writes an entry for every POST, PUT, PATCH and DELETE
   handler: result `success` for a normal answer, `failure` if the handler
   throws (the exception is rethrown unchanged). Default action is
   `<controller>.<handler>`, the target comes from the `:id` route parameter.
   `@Audit({ action, targetType, targetParam })` fine-tunes it.
3. **Opting out needs a reason.** `@SkipAudit('reason')` suppresses the default
   entry; an empty reason throws when the class is loaded. The auth endpoints
   use it because `AuthService` writes finer-grained entries itself (success,
   failure, rate limit). A route-scan test over the real `AppModule` fails if a
   mutating route is skipped without being in the reviewed list.
4. **Denials are audited.** Guards run before interceptors, so an
   `AuditDenialFilter` writes `access.denied` for 401/403 raised by the guards
   (any 403; 401 only for mutating methods, because expired sessions would
   otherwise make read polling flood the log). Exceptions thrown by a handler
   are covered by the interceptor, not by the filter.
5. **Fail open.** The interceptor writes after the handler ran, so failing the
   request would not undo the action and would only mislead the client. A
   failed audit write is logged loudly (action, result and error type, never
   details or secrets) and counted (`AuditService.writeFailures`); a health
   hint based on the counter can follow later. The exception is the auth
   service: it awaits its own explicit entries as before, so an audit failure
   there still fails the auth operation.
6. **Redaction.** `AuditService` always passes `details` through
   `redactSecrets`: values of secret-like keys (password, token,
   authorization, cookie, apiKey, totp, secret, privateKey, credential, code
   ...) become `[REDACTED]`, matched case- and separator-insensitively and as
   substrings (`sessionToken`). Depth, width, string length and total size are
   limited, cycles are handled, the input is not mutated. Redaction works on
   key names only, so the interceptor stores just the body's key names, never
   values.
7. **`GET /api/audit`** is admin-only (`@Roles('admin')`), validated with zod,
   paginated (`limit` 1-200, default 50; `offset`) and filterable by `actor`,
   `action` (exact, or prefix with a trailing `.*`) and `from`/`to`. Newest
   first. There is no write or delete endpoint.
8. **Retention.** `ORVO_AUDIT_RETENTION_DAYS` (1-3650, default 365). A plain
   timer (no scheduler dependency) deletes older entries in batches of 1000
   once at startup and then every 24 hours, and writes its own
   `audit.retention.cleanup` entry with the number of deleted rows (only when
   something was deleted, or when the cleanup failed). `deleteOlderThan` exists
   for this job only and is not reachable over HTTP.

## Consequences

- A new mutating endpoint is audited without extra code; forgetting nothing is
  safer than remembering something. A wrong `@SkipAudit` is a review item and
  is caught by the route-scan test.
- Audit entries can be missing if the database write fails while the action
  succeeded (fail open). The log line and the counter make this visible.
- Key-name redaction does not detect secrets in free text values; callers put
  identifiers and reasons into `details`, not raw input.
- The in-process timer runs once per API instance; with several instances
  (PostgreSQL later) the cleanup runs repeatedly, which is harmless because it
  is idempotent.
- The schema comment "append-only" now has one deliberate exception: the
  retention cleanup.
