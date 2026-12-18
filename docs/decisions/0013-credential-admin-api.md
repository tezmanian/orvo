# 0013 - Credential admin endpoints in the API

## Status

Accepted

## Context

The ticket "api: Admin-Endpunkte für Credentials mit Audit" (part 2 of 3 of
#9) adds the API side of the credential store (ADR 0002). The ticket assumed
that there is no admin login and no audit log yet. Both exist meanwhile (ADR
0010, ADR 0012). When approving the plan (2026-12-18), the operator set the
following requirements.

## Decision

1. The endpoints use the existing `@Roles('admin')` guard (ADR 0010) and the
   existing `AuditService` (ADR 0012). No stand-in guard or audit interface is
   built.
2. Deleting a credential keeps the JSON body `{"confirm": true}` on
   `DELETE /api/credentials/:id`. The web client uses `fetch`, which sends a
   body with DELETE, and secrets and confirmations must never go into query
   strings.
3. The JSON body limit should be raised only for `/credentials` (128 KiB) if
   that is reasonably possible; otherwise it is raised globally, documented and
   tested.
4. `user` and `role` sent to the executor come only from `request.user`, never
   from the request body.
5. The test that checks that a secret does not leak covers all channels:
   responses, audit details, logs and error messages, including Nest's default
   error handler.
6. No new ADR for the endpoints themselves.

## Consequences

- A per-route body limit would need `express` as a direct dependency of
  `apps/api`, which is not reasonable for this ticket. The limit is therefore
  raised globally to 128 KiB (`apps/api/src/http-setup.ts`) and covered by a
  test; ARCHITECTURE.md documents it.
- Clients and proxies in front of the API must pass a body on DELETE.
