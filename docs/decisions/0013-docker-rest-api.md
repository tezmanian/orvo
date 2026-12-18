# 0013 - Docker REST API and host list action

## Status

Accepted

## Context

The ticket "api: ExecutorClient actions and Docker REST module" exposes the
Docker actions of ADR 0011 through the API. When approving the plan
(2026-12-18), the operator set the following requirements.

## Decision

1. **One POST helper, one error class.** The existing private POST-JSON helper
   and `ExecutorActionError` of `ExecutorClient` are reused and extended (a
   per-call response size limit, at most 2 MiB for Docker lists); no second
   helper and no second error class. Existing credentials behaviour and tests
   stay unchanged.
2. **`docker.host.list` uses a fixed placeholder target.** The target is the
   constant `_hosts`. It can never be a valid Docker endpoint name (endpoint
   names start with a letter or digit).
3. **Confirmation tokens only in the request body.** They are never logged and
   never part of audit details or error messages.
4. **Host in the audit entry.** The host is recorded in the details if the
   `@Audit` decorator allows it; otherwise the limitation is documented. The
   decorator takes a single route parameter, so the audit target is the
   container id and the host is not recorded (ARCHITECTURE.md, "Docker REST
   API").
5. No change to an existing decision record.
