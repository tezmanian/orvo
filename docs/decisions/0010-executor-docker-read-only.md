# 0010 - Executor Docker integration is read-only and configured by file

## Status

Accepted

## Context

The ticket "Executor: Docker integration (read-only) over the Unix socket"
adds the first real integration. When approving the plan (2026-12-18), the
operator set the following requirements.

## Decision

1. The Docker client sends only GET requests to fixed paths. Container
   identifiers are validated strictly and escaped with `url.PathEscape`. A test
   proves that only GET requests reach the fake daemon.
2. `Env`, `Cmd`, `Entrypoint` and `Args` are never mapped into DTOs. The number
   and length of labels are capped.
3. TCP endpoints require TLS with certificate verification: no
   `InsecureSkipVerify` and no plain TCP. The `docker.json` file and the key
   files must have mode 0600 and are checked like the PKI.
4. The configuration file is a stop-gap until the credential store (#29);
   ARCHITECTURE.md says so.
5. New error codes (`upstream_unavailable`, `not_found`, ...) are defined in
   `internal/action/errors.go` and covered by tests. External messages stay
   generic; details appear only in the action log.

## Consequences

- Docker actions need no new dependency and cannot change Docker state.
- The credential store ticket replaces `docker.json`.
- The API has to learn the new error codes later.
