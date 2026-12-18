# 0008 - Executor serves mutual TLS only

## Status

Accepted

## Context

The ticket "Executor: mutual TLS between API and executor" implements the
mutual TLS of ADR 0002. When approving the plan (2026-12-18), the operator set
the following requirements.

## Decision

1. The executor no longer serves plain HTTP. The API accepts only `https://`
   for `ORVO_EXECUTOR_URL` and rejects `http://` with a clear message. The
   default is `https://127.0.0.1:4100`.
2. The deny list is checked per request in the identity middleware as well, not
   only during the handshake, so a revoked certificate also stops working on
   kept-alive connections.
3. `executor init` and `executor rotate-client` have an option to write the API
   client certificate and key, plus the CA certificate (never the CA key), to a
   target directory, so the API paths can be filled without manual copying. The
   first-run steps are documented in the README.
4. At start-up the executor checks the file permissions of the CA key and the
   PKI directory and refuses to start if they are group/world readable (fail
   closed), with a readable message.
5. Tests need neither root nor network access beyond loopback. If Go is not
   available in the sandbox, the PR description says so; CI runs the Go checks.
6. The Go code uses the standard library only (no modules).

## Consequences

- Local development needs `executor init` before the executor or the API can
  start; this is the first step in the README.
- Point 5 of ADR 0007 (default `http://127.0.0.1:4100`, `https://` also
  accepted) is superseded by point 1.
