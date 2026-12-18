# 0011 - Executor streaming actions and Docker container control

## Status

Accepted

## Context

The ticket "Executor: Docker container actions and log streaming" adds the
first mutating Docker calls (start, stop, restart) and the first action whose
answer is a stream (container logs). The action model of ADR 0009 returns one
result per call, so streaming changes it. When approving the plan
(2026-12-18), the operator set the following requirements.

## Decision

1. **Streaming actions use `POST /actions/stream`** with the same envelope and
   the same 64 KiB body limit as `POST /actions`. The answer is chunked NDJSON
   (`application/x-ndjson`): one JSON object per line, `{stream, ts, line}` for
   a log line, `{end:{reason}}` as the last line and `{error:{code}}` if the
   stream fails after the first byte. Errors before the first byte are normal
   JSON errors with a status code.
2. **Same checks as `POST /actions`**, in the same order: envelope, action
   lookup, role, params, confirmation token (destructive actions only), then
   the handler. Both paths share one function in the dispatcher. A streaming
   action is rejected on `/actions`, a non-streaming action on
   `/actions/stream`. A `Spec` has exactly one of `Handler` and
   `StreamHandler`.
3. **Limits are executor-side constants**, never raisable by the caller:
   maximum duration (5 minutes), maximum bytes per stream and maximum frame
   and line size. Reaching a limit ends the stream with an `end` frame
   (`max_duration`, `max_bytes`). `tail` is bounded by the schema (default 100,
   maximum 5000).
4. **Backpressure and disconnect**: frames are written and flushed
   synchronously with a write deadline per frame, so a slow client blocks the
   read from Docker and a stalled client ends the stream. A client disconnect
   or write failure cancels the upstream request and closes the connection to
   Docker.
5. **Audit at start and end**: a `stream_start` entry once the checks passed
   and a `stream_end` entry with outcome, duration, byte count and end reason.
   Log lines are never written to the executor log or the action log, only
   this metadata.
6. **Docker POST is limited to three fixed paths**:
   `POST /containers/{id}/start`, `/stop` and `/restart`, with a validated
   container ID. A test pins every allowed method/path combination and fails
   on anything else. The stop/restart timeout `t` is fixed in the executor (10
   s) and is not a client parameter.
7. `docker.container.stop` and `docker.container.restart` are `destructive`
   (confirmation token required); all three actions need the role `operator`.
   `docker.container.logs` needs `viewer`.

## Consequences

- The API has to read NDJSON from `POST /actions/stream` (separate ticket).
  Switching to SSE later only changes the framing.
- The Docker client is no longer GET-only; the attack surface of Docker access
  (effectively root) grows by three fixed calls, guarded by role, schema and
  token.
- Further streaming actions (for example events) reuse the same endpoint,
  checks, limits and audit.
