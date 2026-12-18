# 0013 - Container log stream over SSE: limits

## Status

Accepted

## Context

The ticket "api: container log stream via SSE" (part 2 of 3 of the Docker
ticket) forwards the NDJSON stream of `docker.container.logs` (ADR 0011) to
the browser. When approving the plan (2026-12-18), the operator added
requirements that the plan lacked.

## Decision

1. **Concurrency limits.** Concurrent log streams are limited per session (for
   example 4) and globally (for example 32). Excess requests get 429 before
   the upstream is opened.
2. **Maximum duration on the API side.** The API enforces a maximum stream
   duration as well (for example 5 minutes, matching the executor), then sends
   an `end` event with reason `timeout` and closes the stream.
3. **No log line leaves the stream.** Log lines never go to the server log,
   the audit log, exceptions or parse errors. This is tested with a sentinel
   line.
4. **Narrow client method.** The executor client reads streams through a
   private `postStream` helper next to `postJson`; there is no generic method.
5. **Streaming responses and global handlers.** The global audit interceptor
   and exception filter must not write to a response that is already
   streaming.
6. **No new ADR for SSE itself.** The choice of SSE over WebSocket is recorded
   in ARCHITECTURE.md; this record only holds the operator's requirements.

## Consequences

- The limits are constants in the API (4 per session, 32 globally, 5
  minutes); changing them is a code change.
- The web viewer (part 3) has to handle 429 and the `timeout` end reason, for
  example by offering to reconnect.
