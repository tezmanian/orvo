# 0013 - Docker page: live log viewer and client behaviour

## Status

Accepted

## Context

The ticket "web: Docker page with table, actions, drawer and log viewer" adds
the `/docker` page to the web app. When approving the plan (2026-12-19), the
operator set the following requirements for the client side.

## Decision

1. **Reconnect of the log stream.** There is no reconnect after an `end` with a
   reason such as `exited` or `not_found`, and none after the error codes
   `forbidden`, `not_found` or `too_many_streams`. After `end` with the reason
   `timeout` (the API's 5-minute limit) the viewer reconnects once
   automatically with `since` = the last received timestamp; after that it
   offers a manual "Resume" button. The `EventSource` is closed on the first
   `onerror`; only the viewer's own reconnect logic is used, never the
   browser's automatic one.
2. **Log lines are text.** Lines are only rendered as text. ANSI escape
   sequences are stripped before display and never interpreted. The pause
   buffer is capped as well.
3. **Compression.** `compress: false` in `next.config.ts` is acceptable only if
   the `/api` rewrite really buffers SSE; if it is set, the reason is
   documented in a comment and in ARCHITECTURE.md (compression belongs to the
   reverse proxy, see #23).
4. **Confirmation tokens** are never kept in state longer than the request and
   never appear in URLs or logs.
5. **Scope.** No new dependencies, no API changes. The operator asked for no
   new ADR; this record was written on explicit instruction to record the
   operator's commitments, and ARCHITECTURE.md ("Docker page (web)") holds the
   technical description.

## Consequences

- The viewer cannot loop endlessly after `end`, the stream limit or a
  permission error; a long session needs one manual "Resume" per further
  5-minute window.
- The log buffers have fixed upper bounds, so a noisy container cannot exhaust
  browser memory.
- Whether the rewrite buffers SSE is recorded in ARCHITECTURE.md; the finding
  decides if `compress: false` is needed.
