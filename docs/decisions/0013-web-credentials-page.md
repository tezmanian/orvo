# 0013 - Web credentials page: DOM-free logic, uncontrolled secret fields

## Status

Accepted

## Context

The ticket "web: Settings page 'Credentials'" adds the admin UI for the
`/api/credentials` routes (ADR 0002: secrets are write-only). When approving
the plan (2026-12-18) the operator changed it: the web package gets no DOM test
tooling, and the secret handling rules were fixed.

## Decision

1. **No new dependencies for tests.** No `jsdom` and no `@testing-library`;
   `apps/web/package.json` and `pnpm-lock.yaml` stay unchanged.
2. **Testable logic lives in DOM-free modules** (form and secret reset state,
   the delete dialog state machine, the API client with mocked `fetch`, the
   schemas, navigation `isActive`) and is unit-tested with Vitest. Components
   stay thin.
3. **Schemas and error codes follow `apps/api/src/credentials/dto.ts`.**
4. **Secrets never enter state, URL, storage or console.** Secret fields are
   uncontrolled and cleared after submit. For `kubeconfig` a `<textarea>` with
   `autocomplete=off` and `spellCheck=false` is used (no masking).
5. **Page layout:** the page lives under `(app)/settings/credentials`, next to
   a minimal `/settings` overview page.

## Consequences

- Component rendering itself (the DOM wiring) is not covered by automated
  tests; the logic it calls is.
- Introducing DOM test tooling later needs a new record or an addendum.
