# 0009 - Executor action registry, authorisation and confirmation tokens

## Status

Accepted

## Context

The ticket "Executor: action registry, authorisation and confirmation tokens"
implements the action allowlist and the confirmation tokens of ADR 0002. When
approving the plan (2026-12-18), the operator set the following requirements.

## Decision

1. The roles are `viewer` < `operator` < `admin`. They match the API roles of
   ticket #5 exactly (same names) and are documented once in ARCHITECTURE.md.
2. Confirmation tokens fail closed: a consume attempt with a mismatching
   user, action or target invalidates the token, so it cannot be used
   afterwards. Expired, reused and unknown tokens are rejected. Externally the
   error stays generic.
3. The accepted residual risk (a compromised API can claim a role) is stated in
   ARCHITECTURE.md next to ADR 0002.
4. The Go code uses the standard library only. No action may have a name like
   `exec`, `command`, `shell`, `http`, `proxy` or `request`; a test enforces
   this.

## Consequences

- Changes to the role names or their order must be made in the API and the
  executor together.
- A token presented with a wrong binding is lost; the API has to request a new
  one.

Addendum (params binding): a confirmation token is additionally bound to a
SHA-256 digest of the validated params of the action. `POST /confirmations`
accepts the params of the intended action, validates them with the action's
schema and stores only the digest; `/actions` recomputes it from its own
validated params with the same function. The encoding is canonical (sorted
keys, no whitespace, confirmation token not part of the params) and the digests
are compared in constant time. A mismatch is reported as `confirmation_invalid`
like any other bad token, and the token is consumed. This matters where the real
object of an action is a param, e.g. the container ID of
`docker.container.stop`, whose target is only the host: a token for container A
cannot stop container B. Consequence: the API must send the same params when it
requests the token as when it runs the action.
