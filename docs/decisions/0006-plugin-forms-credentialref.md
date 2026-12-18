# 0006 - Plugin forms: credentialRef instead of secret fields

## Status

Accepted

## Context

When the plan for manifest v1 (task "Plugin SDK: finalise manifest v1 and
decision record 0003") was approved, the operator set two requirements.

## Decision

- Plugin action forms have no `secret` field type. Secret values must never
  pass through plugins or the API (ADR 0002). Instead, the `credentialRef`
  field type selects an existing entry of the executor's credential store by
  id. The store itself comes with #9.
- No new dependency (e.g. ajv) is added just to validate the examples against
  the JSON Schema. Validation with zod plus a drift check against the
  committed schema file is sufficient.

## Consequences

- `packages/plugin-sdk` knows `credentialRef` but no `secret` type.
- The example manifests are validated with zod; the JSON Schema is only
  checked for drift.
