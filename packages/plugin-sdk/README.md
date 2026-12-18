# @orvo/plugin-sdk

Plugin manifest v1: zod schemas, `parseManifest`, `checkCapabilityReferences`
(cross-plugin check for the core) and a JSON Schema export for non-TypeScript
plugins (`schema/manifest.v1.schema.json`, regenerate with
`pnpm --filter @orvo/plugin-sdk generate:schema`; a test fails on drift).
Contract and protocol: `docs/decisions/0003-plugin-model.md`. Examples are in
`examples/`.

The JSON Schema covers structure only. Semantic checks (references to
resources/actions/views, duplicate ids, destructive actions needing `confirm`)
are done by `parseManifest` and are not part of the schema.

## Versioning policy

- `manifestVersion` is an integer; this package implements `1`.
- Additive, optional changes need no bump. Breaking changes create a new
  version. The core supports N and N-1.
- Deprecation: announced for at least one minor release, field marked
  `deprecated`, `parseManifest` returns a warning.
- Unknown or future versions are rejected with a clear error.
