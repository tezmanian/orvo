# 0013 - Plugin catalog and admin approval

## Status

Accepted

## Context

The ticket "api: Plugin-Katalog, Manifest-Validierung und Admin-Freigabe"
(part 1 of 4 of tezmanian/orvo#15) adds discovery, manifest validation and
admin approval of plugins on top of ADR 0003. When approving the plan
(2026-12-18), the operator set the requirements below.

## Decision

1. The plugin base directory comes only from configuration (validated with
   zod, default `<repo>/plugins`), never from a request.
2. The manifest file name and location are the ones that the SDK and ADR 0003
   define; no new one is invented.
3. Real paths are resolved; symlinks and anything outside the base directory
   are rejected.
4. The manifest file size is capped (256 KiB).
5. Any change of the permission set resets the approval. This strict choice is
   accepted.
6. Disappeared plugins are marked missing, not deleted.
7. API responses show the plugin's path relative to the base directory only.
8. Rescan is admin-only and audited. Resets triggered by a scan are audited
   with actor null.
9. The schema change is one drizzle migration, generated with the existing
   script.
10. `packages/plugin-sdk` is not changed; if the SDK lacks something, the pull
    request says so.

## Consequences

- A plugin whose permissions change (also if they shrink) needs a new approval
  before it can be enabled again.
- A missing plugin stays in the catalog as `invalid` with the missing marker,
  so its approval history survives a temporary removal.
