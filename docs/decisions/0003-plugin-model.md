# 0003 - Plugin model with capabilities

## Status

Accepted - manifest v1 is implemented in `packages/plugin-sdk`.

## Context

Orvo must manage Docker, Proxmox, Kubernetes and services such as Tailscale,
WireGuard and UniFi, and they must cooperate: "add this LXC to Tailscale" needs
the Tailscale plugin to act on a Proxmox container without knowing Proxmox.

## Decision

- Each plugin ships a **manifest** (`@orvo/plugin-sdk`) declaring:
  - `resources` it provides (e.g. `proxmox.lxc`, `docker.container`),
  - `provides`: capabilities on those resources (e.g. `container.exec`,
    `container.device.attach`, `container.sidecar`),
  - `requires`: capabilities it needs from other plugins,
  - `actions` shown in the UI with their target resource kinds,
  - `permissions` it needs from the core (approved by the admin on install).
- The core keeps a **capability registry**. An action is offered on a resource
  only if all required capabilities are available for that resource.
- Plugins run as **separate processes** and talk to the core through a narrow,
  versioned API. A crashing plugin does not take the core down.
- Plugins describe UI declaratively (tables, forms, detail panels as schema);
  the web app renders them. Custom React components are a later extension.
- Upstream calls and credentials stay in the executor (ADR 0002); a plugin asks
  the core to invoke executor actions.

Example: Tailscale `join` on an LXC uses `container.device.attach`
(`/dev/net/tun`) and `container.exec` (install + `tailscale up` with an
ephemeral auth key). On Docker it uses `container.sidecar` instead.

## Manifest v1

Defined in `packages/plugin-sdk` (zod); JSON Schema export in
`packages/plugin-sdk/schema/manifest.v1.schema.json`. All objects are strict
(unknown fields are rejected).

- `resources`: `{kind, label, description?, category?, sourceLabel?}`.
  `category` (`workload`, `host`, `network`) files the resource under the
  matching fixed sidebar section; `sourceLabel` is the label of the plugin's
  source filter entry there and is only allowed together with `category`.
- `provides`: `{capability, resources[]}` - only on own resource kinds.
- `requires`: `{capability, on[]}` - capability needed on (foreign) kinds.
- `actions`: `id`, `label`, `targets` (own or required kinds), `destructive`
  (default false), `confirm` (mandatory if destructive), `requires`
  (capabilities declared in the manifest `requires`), `input`.
- `input`: restricted form schema, not arbitrary JSON Schema. Field types:
  `string`, `number`, `boolean`, `select`, `credentialRef`. There is no
  `secret` type; `credentialRef` selects an executor credential store entry by
  id, the secret never passes through plugin or API.
- `permissions`: fixed vocabulary - `resources.read` (read resource state),
  `resources.write` (change resources), `executor.invoke` (ask the core to run
  executor actions), `credentials.reference` (use `credentialRef` ids),
  `network.manage` (change network config of resources).
- `ui`: `navigation` (id, label, icon from a whitelist, view) and `views`:
  `table` (resource, columns, rowActions), `detail` (resource, sections),
  `form` (action), `logs` (resource, action = stream/log action targeting that
  resource). A `logs` view is reached from detail/row actions only and must not
  be referenced by a navigation entry. No HTML, no external URLs.
- `category`, `sourceLabel` and the `logs` view are additive optional
  extensions of v1; there is no `manifestVersion` bump.
- Semantic checks (references exist, no duplicate ids, destructive => confirm)
  run in `parseManifest`; they are not part of the JSON Schema. Cross-plugin
  checks (`requires` resolvable, unique resource ownership) are done by the
  core with `checkCapabilityReferences`.

## Versioning

`manifestVersion` is an integer (currently 1). Additive, optional changes need
no bump; breaking changes create a new version. The core supports N and N-1.
Fields are deprecated for at least one minor release before removal, marked
`deprecated` and reported as warnings by `parseManifest`. Unknown or future
versions are rejected with a clear message.

## Protocol plugin <-> core

- **Process model**: one process per plugin, started by the core. Plugins have
  no network access to infrastructure and no credentials. Calls to the
  executor go only through the core, which checks permissions and audits them.
- **Transport**: JSON-RPC 2.0 over a local Unix domain socket (or stdio).
  Version handshake first (`manifestVersion`, protocol version). Messages have
  a size limit; every message is validated against a schema; invalid messages
  are rejected. No method executes arbitrary commands or HTTP requests.
- **Lifecycle**: install -> validate manifest -> show permissions, admin
  approves -> start -> health (polling/heartbeat with timeouts; restart with
  backoff) -> stop -> uninstall.
- **Audit**: every state transition (install, approve, start, stop, failure,
  uninstall) writes an audit log entry.

## Consequences

- The SDK is a public contract; changes need human review and versioning
  (`manifestVersion`).
- First-party integrations (Docker, Proxmox) are built as plugins too, which
  keeps the model honest.
