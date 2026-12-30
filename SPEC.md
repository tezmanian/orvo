# Orvo - Product specification

Orvo is a self-hosted, plugin-based management UI for a **homelab**. One web
interface to operate Proxmox, Docker, Kubernetes and the services around them
(Tailscale, WireGuard, UniFi, ...), and to combine them - for example "add this
LXC container to my tailnet".

This file describes _what_ Orvo does. _How_ it is built is in
[ARCHITECTURE.md](ARCHITECTURE.md); individual decisions are in
[docs/decisions](docs/decisions).

## Audience and environment

- A homelab owner (one admin, optionally a few family members or friends with
  limited roles).
- Runs on one machine in the home network (LXC, VM or Docker host), reachable
  only from the LAN or a VPN such as Tailscale.
- Manages a handful to a few dozen hosts. Scale beyond ~50 hosts is a non-goal
  for now.

## Goals

1. **One place for daily operations**: see the state of all systems, start/stop
   things, read logs, open a console.
   The overview page shows one summary card per enabled plugin, plus "Needs
   attention" and "Recent actions".
2. **Everything is a plugin**: Docker, Proxmox, Kubernetes, Tailscale,
   WireGuard, UniFi, ... are plugins. The core knows no vendor.
3. **Plugins work together** through capabilities (see
   [ADR 0003](docs/decisions/0003-plugin-model.md)): a network plugin can act on
   any workload that offers the needed capability, without knowing whether it is
   a Docker container or a Proxmox LXC.
4. **Safe by default**: the tool effectively has root on the whole homelab, so
   security is a feature, not an afterthought (see below).
5. **Link out instead of rebuilding everything**: rarely used features link to
   the native UI (Proxmox, UniFi, ...) rather than being reimplemented.

## Non-goals (for now)

- Multi-tenant hosting, billing, customer self-service.
- Replacing Proxmox, Kubernetes or the UniFi controller. Orvo drives them
  through their APIs.
- Exposure to the public internet.
- High availability of Orvo itself.

## Planned plugins (roadmap order)

| Plugin     | First scope                                                                        |
| ---------- | ---------------------------------------------------------------------------------- |
| Docker     | Hosts, containers (read-only first), start/stop/restart, logs, compose             |
| Proxmox VE | Nodes, VMs, LXC, power actions, (later) create from template, snapshots            |
| Tailscale  | Devices, auth keys, "join tailnet" action for LXC and Docker workloads             |
| UniFi      | Sites, devices, clients, device restart (plugin in `plugins/unifi`, docs/unifi.md) |
| Kubernetes | Clusters (existing kubeconfig), namespaces, workloads, logs, scale/restart         |
| WireGuard  | Interfaces and peers on hosts with the Orvo host agent                             |

## Security baseline

These rules apply to every feature and every plugin:

- **Not internet-facing.** Services bind to localhost or the LAN; remote access
  is via VPN.
- **Authentication is mandatory**, with a second factor (TOTP or passkey) for
  the admin. No anonymous read access.
  Details (ADR 0010): the first admin is created with a one-time setup token
  from the API log (`POST /api/auth/setup`, valid 60 minutes by default,
  disabled once a user exists). Login needs password (Argon2id) and a TOTP
  code (RFC 6238); until TOTP enrolment is complete every endpoint except the
  enrolment endpoints answers 403. Sessions are server-side with an idle
  timeout (30 minutes) and an absolute timeout (12 hours), the cookie is
  `httpOnly`, `SameSite=Strict` and `Secure`. State-changing requests need a
  CSRF token and the web origin. Failed logins are rate limited per user and per
  IP with exponential backoff (HTTP 429). Roles: `viewer` < `operator` <
  `admin`; every endpoint is closed by default.
  Web UI: `/setup` (setup token, admin account, TOTP enrolment with a
  client-side QR code) and `/login` (password + code) are the only public
  pages; everything else redirects to `/login`. Redirect targets (`?next=`)
  are limited to same-origin paths. The CSRF token lives in memory only.
- **API to executor is mutual TLS only** (TLS 1.3, per-identity keys, deny list
  for revoked certificates, no shared static secrets).
- **Credentials live only in the executor** (Proxmox tokens, Docker socket,
  kubeconfigs, API keys), encrypted at rest (AES-256-GCM per entry, key file
  created by `executor init`). Web UI and API never see them; secrets are
  write-only and managed through the `credentials.entry.*` actions
  (ARCHITECTURE.md, "Credential store"). Admins manage them through
  `/api/credentials` (list, create, replace, delete with explicit
  `{confirm: true}`); responses contain metadata only and every change is
  audited without the secret. The web UI offers this under Settings > Credentials
  (list of metadata, add, replace secret, delete behind a confirmation dialog);
  secret fields are never pre-filled, stored or logged and are cleared after
  submit.
- **Proxmox read access.** The executor reads Proxmox VE with an API token from
  the vault (least-privilege role, `docs/proxmox-token-privileges.md`) over TLS
  with a CA or a pinned SHA-256 fingerprint, never unverified. Four read-only
  actions (`viewer`): `proxmox.cluster.status`, `proxmox.node.list`,
  `proxmox.guest.list` (VMs and LXC merged) and `proxmox.guest.status`
  (ARCHITECTURE.md, "Proxmox integration").
- **doco-cd access.** The executor reads and controls doco-cd (GitOps for
  Docker Compose) through its REST API with an API key from the vault
  (`dococd.apikey`; the key needs the doco-cd role `write` for the write
  actions), over TLS with a CA or a pinned SHA-256 fingerprint (plain http only
  for loopback IPs). Seven read-only actions (`viewer`): `dococd.api.health`,
  `dococd.run.list`, `dococd.run.get`, `dococd.project.list`,
  `dococd.project.get`, `dococd.job.list` and `dococd.syncwindow.list`. Six
  write actions (`operator`, audited): `dococd.project.start` and
  `dococd.poll.trigger` (not destructive; poll only for repositories listed in
  the endpoint's `pollRepositories`, by name) and `dococd.project.stop`,
  `.restart`, `.recreate` and `dococd.job.run` (destructive, parameter-bound
  confirmation; job.run only for jobs `dococd.job.list` returns). Docker
  contexts must be on a per-endpoint allowlist. An optional repository list
  hides runs and jobs of other repositories; project actions are then refused,
  because doco-cd projects have no repository. No project or stack deletes, no
  storage compaction, no Swarm stack actions (ARCHITECTURE.md, "doco-cd
  integration").
- **Proxmox power actions.** `proxmox.guest.start` (`operator`) and
  `proxmox.guest.shutdown`, `.reboot`, `.stop` (`operator`, destructive,
  parameter-bound confirmation) for VMs and LXC. The executor waits for the
  Proxmox task (bounded), is idempotent for start/stop and audits every call.
  They need the extra `VM.PowerMgmt` privilege, so the read-only token stays the
  default (`docs/proxmox-token-privileges.md`).
- **Proxmox plugin.** `plugins/proxmox` adds the views Nodes, Guests (status,
  CPU, RAM) and Guest detail, and the power actions with confirmation for
  destructive ones. The detail view has a text field `webUrl` for the native
  Proxmox UI; it is empty until the core can supply the base URL, and it is not
  clickable yet. The plugin does not provide `container.exec` (no `pct exec`
  in the REST API) or `container.device.attach` (root-only in Proxmox), so
  actions that require them are not offered for Proxmox guests.
- **Docker through the API.** `/api/docker/hosts` lists the executor's Docker
  endpoints; containers can be listed and inspected (`viewer`) and started,
  stopped and restarted (`operator`). Stop and restart need a one-time
  confirmation token from `POST .../:id/confirmations`, sent in the body; all
  mutating calls are audited without the token (ARCHITECTURE.md, "Docker REST
  API"). Container logs can be followed live as Server-Sent Events (`viewer`;
  ARCHITECTURE.md, "Container log stream (SSE)").
  The web UI offers this under Workloads (`/docker`): a host selector, a container table
  (name, image, status, uptime, ports) with search and status filter, a detail
  drawer (state, mounts, networks, labels) and live logs. Start, stop and
  restart buttons are shown to `operator`/`admin` only (the API enforces the
  role regardless); stop and restart ask for confirmation in a dialog first
  (ARCHITECTURE.md, "Docker page (web)").
- **Explicit actions only.** No generic "run any command" endpoint, neither in
  the API nor in the executor.
- **Destructive actions need confirmation** (UI dialog). The executor re-checks
  role and a short-lived (60 s), single-use confirmation token bound to user,
  action, target and action params (ARCHITECTURE.md, "Action registry").
- **Everything that changes state is audited** (who, what, target, result),
  including denials and issued confirmation tokens; the executor keeps its own
  action log without parameter values or secrets. Entries never contain
  secrets (key-based redaction), are readable by admins only (`GET /api/audit`)
  and are kept for `ORVO_AUDIT_RETENTION_DAYS` days (default 365), then
  deleted by a daily cleanup.
- **Signed agent releases.** The host agent installer verifies an SSH signature
  of `SHA256SUMS` (pinned public key, fail closed) before the checksum and
  before any change to the system (docs/host-agent.md).
- **Least privilege** for all upstream credentials (scoped Proxmox API tokens,
  Kubernetes RBAC roles, read-only UniFi users where possible).
- **Deployment baseline.** The supported install is `deploy/compose.yml`
  (ADR 0014): only the web UI publishes a port, by default on `127.0.0.1`;
  api and executor are on internal networks; only the executor mounts the
  Docker socket; all containers are non-root, read-only and drop all
  capabilities; images contain no secrets and base images are pinned by digest.
  Backups cover the SQLite database and the executor data directory, with the
  credential key stored separately.
- **Fail-fast configuration.** The API validates all environment variables at
  startup and refuses to start on invalid values; the data directory is 0700.
- **Plugins are isolated** and only get the permissions their manifest declares
  and the admin approved. Manifest v1 and the plugin protocol are specified in
  ADR 0003; action forms have no `secret` field type (use `credentialRef`).
- **Plugin approval.** Plugins in `plugins/*` are found by a scan (start-up and
  `POST /api/plugins/rescan`), their `manifest.json` is validated and every new
  plugin waits for an admin decision, even if it asks for no permissions. Only
  approved plugins can be enabled; a changed permission set invalidates the
  approval. Endpoints (admin only, CSRF, audited): `GET /api/plugins`,
  `GET /api/plugins/:id`, `POST /api/plugins/:id/{approve,deny,enable,disable}`,
  `POST /api/plugins/rescan`.
- **Plugin processes.** Enabled, approved plugins run as own processes (stdio,
  clean environment without credentials). The core checks them with health
  polling, restarts crashed plugins with growing delays and marks a plugin
  `failed` after repeated failures; a plugin crash never stops the core. The
  status (`stopped`, `starting`, `running`, `unhealthy`, `backoff`, `failed`) is part
  of the plugin responses. Start, stop, failure, restart and give-up are audited
  (`plugin.start`, `plugin.stop`, `plugin.failure`, `plugin.restart`,
  `plugin.failed`). Plugins are not sandboxed yet (ARCHITECTURE.md).
- **Plugin actions.** The core resolves the actions of a resource from the
  capabilities of enabled, running plugins: an action is offered only if every
  capability it requires is provided by an enabled, running plugin (it
  disappears when that plugin is disabled or crashes). Endpoints:
  `GET /api/plugin-registry/plugins` (viewer: status and navigation),
  `GET /api/resources/:kind/:id/actions` (viewer) and
  `POST /api/resources/:kind/:id/actions/:action` (operator). The body is
  validated against the action's input schema, destructive actions need
  `confirm: true`, and each call (also each rejection) is audited as
  `plugin.action_invoke` with field names only. Plugins reach the executor only
  through fixed, scoped actions on behalf of the invoking user (ARCHITECTURE.md);
  there is no endpoint for arbitrary commands or HTTP requests.
- **Generic resource lists and logs.** `GET /api/resources/:kind` (viewer;
  optional filter `?host=&all=`) returns `{ items }` from the running, enabled
  plugin that declares the kind and holds `resources.read`; without such a
  plugin the list is empty. Items contain `id` and the columns of the plugin's
  table view only. `GET /api/resources/:kind/:id/logs` (viewer, SSE with the
  events of the Docker log route) exists for kinds the core knows a stream
  action for (`docker.container`) and only while a running, enabled plugin
  provides `container.logs` for them (otherwise 404). Both Docker log routes
  share one stream limiter (4 per session, 32 global). `/api/docker/*` stays
  until the Docker module is removed.

  ```
  (new, valid) -> pending-approval --approve--> approved --enable--> enabled
        |               |  ^  deny                |  ^                 |
        |               v  |                      |  +---disable------+
        |            disabled <--------disable----+     (enable again)
        v
     invalid  (bad manifest, cross-plugin error, directory gone = missing)

  Changed permissions on any scan: approved/enabled/disabled -> pending-approval
  ```

## Glossary

- **Core**: web UI + API + plugin host. Vendor-neutral.
- **Executor**: Go service that holds credentials and performs actions.
- **Host agent**: small Go program on a host for things that have no API, e.g.
  WireGuard configuration. It connects to the executor itself (mTLS, pull),
  is enrolled with a one-time token and only runs fixed actions (ADR 0013).
  Read-only WireGuard queries `wireguard.interface.list` and `wireguard.peer.list`
  return parsed, validated fields only; private and preshared keys never leave
  the agent. `wireguard.peer.add` (operator) creates a peer with a fresh key
  pair, adds it to the interface and to its config file and returns the private
  key and the client `.conf` exactly once; `wireguard.peer.remove` (admin,
  destructive, confirmation bound to host, interface and public key) deletes a
  peer. Both are audited with host, interface, public key and allowed IPs only;
  the private key is never logged, audited or stored.
  Plugins reach these four actions through the API's executor broker with a
  narrow scope (the host and interface of the invoked resource; `peer.add` on an
  interface resource, `peer.remove` only on the peer itself and only with
  `confirm: true`). The confirmation token never reaches the plugin; the add
  result goes to the caller only and is not kept by the API.
  Admins create enrolment tokens, see enrolled agents and revoke them under
  Settings > Agents (admins only, revoking needs a confirmation).
  Lives in `services/agent`; installation: [docs/host-agent.md](docs/host-agent.md).
- **Plugin management**: admins review requested permissions and approve, enable and
  disable plugins under Settings > Plugins (approval needs a confirmation dialog
  that lists the permissions). Plugins do not add sidebar entries.
- **Web navigation**: a fixed sidebar by resource type (Overview, Workloads,
  Hosts, Network; Activity and Settings at the bottom) plus a "Search or jump"
  button (Ctrl/Cmd+K, palette to follow). The source (e.g. Docker host) is a
  filter on the page, not a menu entry. Credentials, Agents and Plugins are
  linked from Settings.
- **Resource**: something a plugin manages, e.g. `docker.container`,
  `proxmox.lxc`.
- **Capability**: something a plugin can do with a resource, e.g.
  `container.exec`. Other plugins can require capabilities.
- **Action**: a user-visible operation, e.g. "Add to Tailscale".
