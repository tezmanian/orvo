# 0003 - Plugin model with capabilities

## Status

Proposed - the manifest draft is in `packages/plugin-sdk`; the plugin host
ticket finalises this record.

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

## Consequences

- The SDK is a public contract; changes need human review and versioning
  (`manifestVersion`).
- First-party integrations (Docker, Proxmox) are built as plugins too, which
  keeps the model honest.
