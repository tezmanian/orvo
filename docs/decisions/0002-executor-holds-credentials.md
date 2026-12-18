# 0002 - The executor holds all credentials

## Status

Accepted

## Context

Orvo controls Docker hosts, Proxmox clusters, Kubernetes and network gear. Its
credentials are effectively root on the homelab. The web UI and the API depend
on hundreds of npm packages, and the npm ecosystem has seen repeated worm-style
supply-chain attacks that steal credentials at install or run time.

## Decision

1. Only `services/executor` (Go) stores and uses infrastructure credentials:
   Proxmox API tokens, Docker socket access, kubeconfigs, Tailscale and UniFi
   API keys, host-agent keys.
2. Credentials are encrypted at rest in the executor's data directory, never
   stored in the API database and never returned to the API (write-only from the
   API's point of view).
3. The executor offers a **fixed set of named actions** (e.g.
   `docker.container.restart`), never a generic command or HTTP proxy.
4. The API talks to the executor over **mutual TLS**; each agent/executor
   identity has its own key pair. No shared static secrets.
5. The executor **re-checks authorisation** for every request (user role and
   action allowlist). Destructive actions require a short-lived confirmation
   token that the API obtains only after the user confirmed in the UI.
6. The Docker socket is never mounted into web, api or plugin containers.

## Consequences

- A compromised npm dependency in web/api can at most trigger allowed actions as
  the logged-in user; it cannot read credentials.
- Every new integration needs executor work (Go), not just a TypeScript plugin.
- Plugins describe _what_ they want; the executor does it.
