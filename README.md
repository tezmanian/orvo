# Orvo

Self-hosted, plugin-based management UI for your homelab: Proxmox, Docker,
Kubernetes, Tailscale, WireGuard, UniFi and more - in one place, and able to
combine them ("add this LXC to my tailnet").

> **Status:** early skeleton. Nothing is usable yet. Work is tracked in GitHub
> issues and built ticket by ticket.

- What Orvo does: [SPEC.md](SPEC.md)
- How it is built: [ARCHITECTURE.md](ARCHITECTURE.md)
- Decisions: [docs/decisions](docs/decisions)
- Rules for contributors and coding agents: [AGENTS.md](AGENTS.md)

## Development

Requirements: Node.js >= 22.12, pnpm 10, Go >= 1.24.

```sh
pnpm install
pnpm check          # format, lint, typecheck, tests (Node + Go)
pnpm dev            # web on :3000, api on :4000
go run ./services/executor/cmd/executor   # executor on 127.0.0.1:4100
```

Health checks: `GET http://127.0.0.1:4000/api/health`,
`GET http://127.0.0.1:4100/health`.

## Security

Orvo controls your whole homelab. Never expose it to the internet; use it from
your LAN or through a VPN. See the security baseline in [SPEC.md](SPEC.md).
