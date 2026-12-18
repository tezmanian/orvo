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

Requirements: Node.js >= 22.13, pnpm 10, Go >= 1.24.

```sh
pnpm install
pnpm check          # format, lint, typecheck, tests (Node + Go)
pnpm dev            # web on :3000, api on :4000
go run ./services/executor/cmd/executor   # executor on 127.0.0.1:4100
```

Health checks: `GET http://127.0.0.1:4000/api/health`,
`GET http://127.0.0.1:4100/health`.

## Local development

```sh
pnpm install
cp .env.example .env     # all variables are documented in the file
pnpm --filter @orvo/plugin-sdk build
pnpm --filter @orvo/api build && pnpm --filter @orvo/api start
```

The API validates its configuration at startup and exits with a readable
message if a variable is missing or invalid. Orvo uses SQLite (ADR 0005): the
database is a file in the data directory (`./data`, relative to the repository
root). There is no database container; PostgreSQL support follows in a later
ticket. Note: the API reads real environment variables; export the values from
`.env` (e.g. `set -a; . ./.env; set +a`) before starting.

## Security

Orvo controls your whole homelab. Never expose it to the internet; use it from
your LAN or through a VPN. See the security baseline in [SPEC.md](SPEC.md).
