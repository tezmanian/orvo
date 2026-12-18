# Orvo - Architecture

See [SPEC.md](SPEC.md) for goals and the security baseline. Decisions with their
reasoning are in [docs/decisions](docs/decisions).

## Components

```
 Browser
    │  HTTPS (LAN/VPN only)
    ▼
 ┌────────────────┐     ┌────────────────────────────┐     ┌──────────────────────┐
 │ apps/web       │────▶│ apps/api (NestJS)          │────▶│ services/executor    │──▶ Docker socket
 │ Next.js UI     │     │ auth, users, audit log,    │mTLS │ (Go)                 │──▶ Proxmox API
 │ no credentials │     │ plugin host, jobs          │     │ holds ALL credentials│──▶ Kubernetes API
 └────────────────┘     │ no infrastructure secrets  │     │ fixed action set     │──▶ Tailscale / UniFi
                        └──────────┬─────────────────┘     └──────────────────────┘
                                   │
                              PostgreSQL
```

| Path                  | Language          | Responsibility                                                             |
| --------------------- | ----------------- | -------------------------------------------------------------------------- |
| `apps/web`            | TypeScript, Next  | UI only. Renders core pages and generic plugin views. Calls the API.       |
| `apps/api`            | TypeScript, Nest  | Sessions, users/roles, audit log, plugin host, job queue, API for the UI.  |
| `packages/plugin-sdk` | TypeScript        | Plugin manifest schema and types shared by API and plugins.                |
| `plugins/*`           | TypeScript (any)  | Plugins (Docker, Proxmox, Tailscale, ...). Added by tickets.               |
| `services/executor`   | Go (stdlib first) | Credential vault and the only component that talks to infrastructure APIs. |

## Trust boundaries

1. **Browser → web/api**: session cookie (httpOnly, SameSite=strict), CSRF
   protection for mutating requests, 2FA for admins.
2. **api → executor**: mutual TLS with keys generated on first start. The
   executor authorises every request again (role + action allowlist) and
   requires a fresh confirmation token for destructive actions. A compromised
   npm dependency in web or api must not be able to read credentials.
3. **executor → upstream**: least-privilege tokens per integration.
4. **Plugins**: run as separate processes, talk to the core through a narrow
   API, and only get declared + approved permissions.

## Data

- PostgreSQL for users, sessions, audit log, plugin state and jobs (job queue on
  Postgres, e.g. pg-boss, so a homelab needs no extra Redis).
- Credentials are **not** in PostgreSQL; the executor stores them encrypted in
  its own data directory.

## Conventions

- Monorepo with pnpm workspaces; Node >= 22.12; TypeScript strict.
- Go module in `services/executor`, standard library first.
- Every package has `typecheck` and `test` scripts; root `pnpm check` runs
  everything (see [AGENTS.md](AGENTS.md)).
