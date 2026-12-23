# Orvo

Self-hosted, plugin-based management UI for your homelab: Proxmox, Docker,
Kubernetes, Tailscale, WireGuard, UniFi and more - in one place, and able to
combine them ("add this LXC to my tailnet").

> **Status:** early skeleton. Nothing is usable yet. Work is tracked in GitHub
> issues and built ticket by ticket.

- What Orvo does: [SPEC.md](SPEC.md)
- How it is built: [ARCHITECTURE.md](ARCHITECTURE.md)
- Decisions: [docs/decisions](docs/decisions)
- Running Orvo with Docker Compose (quick install and update scripts, manual install, upgrade, backup, restore, LAN/Tailscale with TLS): [deploy/README.md](deploy/README.md)
- Installing the host agent (checksum-verified, never piped into a shell): [docs/host-agent.md](docs/host-agent.md)
- UniFi plugin (least-privilege account, executor configuration, TLS pinning): [docs/unifi.md](docs/unifi.md)
- Rules for contributors and coding agents: [AGENTS.md](AGENTS.md)

## Development

Requirements: Node.js >= 22.13, pnpm 10, Go >= 1.24.

```sh
pnpm install
pnpm check          # format, lint, typecheck, tests (Node + Go)
pnpm dev            # web on :3000, api on :4000
```

The executor serves mutual TLS only, see "First run" below.

Health check of the API: `GET http://127.0.0.1:4000/api/health`. It answers 200 with `db: "ok"`, or 503 with `status: "error"` and `db: "error"` when the database is unreachable.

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
ticket. The API applies pending database migrations (`apps/api/drizzle`) on start-up; to run them manually use `pnpm --filter @orvo/api db:migrate`, and after changing `schema.sqlite.ts` create a migration with `pnpm --filter @orvo/api db:generate` and commit it. `node:sqlite` is experimental in Node 22 and prints a warning at start-up (ADR 0005). Note: the API reads real environment variables; export the values from
`.env` (e.g. `set -a; . ./.env; set +a`) before starting.

## First login (admin account)

In the web UI open `http://127.0.0.1:3000/setup`, enter the setup token from the
API log, choose a username and a password (at least 12 characters) and scan the
QR code with an authenticator app. Afterwards `/login` takes username, password
and the 6-digit code. The same steps by hand:

On the first start, while no user exists, the API prints a one-time setup token
to its log (valid 60 minutes, `ORVO_SETUP_TOKEN_MINUTES`; after expiry restart
the API to get a new one). Create the admin with it, then log in and enrol
TOTP:

```sh
curl -X POST http://127.0.0.1:4000/api/auth/setup -H 'Content-Type: application/json' \
  -d '{"token":"<token from the log>","username":"admin","password":"<at least 12 characters>"}'
```

The endpoint is disabled as soon as a user exists. After `POST /api/auth/login`
only the enrolment endpoints work until `POST /api/auth/totp/enroll` (shows the
secret and otpauth URI once) and `POST /api/auth/totp/verify` succeeded. For
local development over plain http set `ORVO_COOKIE_SECURE=false` (the default
`true` marks the session cookie `Secure`; over plain http (e.g. LAN without TLS)
login does not work with `true`). Details: ADR 0010.

The web UI proxies `/api/*` to the API (`ORVO_API_URL`, server side only,
default `http://127.0.0.1:4000`), so the browser uses a single origin.
`ORVO_WEB_ORIGIN` of the API must equal the origin shown in the browser’s address
bar, otherwise state-changing requests fail with 403.

## First run (executor PKI)

The executor and the API talk over mutual TLS, so the executor PKI must exist
before either of them starts. From the repository root:

```sh
cd services/executor
go run ./cmd/executor init -data-dir ../../data/executor -export-dir ../../data/executor-client
go run ./cmd/executor serve -data-dir ../../data/executor   # https://127.0.0.1:4100
```

`-export-dir` writes the API client certificate and key plus the CA certificate
(never the CA key) to `data/executor-client`, which is where the API looks by
default (`ORVO_EXECUTOR_CLIENT_CERT`, `ORVO_EXECUTOR_CLIENT_KEY`,
`ORVO_EXECUTOR_CA_CERT`). `init` refuses to overwrite an existing PKI.

To rotate the API certificate: `executor rotate-client -data-dir ... -export-dir
...`, then restart the API. The old certificate is revoked immediately. Details:
[ARCHITECTURE.md](ARCHITECTURE.md).

## Security

Orvo controls your whole homelab. Never expose it to the internet; use it from
your LAN or through a VPN. See the security baseline in [SPEC.md](SPEC.md).
