| `unifi.device.restart` | `site`, `mac` (both required) | `site`, `mac`, `action: "restart"`, `state: "restarting"` |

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
                   SQLite (default) / PostgreSQL (later)
```

| Path                  | Language          | Responsibility                                                                         |
| --------------------- | ----------------- | -------------------------------------------------------------------------------------- |
| `apps/web`            | TypeScript, Next  | UI only. Renders core pages and generic plugin views. Calls the API.                   |
| `apps/api`            | TypeScript, Nest  | Sessions, users/roles, audit log, plugin host, job queue, API for the UI.              |
| `packages/plugin-sdk` | TypeScript        | Plugin manifest v1 (zod + JSON Schema) shared by API and plugins.                      |
| `plugins/*`           | TypeScript (any)  | Plugins (Docker, Proxmox, Tailscale, ...). `plugins/docker`, `unifi`, `proxmox` exist. |
| `services/executor`   | Go (stdlib first) | Credential vault and the only component that talks to infrastructure APIs.             |
| `services/agent`      | Go (stdlib only)  | Host agent: enrols once, then runs fixed host actions for the executor.                |

### Web app shell

- **Single origin**: a route handler (`src/app/api/[...path]`,
  `src/lib/api-proxy.ts`) proxies `/api/*` to `ORVO_API_URL` (server-side
  variable, default `http://127.0.0.1:4000`). The variable is read per request:
  a Next.js `rewrites()` entry is evaluated at build time and would bake the
  URL into the container image (ADR 0014). The handler only forwards paths
  below `/api/` to that fixed host. The browser only uses
  relative URLs; `Origin` and `Cookie` are passed through, so the API's origin
  check works as long as `ORVO_WEB_ORIGIN` equals the browser origin.
- **API client** (`src/lib/api`): fetch wrapper (`client.ts`) that sends
  `x-csrf-token` on state-changing methods, keeps the token in memory only,
  reloads it once via `/auth/me` after a `csrf_rejected`, maps failures to typed
  errors (`errors.ts`) and validates every response with zod (`schemas.ts`).
  `auth.ts` wraps the `/auth/*` endpoints.
- **Route protection**: pure logic in `src/lib/route-protection.ts`. `src/proxy.ts`
  only checks that the session cookie exists (convenience); the real check is
  `GET /api/auth/me` from the server components (`(app)/layout.tsx`, login and
  setup pages). Users with pending TOTP enrolment are sent to `/setup`.
- **UI**: shadcn/ui components in `src/components/ui`, dark theme by default,
  sidebar built from the fixed `coreNavigation` (passed as props): Overview,
  Workloads, Hosts, Network, and pinned at the bottom Activity and Settings.
  Plugins never append sidebar entries; their views appear inside the fixed
  sections, and the source (e.g. the Docker host) is a filter on the page
  (decision of #67). Credentials, Agents and Plugins are reached via Settings.
  Hosts, Network and Activity are empty placeholder pages for now. The topbar
  has a "Search or jump" button (Ctrl/Cmd+K hint) that is only a shell until the
  command palette exists.

## Trust boundaries

1. **Browser → web/api**: session cookie (httpOnly, SameSite=strict), CSRF
   protection for mutating requests, 2FA for admins.
2. **api → executor**: mutual TLS (TLS 1.3) with keys from `executor init`
   (see "mTLS between API and executor" below). The
   executor authorises every request again (role + action allowlist) and
   requires a fresh confirmation token for destructive actions. A compromised
   npm dependency in web or api must not be able to read credentials.
3. **executor → upstream**: least-privilege tokens per integration.
4. **Plugins**: run as separate processes, talk to the core through a narrow
   API (JSON-RPC 2.0, see ADR 0003), and only get declared + approved
   permissions. The manifest JSON Schema is
   `packages/plugin-sdk/schema/manifest.v1.schema.json`.

## Data

- One relational database for users, sessions, audit log, plugin state and
  jobs. **SQLite** (one file, WAL mode) is the default; **PostgreSQL** support
  is planned for larger or shared installs (ADR 0005).
- All database access goes through repositories in `apps/api/src/db`, written
  against a portable subset of SQL so a second dialect can be added without
  touching feature code (rules in ADR 0005).
- Jobs use a small job table behind a `JobQueue` interface (no Redis).
- Layout: `apps/api/src/db` holds the connection (`node:sqlite` via Drizzle, WAL,
  foreign keys on, busy timeout; the file is created with mode 0600), the schema
  (`schema.sqlite.ts`: `users`, `sessions`, `audit_log`, `jobs`, `plugins`), repository
  interfaces with SQLite implementations (`UserRepository`, `SessionRepository`,
  `AuditLogRepository`, `JobQueue`, `PluginRepository`) and the `DbModule`. Drizzle is imported only
  inside this directory.
- Migrations are generated with `pnpm --filter @orvo/api db:generate` and
  committed under `apps/api/drizzle/`. The API applies pending migrations
  automatically and idempotently on start-up (folder resolved relative to the
  package, not the cwd); `pnpm --filter @orvo/api db:migrate` does the same
  manually.
- `GET /api/health` returns `200 {"status":"ok","service":"api","db":"ok"}`. If
  the database check (`SELECT 1`) fails it returns `503
{"status":"error","service":"api","db":"error"}` so container health checks
  fail.
- Credentials are **not** in the database; the executor stores them encrypted
  in its own data directory.

## Authentication and authorisation

Implemented in `apps/api/src/auth` (ADR 0010). Only `index.ts` is the public
surface: `AuthModule`, `AuthGuard`, `RolesGuard`, `@Public()`, `@Roles()`, the
`AuthenticatedUser` request type and the role helpers. Other modules must reuse
them and never add their own guards.

**Request pipeline** (global guards, in this order):

1. `AuthGuard`: valid session cookie, else 401. Everything is closed by default;
   only `@Public()` endpoints (health, `setup`, `login`) skip it.
2. TOTP enrolment complete, else 403 `totp_enrollment_required`. Only endpoints
   marked `@AllowPendingTotp()` (`me`, `logout`, `totp/enroll`, `totp/verify`) work before.
3. CSRF for POST/PUT/PATCH/DELETE: header `X-CSRF-Token` and `Origin` equal to
   `ORVO_WEB_ORIGIN`, else 403.
4. `RolesGuard`: `@Roles(...)` with the hierarchy viewer < operator < admin
   (`@Roles('operator')` = operator or admin). Without `@Roles()` any signed-in,
   enrolled user may call the endpoint.

**Endpoints** (`/api/auth`): `POST setup`, `POST login`, `POST logout`, `GET me`,
`POST totp/enroll` (returns secret and otpauth URI once), `POST totp/verify`.
All bodies are validated with zod; errors list field paths and rules, never values.

**Components**: `PasswordService` (Argon2id via `@node-rs/argon2`, unknown users get
a dummy verification), `TotpService` + `totp.ts` (RFC 6238, window +-1 step, the last
accepted step is stored per user to reject replays atomically), `SecretBox`
(AES-256-GCM, key file `<ORVO_DATA_DIR>/secret.key` with mode 0600, secret bound to the
user id), `SessionService` (256-bit random token, only its SHA-256 hash is stored in
`sessions`, idle timeout via `last_seen_at`, absolute timeout via `expires_at`, new token
on every login), `CsrfService` (token = HMAC of the session token hash with a key derived
from the secret key, so it is session-bound and can be re-delivered by `GET /auth/me`),
`BootstrapService` (one-time setup token, hash kept in memory, expires, logged once),
`InMemoryLoginThrottle` (5 free failures, then 1 s doubling up to 15 min, per user and per
client IP; the IP is taken from the socket only, so behind a reverse proxy all clients share
one IP).

**Audit** (`apps/api/src/audit`, ADR 0012): `AuditService.record({ actor, action, target, result, details })`
is the only writer of `audit_log`; `details` always pass through `redactSecrets` (values of
secret-like keys become `[REDACTED]`). A global `AuditInterceptor` audits every POST/PUT/PATCH/DELETE
handler by default (success, or failure with the HTTP status; body key names only, never values);
`@SkipAudit('reason')` opts out, `@Audit({ action, targetType })` tunes the entry. Guard denials
(401/403) are written by `AuditDenialFilter` as `access.denied`. Writes fail open (logged loudly,
counted in `AuditService.writeFailures`). The auth endpoints skip the default entry because
`AuthService` writes its own: setup, login (success/failure/rate limit), logout and TOTP enrolment,
without passwords, codes or tokens (attempted usernames are not stored). `GET /api/audit` (admin
only) reads the log with `limit`/`offset`, `actor`, `action` (exact or `prefix.*`), `from` and `to`.
`AuditRetentionService` deletes entries older than `ORVO_AUDIT_RETENTION_DAYS` (default 365) at
startup and then daily, in batches, and records `audit.retention.cleanup`.

## Configuration

`apps/api` reads its configuration from environment variables once at startup
(`apps/api/src/config`, validated with zod; fail fast with a readable error and
exit code 1). Other code gets the config injected, never `process.env`.
Variables (see `.env.example`): `ORVO_API_HOST` (127.0.0.1), `ORVO_API_PORT`
(4000), `ORVO_DATA_DIR` (./data), `ORVO_PLUGINS_DIR` (`<repo>/plugins`), `DATABASE_URL` (`file:<ORVO_DATA_DIR>/orvo.db`,
SQLite only), `ORVO_WEB_ORIGIN` (http://127.0.0.1:3000), `ORVO_EXECUTOR_URL`
(https://127.0.0.1:4100, https only; `http://` is rejected),
`ORVO_COOKIE_SECURE` (true; `false` only for local plain-http development),
`ORVO_SESSION_IDLE_MINUTES` (30), `ORVO_SESSION_MAX_HOURS` (12),
`ORVO_SETUP_TOKEN_MINUTES` (60), `ORVO_AUDIT_RETENTION_DAYS` (365), `ORVO_EXECUTOR_CLIENT_CERT`, `ORVO_EXECUTOR_CLIENT_KEY` and
`ORVO_EXECUTOR_CA_CERT` (default `<ORVO_DATA_DIR>/executor-client/{api-client.crt,api-client.key,ca.crt}`). Relative paths resolve against the
repository root. The data directory is created with mode 0700; an existing,
more open directory only triggers a warning. Error messages never contain the
value of `DATABASE_URL`.

## mTLS between API and executor

The executor serves **HTTPS only** (TLS 1.3, standard library `crypto/tls`) and
requires a client certificate signed by its own CA. There is no plain-HTTP mode
and no fallback: without a valid PKI the executor does not start. It binds to
`127.0.0.1:4100` unless `ORVO_EXECUTOR_ADDR` says otherwise (ADR 0008).

**Files** (executor data directory, `ORVO_EXECUTOR_DATA_DIR` or `-data-dir`,
default `./data/executor`; PKI in the `pki/` subdirectory, directory 0700,
files 0600, written atomically):

| File                               | Content                                                          |
| ---------------------------------- | ---------------------------------------------------------------- |
| `ca.crt`, `ca.key`                 | Local ECDSA P-256 CA. The CA key never leaves this directory.    |
| `server.crt`, `server.key`         | Server certificate (SAN `127.0.0.1`, `::1`, `localhost`, `-san`) |
| `api-client.crt`, `api-client.key` | Client certificate of the API (CN/SAN `orvo-api`, clientAuth)    |
| `revoked.json`                     | Deny list: serial, CN and time of revoked client certificates    |

**Commands**

- `executor init [-data-dir D] [-san a,b] [-export-dir E] [-force]` creates the
  PKI. It refuses to overwrite an existing PKI; `-force` replaces it and
  invalidates every issued certificate.
- `executor rotate-client [-data-dir D] [-export-dir E]` issues a new API client
  certificate and puts the old serial on the deny list.
- `-export-dir` copies `api-client.crt`, `api-client.key` and `ca.crt` (never
  `ca.key`) to a target directory, so the API paths can be filled without
  manual copying.
- `executor serve` (default) runs the server.

**Checks.** At start-up the executor checks the mode of the PKI directory and
the private keys and refuses to start if they are accessible by group or
others. The deny list is re-read on every handshake **and** on every request
(identity middleware), so a revocation applies without a restart and also to
kept-alive connections. A missing or defective deny list denies everything
(fail closed). TLS session resumption is disabled so every connection is
verified.

**Identity in handlers.** The middleware stores the CN, DNS SANs and serial of
the verified client certificate as `identity.Identity` in the request context
(`identity.FromContext`) and logs them with each request, for authorisation and
audit. No secrets are logged.

**API side.** `ExecutorClient` (`apps/api/src/executor`) is a NestJS provider
based on `node:https` with `cert`, `key` and `ca` read from
`ORVO_EXECUTOR_CLIENT_CERT`, `ORVO_EXECUTOR_CLIENT_KEY` and
`ORVO_EXECUTOR_CA_CERT`, `minVersion: TLSv1.3` and `rejectUnauthorized: true`.
Missing or unreadable files stop the API at startup with a readable message.
The client has narrow typed methods (currently `health()`), no generic request
method. The files are read once: **after `executor rotate-client` the API must
be restarted** to load the new certificate (no hot reload yet).

**Accepted risk.** The client key is readable by the API process; a compromised
API can use it, but only to trigger actions the executor allows (ADR 0002).
Enrolment of host agents is described in [Host agents](#host-agents-registry-enrolment-and-agent-listener).

## Host agents: registry, enrolment and agent listener

Implements ADR 0013 in `services/executor` (`internal/agentreg`, `internal/pki`).
The agent program is described under "The agent program" below, the admin API
routes and the UI under "Agent administration (API and web)". The install script
with the systemd unit is a separate ticket.

**Listener.** A second `http.Server` (TLS 1.3, session tickets off), disabled
unless `ORVO_EXECUTOR_AGENT_ADDR` is set or `executor serve -agent-listener` is
given. Default address `127.0.0.1:4101`; any non-loopback address also needs
`ORVO_EXECUTOR_AGENT_ALLOW_LAN=true`. An invalid address stops the executor.

| Endpoint                          | Auth               | Purpose                                        |
| --------------------------------- | ------------------ | ---------------------------------------------- |
| `POST /agent/v1/enrol`            | server TLS + token | exchange token + CSR (PEM) for a certificate   |
| `GET /agent/v1/jobs`              | mTLS (agent cert)  | long poll (25 s), `200` job or `204` none      |
| `POST /agent/v1/jobs/{id}/result` | mTLS (agent cert)  | upload `{"ok":bool,"data":{...}}` (max 64 KiB) |

**Enrolment.** `agents.token.create` (admin) returns a one-time token once: 32
random bytes, valid 15 minutes, usable once, at most 10 open. The registry
`<data-dir>/agents.json` (0600, atomic writes, fail closed on bad mode or
content) stores only its SHA-256 hash. The consumption is persisted before the
certificate is issued. Wrong, unknown, expired and used tokens give the same
error. The endpoint takes at most 16 KiB, strict JSON, 10 attempts per minute
per source IP and 60 per minute overall. The executor takes only the ECDSA
P-256 public key from the CSR; CN `orvo-agent-<id>`, organisation `Orvo-Agent`,
URI SAN `urn:orvo:agent:<id>` and `clientAuth` are set by the executor (no DNS
SAN `orvo-api`). Only the signer in `internal/pki` holds the CA key.

**Separation.** The API listener rejects agent certificates and the agent
listener rejects everything that is not an agent certificate of a known, not
revoked agent, both at the handshake and on every request.

**Revocation.** `agents.agent.revoke` (admin, destructive, confirmation token) puts the
certificate serial on `pki/agent-revoked.json` (re-read on every handshake and
request, like ADR 0008), marks the agent revoked and ends its waiting polls and
open jobs. A missing or defective list denies everything.

**Actions.** `agents.token.create`, `agents.agent.list`, `agents.agent.revoke` (admin) and
`host.system.info`, `host.service.status`, `wireguard.interface.list`,
`wireguard.peer.list` (viewer, target = agent ID), `wireguard.peer.add`
(operator) and `wireguard.peer.remove` (admin, destructive). The
`unit` parameter of `host.service.status` must be on the allowlist
`<data-dir>/agent-services.json` (`{"units":["sshd.service"]}`, default empty =
everything rejected; mode must not allow group/other writes). Agent answers are
checked against a fixed schema (`os`, `kernel`, `uptimeSeconds`; `unit`,
`activeState`, `subState`). Per agent at most 8 queued and 16 open jobs; a
job waits 30 s for an answer (`upstream_unavailable` if the agent does not
poll). Enrolment attempts are written to the audit log, never the token.
The `interface` parameter of the two WireGuard actions must be a valid Linux
interface name (`^[A-Za-z0-9_=+.][A-Za-z0-9_=+.-]{0,14}$`, not `.`/`..`); it is
optional for `wireguard.interface.list`. Their answers are validated again
strictly (`internal/agentreg/wireguard.go`): public keys are base64 of 32
bytes, endpoints `host:port` IPs, allowed IPs canonical CIDRs, counters bounded,
and any unknown field (such as a key field) makes the whole answer
`ErrInvalidResult`.

`wireguard.peer.add` takes `interface`, `allowedIps` (comma separated, at most 8
canonical CIDRs, no default route) and optional `endpoint`; the executor checks
them again and forwards `allowedIps` as a list. Its answer must have exactly
`interface`, `publicKey`, `allowedIps`, `privateKey`, `config` and match the
request; the type `WireGuardPeerAdded` redacts itself in `fmt` and `slog`.
`wireguard.peer.remove` takes `interface` and `publicKey` and is destructive:
the confirmation token (ADR 0009) is bound to user, action, target (agent ID,
that is the host) and the digest of the params (interface and public key), so a
token for another host, interface or key is refused and consumed. Its answer is
exactly `{"removed":true}`. Audit details (`interface`, `public_key`,
`allowed_ips`) are the only params-derived fields in the audit entry; the
result, in particular the private key and the config, is never audited or
logged. The hub keeps a job only until it completes, times out or the agent is
revoked; a late answer finds no job and is dropped.

### Agent administration (API and web)

**API routes** (`apps/api/src/agents`, `@Roles('admin')`). Narrow `ExecutorClient`
methods (`createAgentToken`, `listAgents`, `revokeAgent`) call
`agents.token.create`, `agents.agent.list` and `agents.agent.revoke`; `user` and
`role` come from the session, never from the body. Response schemas mirror
`internal/agentreg/actions.go` and fail closed.

| Route                     | Body                         | Answer                                                               |
| ------------------------- | ---------------------------- | -------------------------------------------------------------------- |
| `GET /api/agents`         | none                         | `{agents: [{id, name, status, enrolledAt, revokedAt?}], openTokens}` |
| `POST /api/agents/tokens` | `{name}`                     | `{name, token, expiresAt}` (201)                                     |
| `DELETE /api/agents/:id`  | `{confirm: true}` (required) | `{revoked: true}`                                                    |

Bodies are validated with zod (`.strict()`, name pattern of the executor, agent
ID = 32 hex characters). The plaintext enrolment token appears exactly once, in
the response of `POST /api/agents/tokens` (`Cache-Control: no-store`); it is not
logged, not part of audit details or error texts. Revoke without `confirm: true`
is answered with 400 before the executor is contacted; with it the client
requests a confirmation token first (like credential delete). Executor errors
are mapped to fixed texts per code.

**Audit.** `AgentsService` writes exactly one entry per token creation and
revocation (`agents.token_create`, `agents.revoke`; target `agent`; details
`name`, `status`, `code`; result `success`/`failure`), never the token or the
confirmation token. A failed audit write does not fail the request (ADR 0012).

**Web.** Settings > Agents (`/settings/agents`, admins only) lists agents with
status, enrolment and revocation time and the number of open tokens. A new token
is shown once with its expiry time and a copy button; it is held only in
component state, dropped on "Done" or when leaving the page, and never put into
URLs, storage or logs. Revoking needs a confirmation dialog; the request is
sent only after the explicit click.

### The agent program (`services/agent`)

A separate Go module (standard library only) with two subcommands: `agent
enrol` (once) and `agent run` (as a service). It holds exactly one credential,
its own client certificate; there is no infrastructure token on the host.

- **Enrolment.** The token is read from `-token-file`, stdin (`-`) or
  `ORVO_AGENT_TOKEN`, never from an argument, and never logged. The trust
  anchor is the CA file (`-ca-file`, the default) or the SHA-256 fingerprint of
  the CA (`-ca-fingerprint`). In fingerprint mode the first handshake uses
  `InsecureSkipVerify` only to receive the chain; `VerifyPeerCertificate`
  then requires a CA certificate with exactly that fingerprint (constant-time
  comparison) in the chain and verifies the server certificate against that CA
  alone, including the host name. Without a match the connection is aborted
  before the token is sent. This needs the executor to send its CA in the TLS
  chain; otherwise use the CA file. The key (ECDSA P-256) is generated locally,
  only a CSR is sent. The answer is validated (certificate matches the key,
  signed by the anchor, `clientAuth` only, URI SAN `urn:orvo:agent:<id>` equals
  `agentId`) before anything is written. An existing `agent.crt` is never
  overwritten.
- **State directory** (0700): `agent.key`, `ca.crt`, `agent-id`, `agent.crt`
  (all 0600, written atomically, certificate last). Loading fails closed if a
  file or the directory is accessible by group or others.
- **Run loop.** mTLS with TLS 1.3 only and the executor CA as the only root.
  `GET /agent/v1/jobs` (long poll, 204 = poll again), one fixed action per job,
  `POST /agent/v1/jobs/{id}/result` (at most 64 KiB). Errors back off
  exponentially with jitter from 1 s to 60 s, reset after a success. A `403`
  (certificate revoked or unknown) ends the process with exit code 3 instead of
  retrying. SIGTERM/SIGINT stop it cleanly.
- **Actions.** A fixed set: `host.system.info` (OS from `/etc/os-release`, kernel
  from `/proc`, uptime from `/proc/uptime`) and `host.service.status`. Unknown
  actions are answered with an error result without running anything. A unit
  must match the unit name pattern (no leading `-`) **and** be on the local
  allowlist `units` of the agent configuration (second line of defence next to
  the executor's allowlist; empty = everything rejected).
  The four `wireguard.*` actions are described below.
- **Exec paths.** `internal/actions/runner.go` calls
  `/usr/bin/systemctl show --no-pager --property=ActiveState,SubState -- <unit>`
  directly (no shell, environment `LC_ALL=C`, 5 s timeout, 4 KiB output);
  `internal/wireguard/runner.go` is the only other one (`/usr/bin/wg`). A
  source test fails if `os/exec` appears anywhere else, if shell strings
  appear, or if the registry contains other than the fixed actions. A string
  check also fails on `genkey`, `private-key`, `preshared-key` and `wg-quick`.
  Exactly four argument forms can be started: `systemctl show`,
  `wg show <iface> dump`, `wg set <iface> peer <pubkey> allowed-ips <cidrs>` and
  `wg set <iface> peer <pubkey> remove`.
- **WireGuard read actions.** `wireguard.interface.list` (optional `interface`;
  without it every interface of the optional allowlist
  `wireguardInterfaces`) and `wireguard.peer.list` (`interface` required).
  `internal/wireguard` runs `/usr/bin/wg show <iface> dump` (no shell, 5 s,
  256 KiB output, stderr discarded) only when such an action arrives. The
  interface name is validated (Linux ifname rules, at most 15 bytes) and
  checked against the allowlist **before** a process starts. The dump parser
  skips the private key and the preshared keys by position, so they are never
  converted, stored, logged or returned; the output buffer is wiped after
  parsing. The result consists of fixed, validated fields (public key, listen
  port, fwmark, peer count; endpoint, allowed IPs, handshake, transfer,
  keepalive). Any malformed line gives the generic error `action failed`.
  `wg show` needs `CAP_NET_ADMIN` and netlink sockets: the installer grants
  them only through the optional drop-in `--enable-wireguard`, a deliberate
  and narrow exception to the empty capability set of ADR 0013.
- **WireGuard peer actions.** `wireguard.peer.add` and `wireguard.peer.remove`
  (same allowlist and name checks, all values validated before any process).
  Keys: `GenerateKeyPair` (`crypto/ecdh` X25519, private key as `[]byte`, wiped
  after use), `ValidPublicKey` (base64, 32 bytes), allowed IPs as canonical CIDRs
  (`netip`, at most 8, no default route). `wg set` gets only the public key and
  the CIDRs. **Config editor** (`internal/wireguard/config.go`): reads
  `<dir>/<iface>.conf` (default `/etc/wireguard`, `O_NOFOLLOW`, path from the
  validated name only), adds or removes whole `[Peer]` sections (only
  `PublicKey` and `AllowedIPs` are written, never a private or preshared key)
  and leaves all other bytes untouched. Strict parser: unknown sections, stray
  lines, a `[Peer]` without exactly one valid `PublicKey`, NUL, lone CR or mixed
  line endings are errors, not guesses. Write: `<iface>.conf.bak` (0600), temp
  file in the same directory (0600), fsync, rename, fsync of the directory.
  **Order:** validate, key pair, config (with backup), `wg set`; if `wg set`
  fails the config is restored from memory (`ErrManualCheck` if that fails
  too). A crash between the two steps leaves file and runtime out of step; there
  is no two-phase commit. **Secret handling:** the answer of `peer.add`
  (`AddResult`) serialises the private key and the client config once from byte
  buffers that are wiped after marshalling; the client does not retry or cache
  results (a failed send drops it); error texts are generic. The key is still
  a Go string in the executor and API, so copies can stay in memory until
  overwritten by the garbage collector (documented residual risk). Systemd: the
  `--enable-wireguard` drop-in adds `ReadWritePaths=-/etc/wireguard`, a
  deliberate exception to ADR 0013 (see `docs/host-agent.md`, which also
  explains the file permissions the operator has to set).

#### Installation of the agent

`scripts/install-agent.sh` installs the agent; `docs/host-agent.md` is the
step-by-step guide. The script verifies the SHA-256 checksum of the binary
against `SHA256SUMS` before it changes anything (a missing entry or a mismatch
aborts). Before that it verifies the SSH signature of `SHA256SUMS`
(`ssh-keygen -Y verify`, namespace `orvo-agent-release`, principal
`orvo-release`, `SHA256SUMS.sig`) against the public key pinned in the script
(same lines as `release/allowed_signers`); a missing or invalid signature, a
placeholder key, a missing `ssh-keygen` or OpenSSH older than 8.0 abort
(fail closed). `--insecure-skip-signature` exists for local tests only (needs
`--binary`, `--sums` and `--prefix`). `scripts/sign-agent-release.sh` creates
and verifies the signature, accepts downloads over https only (`curl --proto '=https'`, private
temporary directory) and is never meant to be piped into a shell. It creates
the user `orvo-agent`, the state directory (0700), the configuration (0640),
and a hardened systemd unit (`NoNewPrivileges`, `ProtectSystem=strict`,
`ReadWritePaths=/var/lib/orvo-agent`, empty capability set, `@system-service`
syscall filter, `AF_UNIX` kept for `systemctl show`). The token comes from a
`0600` file or stdin, never an argument. The service is enabled only after
`orvo-agent enrol` succeeded; an existing `agent.crt` is never overwritten, so
re-runs are idempotent. `scripts/build-agent-release.sh` (`pnpm release:agent`)
builds linux/amd64 and linux/arm64 into `dist/agent` with a `SHA256SUMS`
(`-trimpath`, `-buildvcs=false`, `CGO_ENABLED=0`, version via ldflags; with
`CI=true` a missing Go is an error). CI is meant to run it plus
`scripts/check-shell.sh` on every push/PR and verify the checksums; a
`release.yml` workflow triggered only by tags `agent-v*` builds the same files
and publishes them with `SHA256SUMS` as GitHub Release assets (only that job
has `contents: write`);
`scripts/test-install-agent.sh` (part of `pnpm check:sh`) tests the installer
with local files only. The release workflow that signs the release is added separately;
the unit has not been tested on a real host.

## Action registry, authorisation and confirmation

Implements ADR 0002 in `services/executor` (`internal/action`,
`internal/confirm`, `internal/audit`). The registry is empty until integration
tickets register their actions (see "Docker integration" below).

**Actions.** Each action has a name (`domain.object.verb`, e.g.
`docker.container.restart`), a minimum role, a `destructive` flag, a typed
parameter schema (string, int, bool, enum with length, range, pattern; unknown
fields are rejected, params are limited to 16 KiB unless an action opts in to a
larger limit, at most 128 KiB) and a handler. **There is no
generic command or HTTP passthrough action.** `Register` rejects names and
parameter names such as `exec`, `command`, `shell`, `http`, `proxy`, `request`,
`url`; a test enforces this.

**Roles.** `viewer` < `operator` < `admin`, the same names as the API roles. This
is the single place where the order is documented. Unknown or empty roles never
pass a check.

**Endpoints** (behind the mTLS identity middleware, body limit 132 KiB, unknown
JSON fields rejected):

- `POST /actions`: envelope `{user, role, action, target, params?,
confirmationToken?}`, the only execution endpoint. Answer `{result}`.
- `POST /actions/stream`: same envelope and checks, for streaming actions only
  (see "Streaming actions" below). Non-streaming actions are rejected here and
  streaming actions on `/actions`.
- `POST /confirmations`: `{user, role, action, target, params?}`. The API calls it only
  after the user confirmed in the UI. The action must exist, be `destructive`
  and be allowed for the role; `params` (the params of the intended action) are validated with the action schema. Answer `{token, expiresAt}`.

**Check order** in `/actions` and `/actions/stream` (one shared function): envelope, action lookup, role, params, then (for
destructive actions) the confirmation token, then the handler. The token is
consumed only after role and params passed.

**Confirmation tokens.** 32 random bytes (base64url), only the SHA-256 hash is
kept, in memory only (a restart invalidates open tokens; one executor instance).
Bound to user + action + target + a SHA-256 digest of the validated params
(canonical JSON, sorted keys, no whitespace; compared in constant time), valid
for 60 s, single use, at most 1024 open
tokens. Fail closed: every consume attempt removes the token, so a token
presented with a wrong binding cannot be used afterwards. Expired, reused,
mismatching and unknown tokens all give the same external error.

**Errors.** JSON `{"error":{"code","message"}}`: `unknown_action` (404),
`invalid_request` (400), `invalid_params` (422), `not_found` (404), `forbidden` (403),
`confirmation_required` (409), `confirmation_invalid` (403),
`not_found` (404), `upstream_unavailable` (502), `upstream_error` (502),
`upstream_timeout` (504), `internal_error` (500). The reason for a rejected token and handler error
details appear only in the executor log.

**Action log.** One structured entry (slog, JSON) per action and per
confirmation request, including denials: `event`, `user`, `role`, `action`,
`target`, `destructive`, `outcome` (`ok`/`denied`/`error`), `error_code`,
`reason`, `request_id`, `client_cn`, `duration_ms`. Parameter values and tokens
are never logged.

**Accepted residual risk (ADR 0002).** The executor trusts the `user` and `role`
sent by the API over mTLS. A compromised API can claim any role and obtain
confirmation tokens itself. The role check and the token requirement protect
against mistakes and a compromised web layer, not against a malicious API; the
mTLS key and the fixed action set limit the damage.

## Credential store

Implements ADR 0002 in `services/executor` (`internal/credstore`,
`internal/credactions`). Credentials exist only here, encrypted at rest, and are
write-only from the API's point of view: **no endpoint returns a secret** and
there are no `/credentials` routes. Everything runs as actions through
`POST /actions` (ADR 0009).

**Key.** `executor init` creates `<data-dir>/credentials.key` (32 random bytes,
mode 0600). An existing key is never overwritten without `-force`; if the PKI
already exists, `init` leaves it untouched and only adds a missing key.
`executor serve` refuses to start if the key is missing, not exactly 32 bytes or
accessible by group/others.

**Entries.** One file per entry, `<data-dir>/credentials/<id>.json` (directory
0700, files 0600, written atomically): `id`, `type`, `name`, `nonce`,
`ciphertext`, `created`, `updated`. The secret is sealed with AES-256-GCM, a
fresh random nonce for every write, and `id + 0x00 + type` as additional
authenticated data, so an entry copied to another id or type fails
authentication. On start-up every entry is verified; wrong permissions, broken
JSON or failed authentication (wrong key, tampering) stop the executor. Ids are
generated by the store (`^[a-z0-9][a-z0-9-]{0,62}$`); names are unique per type
(case-insensitive).

**Types and size limits.** `proxmox.token`, `docker.endpoint`, `unifi.login`,
`tailscale.apikey`, `dococd.apikey` (secret up to 8 KiB each) and `kubeconfig` (up to 96 KiB).

**Actions** (all `admin`):

| Action                      | Target          | Params           | Result                                     |
| --------------------------- | --------------- | ---------------- | ------------------------------------------ |
| `credentials.entry.create`  | credential type | `name`, `secret` | `id`, `type`, `name`, `created`, `updated` |
| `credentials.entry.replace` | id              | `secret`         | same metadata                              |
| `credentials.entry.delete`  | id              | none             | `{deleted: true}`, destructive             |
| `credentials.entry.list`    | `all`           | none             | `{entries: [metadata]}`                    |

Create and replace allow params up to 128 KiB (per-action opt-in; the secret
field accepts line breaks and tabs so kubeconfigs fit). Delete needs a
confirmation token. Secrets only travel in the request params; the action log
never contains params, and error messages never echo values. Backup: see
`docs/backup-credentials.md`.

**API routes** (`apps/api/src/credentials`, `@Roles('admin')`). The API
forwards to the actions above through narrow `ExecutorClient` methods
(`createCredential`, `replaceCredential`, `deleteCredential`, `listCredentials`);
`user` and `role` come from the session, never from the body.

| Route                         | Body                         | Answer                  |
| ----------------------------- | ---------------------------- | ----------------------- |
| `GET /api/credentials`        | none                         | `{entries: [metadata]}` |
| `POST /api/credentials`       | `{type, name, secret}`       | metadata (201)          |
| `PUT /api/credentials/:id`    | `{secret}`                   | metadata                |
| `DELETE /api/credentials/:id` | `{confirm: true}` (required) | `{deleted: true}`       |

Bodies are validated with zod (`.strict()`, type allowlist, name pattern of the
executor, secret up to 8 KiB, 96 KiB for `kubeconfig`). Responses carry
metadata only (`id`, `type`, `name`, `created`, `updated`). Delete without
`confirm: true` is answered with 400 before the executor is contacted; with it
the client first requests a confirmation token (`POST /confirmations`) and
sends it with the action. The two calls are not atomic and the token is single
use (60 s), so a failed delete has to be repeated from the start. Validation
errors list field paths and rules, never values. Executor errors are mapped to
fixed texts per code (400/403/404/409/502/504); the executor's message and the
request are never copied. Request bodies up to 128 KiB are accepted (the Express
default of 100 KiB would reject kubeconfigs); the limit is global because a
per-route limit would need `express` as a direct dependency.

**Audit.** `CredentialsService` writes exactly one entry per create/replace/delete
(`credentials.create`, `credentials.replace`, `credentials.delete`; target
`credential` + id; details `credentialType`, `name`, `status`, `code`; result
`success`/`failure`), never the secret or the body. A rejected delete
without confirmation is recorded as failure. Listing is not audited. A failed
audit write does not fail the request (ADR 0012).

## Docker integration

`services/executor/internal/docker` talks to the Docker Engine API with the
standard library only (no Docker SDK). Docker access is effectively root on the
host, so it exists only in the executor. Mutating calls are limited to three fixed paths (see "Client").

**Actions** (the target is the endpoint name). Read actions need `viewer`, are not
destructive:

- `docker.host.list` (no params; the target is the fixed placeholder `_hosts`,
  which can never be an endpoint name) -> `{hosts: [{name}]}`, sorted, names
  only (no socket, address or certificate paths)
- `docker.host.info` (no params) -> `HostInfo`
- `docker.container.list` (`all`: bool) -> `{containers: ContainerSummary[]}`
- `docker.container.inspect` (`id`: container ID or name, max 128 characters,
  `^[A-Za-z0-9][A-Za-z0-9_.-]*$`) -> `ContainerDetail`
- `docker.container.start` (`id` as above; `operator`) -> `{id, action, state}`
- `docker.container.stop` and `docker.container.restart` (`id`; `operator`,
  `destructive`: confirmation token required) -> `{id, action, state}`. `state`
  is the state the action brings the container into (`running` or `stopped`).
- `docker.container.logs` (`viewer`, streaming): `id`; `follow` (bool, default
  false); `tail` (integer 0..5000, default 100, so never unbounded); `since`
  (Unix seconds, 0..4102444800, optional).

**Client.** `GET` to the fixed paths `/v1.41/info`, `/v1.41/containers/json`,
`/v1.41/containers/{id}/json` and `/v1.41/containers/{id}/logs`, and `POST` to
exactly `/v1.41/containers/{id}/start`, `/stop?t=10` and `/restart?t=10`. The
identifier is validated by the schema and path-escaped; the stop timeout `t` is
fixed in the executor, not a parameter. A test pins every allowed
method/path combination and fails on any other request, and a source test allows
`MethodPost` only once, in `post`. Status 204 and 304 (already in the requested
state) are success, 404 is `not_found`, other statuses `upstream_error`.
Per-endpoint timeout (default 10 s, max 120 s) and a response limit of 8 MiB;
stop and restart get the stop grace period (10 s) added to the timeout.

**Streaming actions** (ADR 0011). `docker.container.logs` answers on
`POST /actions/stream` with chunked NDJSON (`application/x-ndjson`), one JSON
object per line, flushed after every line:

```
{"stream":"stdout","ts":"2024-01-02T03:04:05.123456789Z","line":"..."}
{"stream":"stderr","line":"..."}
{"end":{"reason":"completed"}}
```

`reason` is `completed`, `max_duration` or `max_bytes`. If the stream fails
after the first byte, the last line is `{"error":{"code":"upstream_error"}}`
(code only). Errors before the first byte (`not_found`, `forbidden`,
`invalid_params`, ...) are normal JSON errors with a status code. The executor
demultiplexes Docker's stdout/stderr format (8-byte header, big-endian length;
frames may be split across reads or hold several lines) and sends raw streams of
containers with a TTY as `stdout`. A frame over 1 MiB or an unknown frame type is
an `upstream_error`; lines over 64 KiB are split.

Limits are constants in the executor and cannot be raised by the caller: 5
minutes maximum duration, 16 MiB of line data per stream. Frames are written
synchronously with a 15 s write deadline per frame (backpressure: a slow client
blocks the read from Docker; a stalled client ends the stream). A client
disconnect, write failure, deadline or limit cancels the request to Docker and
closes the connection. The client timeout does not apply to streams.

**Audit of streams.** A `stream_start` entry once all checks passed and a
`stream_end` entry with `outcome`, `duration_ms`, `bytes` and `end_reason`
(`completed`, `max_duration`, `max_bytes`, `client_disconnect`,
`write_failed`). Log lines and parameter values never appear in the executor log
or the action log.

**DTOs.** Responses are mapped to stable structs; raw Engine JSON never leaves
the executor. `Config.Env`, `Cmd`, `Entrypoint` and `Args` are never mapped
(they may contain secrets). Labels are capped (32 labels, keys 128, values 256
bytes), as are ports, mounts and networks.

**Configuration (stop-gap).** Until the credential store (#29) exists, endpoints
come from `<data-dir>/docker.json` (override: `ORVO_EXECUTOR_DOCKER_CONFIG`).
The credential store will replace this file. A missing file means no Docker
actions; an invalid file stops the executor (no silent fallback). The file and
TLS key files must not be accessible by group/others (mode 0600, checked like
the PKI keys). Unknown fields are rejected.

```json
{
  "endpoints": [
    { "name": "local", "socket": "/var/run/docker.sock" },
    {
      "name": "nas",
      "host": "nas.lan:2376",
      "caCert": "/etc/orvo/nas-ca.pem",
      "clientCert": "/etc/orvo/nas-client.pem",
      "clientKey": "/etc/orvo/nas-client.key",
      "timeoutSeconds": 10
    }
  ]
}
```

An endpoint has exactly one transport: an absolute Unix socket path, or a TCP
`host:port` with mutual TLS (TLS >= 1.2, certificate verification against the
given CA, never `InsecureSkipVerify`). Plain-text TCP is not supported.

**Errors.** Unknown endpoint or container: `not_found`. Socket missing, refused
or not accessible: `upstream_unavailable` (502). Timeout: `upstream_timeout`
(504). Other Docker errors, oversized or invalid responses: `upstream_error`
(502). External messages are generic; socket paths, syscall errors and status
codes appear only in the action log (`reason`). An unreachable daemon at
start-up is not a start-up error; it is reported per action.

### Docker REST API

`apps/api/src/docker` exposes the Docker actions as narrow REST routes. Hosts
are the Docker endpoints configured in the executor (`docker.host.list`). The
API validates host (`^[A-Za-z0-9][A-Za-z0-9_.-]{0,63}$`) and container id (the
executor's pattern, max 128 characters) before it contacts the executor, passes
the session's user id and role in the executor envelope and has no generic
action pass-through: `ExecutorClient` has one typed method per action and
validates every result with zod.

| Route                                                      | Role     | Action                              |
| ---------------------------------------------------------- | -------- | ----------------------------------- |
| `GET /api/docker/hosts`                                    | viewer   | `docker.host.list`                  |
| `GET /api/docker/hosts/:host/containers[?all=true]`        | viewer   | `docker.container.list`             |
| `GET /api/docker/hosts/:host/containers/:id`               | viewer   | `docker.container.inspect`          |
| `POST .../:id/confirmations` `{action: "stop"\|"restart"}` | operator | token request                       |
| `POST .../:id/start`                                       | operator | `docker.container.start`            |
| `POST .../:id/stop`, `.../restart` `{confirmationToken}`   | operator | `docker.container.stop` / `restart` |
| `GET .../:id/logs[?tail=&follow=&since=]` (SSE)            | viewer   | `docker.container.logs` (streaming) |

**Confirmation flow.** Stop and restart are destructive (ADR 0009). The client
first calls `.../confirmations` and receives `{token, expiresAt}`: single use,
short-lived (60 s), bound to user, action and target (the host). It then sends
the token in the body of `stop`/`restart`; a missing token is rejected with
400, an invalid, expired or reused one with 409 (a new token has to be
requested). `start` needs no token. Tokens only travel in bodies; they are
never logged and never part of audit entries or error messages.

**Audit.** Confirmation, start, stop and restart are audited by the
`AuditInterceptor` (`docker.container_confirm|start|stop|restart`, target type
`docker.container`, target id the container id), success and failure. The
interceptor stores body key names only. Known limitation: `@Audit` takes a
single route parameter, so the host is not part of the entry.

**Errors.** Executor codes map to fixed API errors: `forbidden` 403,
`not_found` 404, `invalid_request`/`invalid_params` 400,
`confirmation_required`/`confirmation_invalid` 409, `upstream_unavailable`/
`upstream_error`/other 502, `upstream_timeout` 504. Docker responses may be up
to 2 MiB (container lists); other executor answers are limited to 64 KiB.

### Container log stream (SSE)

`GET /api/docker/hosts/:host/containers/:id/logs` (`viewer`, `DockerLogsController`)
streams container logs to the browser as Server-Sent Events. **Decision: SSE
instead of WebSocket.** It is simpler, keeps the cookie session and CSRF
handling unchanged (a plain GET) and fits the NDJSON framing of the executor
(ADR 0011), which maps one line to one event.

- **Query** (zod, strict, same bounds as the executor): `tail` 0..5000
  (default 100), `follow` `true|false|1|0` (default false), `since` Unix
  seconds 0..4102444800. Host, id and query are validated before the executor
  is contacted; invalid input is 400.
- **Upstream.** `ExecutorClient.streamContainerLogs` posts to
  `POST /actions/stream` through a private `postStream` helper (no generic
  method), reads NDJSON line by line (lines over 128 KiB are an error),
  validates every frame with zod and has no overall timeout, only one for
  connecting. Reading is paused while the consumer is busy (backpressure).
- **Headers after the connect.** The SSE headers are sent only after the
  executor answered 200. Errors before the first byte (404, 403, 400, 502, ...)
  are therefore normal JSON errors with fixed text.
- **Events.** `log` `{stream, ts?, line}`, `end` `{reason}` (executor
  reasons plus `timeout`) and `error` `{code}` (fixed code, never a
  message). `end` and `error` close the response. A comment `: ping` is sent
  every 15 s as heartbeat.
- **Backpressure and disconnect.** If `res.write()` returns false, the next
  frame is only pulled after `drain` (or `close`). A client disconnect aborts
  an `AbortController` that destroys the upstream request, stops the heartbeat
  and ends the generator on every exit path. Once streaming, the controller
  never throws, so the global interceptor and exception filters do not write
  to the open response.
- **Limits.** At most 4 concurrent streams per session and 32 in total; more
  are answered with 429 before the upstream is opened. The API ends a stream
  after 5 minutes (as the executor does) with `end` reason `timeout`.
- **Audit.** GET is not audited by the interceptor. The controller writes
  `docker.container_logs_start` (host, follow, tail, since) and
  `docker.container_logs_end` (reason or code, duration, frame and byte
  counts) with target `docker.container`. Log lines never appear in the audit
  log, the server log, error messages or parse errors.
- **Proxies.** A reverse proxy or the Next.js `/api` proxy must pass SSE without
  buffering (the API sets `X-Accel-Buffering: no` and `Cache-Control:
no-transform`); to be verified with the web viewer.

### Docker page (web)

`/docker` (`apps/web`) only talks to the API's Docker routes through narrow,
typed functions (`src/lib/api/docker.ts`, zod-validated, host and container id
checked with the API's patterns before any request); there is no generic
path or action pass-through and no credential in the web app.

- **Modules.** All logic is DOM-free and unit-tested in `src/lib/docker`:
  `table-state.ts` (filter, sort, uptime and port formatting, derived view
  state), `confirm-dialog.ts` (action state machine, `canOperate`,
  `availableActions`) and `log-buffer.ts` (bounded buffer, ANSI stripping,
  reconnect policy). `src/components/docker` only wires them to React.
- **Roles.** The page passes the session role to the client; viewers get no
  action buttons. The API enforces roles independently.
- **Token flow.** Start is sent directly. Stop and restart open a dialog;
  only after "Stop"/"Restart" is clicked the token is requested
  (`POST .../confirmations`) and sent once in the body of the action. It is a
  local variable of `runAction`: never in component state, URLs or logs. A
  second click while a request runs is ignored; an expired token yields an
  error with a retry that fetches a new one.
- **Log viewer.** One `EventSource` per open drawer
  (`/api/docker/hosts/:host/containers/:id/logs?follow=true`). It is closed
  on the first error and reconnects by its own policy: exponential backoff
  (1 s to 30 s, at most 8 attempts, then a "Resume" button); no reconnect after
  `end` (except one automatic reconnect after `timeout`, the API's 5-minute
  limit, with `since` = last timestamp) or after `forbidden`, `not_found`,
  `too_many_streams`. Lines already shown from the replayed second are
  skipped. The buffer keeps 2000 lines (older ones are dropped and counted);
  the pause buffer is capped the same way. Lines are rendered as text only,
  ANSI sequences are stripped. Pause, clear and autoscroll (off when the user
  scrolls up) are local. Closing the drawer or switching containers closes the
  source and clears all timers.
- **SSE through the Next `/api` proxy.** Originally checked with a rewrite; re-checked
  with the route handler (ADR 0014), `next start` and a local
  fake SSE server that sends one event per second: events arrive at the
  browser one by one without delay and uncompressed
  (`text/event-stream` is not compressed by Next), also with
  `Accept-Encoding: gzip` and without `no-transform`. The proxy therefore
  does not buffer SSE and `compress` stays at its default. Compression of
  other responses belongs to the reverse proxy (#23).

## Proxmox integration

`services/executor/internal/proxmox` talks to the Proxmox VE API with the
standard library only. Part 1 of the integration is read-only: a client and four
actions; part 2 adds the guest power actions (below). The plugin follows in a later part. The API token is a
credential and therefore lives only in the executor's vault (ADR 0002, 0008,
0009); the token privileges are documented in
`docs/proxmox-token-privileges.md`.

**Read actions** (all `viewer`, not destructive; the target is the cluster name):

- `proxmox.cluster.status` (no params) -> `{name, clustered, quorate, nodes: [{name, online, local}]}`.
  A standalone node has `clustered: false` and an empty name.
- `proxmox.node.list` (no params) -> `{nodes: [{name, status, cpu, maxcpu, mem, maxmem, uptimeSeconds}]}`,
  sorted by name. Offline nodes report zero metrics.
- `proxmox.guest.list` (`type`: `qemu`|`lxc`|`all`, `node`: optional) ->
  `{guests: [{vmid, name, node, type, status, cpu, mem, maxmem, uptimeSeconds, template}]}`.
  VMs and containers are merged (one call to `/cluster/resources?type=vm`) and
  sorted by `vmid`.
- `proxmox.guest.status` (`node`: host name, `vmid`: 100..999999999, `type`:
  `qemu`|`lxc`; all required) -> `{vmid, name, node, type, status, cpu, cpus, mem, maxmem, uptimeSeconds}`.

Parameter names (`node`, `vmid`, `type`) are fixed here; later parts and the
plugin manifest reuse them. No action takes a path, URL or command: the client
has two fixed request functions (`get`, GET only; `post`, power verbs only, see below), both with fixed paths below
`/api2/json`); node names and vmids are validated by the schema, checked again
and path-escaped.

**Power actions (part 2).** `proxmox.guest.start`, `proxmox.guest.shutdown`,
`proxmox.guest.reboot` and `proxmox.guest.stop` take the same required
parameters as `proxmox.guest.status` (`node`, `vmid`, `type`) and return
`{vmid, node, type, action, status, upid}`. All are `operator`; `shutdown`,
`reboot` and `stop` are `destructive`, `start` is not.

- Confirmation: for the destructive verbs the token is bound to user, action,
  target (cluster) and the params digest, i.e. to node, type and vmid. A token
  for another guest, node, type, cluster or verb is `confirmation_invalid`; no
  token is `confirmation_required`. Both are rejected before any request leaves
  the executor, and `start` needs no token.
- Request: `POST /nodes/{node}/{qemu|lxc}/{vmid}/status/{start|shutdown|reboot|stop}`
  without body or parameters. The client has a second fixed function, `post`,
  which builds exactly this path from the validated node, type and vmid and a
  verb from a four-element allowlist. It takes no path, body or query, and a
  source test pins `MethodPost` to that function. `get` stays GET only. A POST is
  never retried.
- Idempotency: the executor first reads the guest status. `start` on a running
  guest and `shutdown`/`stop` on a stopped guest send nothing and return
  `status: "already_in_target_state"` (and no `upid`); the call is still
  audited. If the state changes between that read and the POST and Proxmox
  rejects the call, the status is read once more and the same result is
  returned when the guest is now in the target state. `reboot` has no target
  state and always goes to Proxmox.
- Tasks: Proxmox answers with a UPID (format checked with a regular expression;
  anything else is `upstream_error`). The executor polls
  `GET /nodes/{node}/tasks/{upid}/status` (UPID path-escaped) every second until
  `status` is `stopped`. `exitstatus` `OK` returns `status: "completed"` with
  the `upid`; any other exit status is `upstream_error` with a short, sanitised
  reason. The poll deadline is 20 s and a whole power call is capped at 25 s,
  both below the 30 s the API grants a plugin invocation. On expiry the result
  is `upstream_timeout`; the task keeps running, its UPID is named in the
  reason (audit log only) and nothing is sent again.
- Audit: the dispatcher writes one entry per call (success, idempotent no-op,
  failure, rejection) with `destructive` as registered and, for accepted calls,
  `details` `node`, `type`, `vmid` and `result` (`completed` or
  `already_in_target_state`).
- Credential: the read-only token is not enough. Power actions need
  `VM.PowerMgmt`; without it Proxmox answers 401/403 and the action fails with
  `upstream_error` and a hint to the privilege. See
  `docs/proxmox-token-privileges.md`.

**Device restart (`unifi.device.restart`).** `operator`, destructive (ADR 0009).

- Parameters: `site` (required, same pattern as above; there is no implicit
  `default`, so the token request and the action always hash the same
  params) and `mac` (required, exactly six lower-case hex pairs separated by
  `:`; upper case, other separators, whitespace and path/query/JSON characters
  are `invalid_params` on both the confirmation request and the action).
  Callers (the API) normalise the MAC to lower case before they request the
  token, so the params digest is identical on both calls.
- Confirmation: the token is bound to user, action, endpoint name (target) and
  the params digest, i.e. to `site` and `mac`. Without a token, with an
  unknown, expired, reused or differently bound token the action is rejected
  before any request reaches the controller. A rejected role or invalid
  params do not consume the token.
- Request: exactly one `POST <prefix>/api/s/{site}/cmd/devmgr` with the fixed
  body `{"cmd":"restart","mac":"<mac>"}` (a Go struct, no free command field;
  `cmd` is neither an action nor a parameter name). Authentication is the same
  as for reads (`X-API-KEY`, or session cookie plus `X-CSRF-Token`). After a
  401 with cookie login the client logs in again and sends the request once
  more; a timeout is reported as `upstream_timeout` and never retried, because
  it is unknown whether the device restarted. The response must be HTTP 200,
  `application/json` with `meta.rc == "ok"`; 404 is `not_found`, everything
  else `upstream_error`.
- Audit: besides the usual fields (user, role, action, target = endpoint,
  `destructive: true`, outcome) the entry carries `details` with `site` and
  `mac` (see below). No credential, session, CSRF token, confirmation token
  or URL is logged.
- Credential: restart needs a controller account or API key that may restart
  devices (device write permission). The read-only user recommended for the
  read actions is not enough; the controller then answers 401/403 and the
  action fails with `upstream_error`.

**Audit details.** `audit.Entry` has an optional `Details` list. An action
declares the fixed keys it may use in `Spec.AuditKeys` (here `site`, `mac`) and
the handler sets them with `action.AddAuditDetail(ctx, key, value)`. Undeclared
keys are dropped, values must be printable ASCII of at most 64 bytes, and the
collector exists only after role, params and token were accepted, so rejected
calls never carry details. The log format is unchanged for entries without
details; otherwise a `details` group is added (for example
`"details":{"site":"default","mac":"aa:bb:cc:00:00:01"}`). Details are for
values that are not secret; handlers must never pass secrets.

**DTOs.** Upstream responses are decoded into explicit structs and validated
(required fields, `type` in `qemu|lxc`, `vmid` in range, status allowlist,
no negative numbers, 0/1 flags). Unknown fields are ignored and never passed
on; configuration, cloud-init and similar data are not mapped. A violation is
`upstream_error`.

**Configuration.** `<data-dir>/proxmox.json` (override:
`ORVO_EXECUTOR_PROXMOX_CONFIG`). A missing file means no Proxmox actions; an
invalid file, a missing vault entry, an entry that is not of type
`proxmox.token` or a malformed secret stops the executor (no silent fallback).
An unreachable cluster is not a start-up error; it is reported per action.
Unknown fields are rejected; the file must not be accessible by group/others
(mode 0600) and holds no secret.

```json
{
  "clusters": [
    {
      "name": "homelab",
      "host": "pve1.lan:8006",
      "credentialId": "<id of a proxmox.token vault entry>",
      "caCert": "/etc/orvo/pve-ca.pem",
      "timeoutSeconds": 10
    }
  ]
}
```

`host` is `host:port` without scheme. `timeoutSeconds` defaults to 10 (max 120).
The vault secret has the form `user@realm!tokenname=uuid`, is read from the
vault for every request and sent as `Authorization: PVEAPIToken=...`. It never
appears in errors, reasons or logs; only the number of clusters is logged at
start-up.

**TLS.** TLS >= 1.2, no proxy from the environment, redirects are not followed.
Exactly one of two modes is required per cluster:

- `caCert`: normal verification against the given CA file.
- `fingerprintSha256`: pinning of the SHA-256 of the server's leaf certificate
  (64 hex digits, colons allowed), for Proxmox's self-signed certificate. This
  is the only place that sets `InsecureSkipVerify`, and only together with a
  `VerifyConnection` callback that compares the fingerprint in constant time on
  every handshake and fails closed (no certificate or a mismatch is an error).
  Names and validity dates are not checked in this mode.

There is no option to disable verification.

**Errors and limits.** Unknown cluster or guest (404): `not_found`. Refused
connection, TLS failure (untrusted CA, wrong fingerprint): `upstream_unavailable`
(502). Timeout: `upstream_timeout` (504). 401/403 (token or privileges),
other status codes, redirects, invalid JSON, oversized (> 8 MiB) or invalid
responses: `upstream_error` (502). External messages are generic; status
codes and transport details appear only in the action log (`reason`), never
the token or the request URL. The actions do not change state, so the dispatch
audit entry is the only log entry.

### Proxmox plugin

`plugins/proxmox` declares the resources `proxmox.node` (category host) and
`proxmox.guest` (category workload, source label Proxmox) and the actions
`start` plus the destructive `shutdown`, `reboot` and `stop` (each with a
confirm text). Views: `node-list`, `guest-list` (name, type, node, status, CPU,
RAM, row actions) and `guest-detail`. There is no `ui.navigation`; placement
follows from category and source label. The plugin process follows the Docker
plugin: `core.handshake`, `core.health`, `core.shutdown` and `plugin.invoke`,
which it turns into `core.executor.invoke` calls. Cluster, node, type and vmid
come only from the resource id (`<cluster>:<node>:<type>:<vmid>`); everything
else is rejected before the call. The plugin holds no credential and no
confirmation token; the broker fetches the token.

- **`webUrl`:** the detail view has a plain text field `webUrl` for the link to
  the native Proxmox UI. The executor's read path does not return the base URL
  of the cluster, so the field stays empty for now; a clickable link needs a
  non-secret base URL from the core and a link field type in the manifest.
- **Not offered:** `container.exec` and `container.device.attach`. The REST
  API has no `pct exec`, and device passthrough through an API token works only
  for `root@pam` (`docs/proxmox-token-privileges.md`). Actions of other
  plugins that require these capabilities disappear for Proxmox guests.
- **Data for the views:** the manifest only declares the tables; filling them
  from `proxmox.node.list` and `proxmox.guest.list` is the core's job and not
  part of the plugin process.

## doco-cd integration

`services/executor/internal/dococd` talks to the doco-cd REST API
(`/v1/api`, header `x-api-key`) with the standard library only. Orvo never
talks to the Docker socket for this; doco-cd is the only counterpart. The
executor offers read and write actions; broker and plugin follow separately.

- **Configuration** `dococd.json` in the data directory (override
  `ORVO_EXECUTOR_DOCOCD_CONFIG`; mode `0600`, size limit, unknown fields and
  trailing data rejected, a missing file means no doco-cd actions). It holds
  no secret, only `credentialId`, a vault entry of type `dococd.apikey`.
  Per endpoint: `name`, `url` (`https://host[:port]`, no path, query or
  userinfo), `caCert` or `fingerprintSha256` (exactly one for https, both
  forbidden for http), `timeoutSeconds`, `dockerContexts` (allowlist of Docker
  contexts an action may name) and `repositories` (runs and jobs of other
  repositories are hidden; all when empty). doco-cd projects carry no
  repository, so with a repository list the project actions (read and write)
  fail closed with `forbidden`. `pollRepositories` is a separate list of
  `{name, url, reference?}` (strict schema; `url` is `https://` or `ssh://`
  without userinfo, query or fragment; `reference` a plain branch or tag name)
  that only `dococd.poll.trigger` uses. It does not reuse `repositories`,
  because that would make the project actions fail closed. An endpoint that
  needs both a repository filter and project writes needs two entries for the
  same instance.
- **Transport.** https verifies against the configured CA, or pins the SHA-256
  of the leaf certificate (`InsecureSkipVerify` only together with a
  fail-closed `VerifyConnection`, constant-time comparison, no certificate is an
  error). Plain http is accepted only for literal loopback IPs (`127.0.0.0/8`,
  `::1`); the name `localhost` is rejected. No redirects, no proxy from the
  environment, TLS 1.2 minimum, per-request timeout, response size limit
  (4 MiB, larger is an error). The API key is read from the vault for every
  request and never appears in logs, errors, reasons or audit details; the
  `url.Error` text is never copied.
- **Allowlist.** The client has two senders, `get` and `post`, over one private
  request function, and a fixed set of (method, path) routes (pinned in
  `TestAllowlistIsPinned`). GET: `/v1/health`, `/v1/api/runs`,
  `/v1/api/run/{jobID}`, `/v1/api/projects`, `/v1/api/project/{projectName}`,
  `/v1/api/jobs`, `/v1/api/sync-windows`. POST, exactly six:
  `/v1/api/project/{projectName}/start|stop|restart|recreate`,
  `/v1/api/poll/run` and `/v1/api/job/{jobName}/run`. There is no DELETE route
  and no generic request method. Path values are validated by regular
  expression before `url.PathEscape`. Only the poll call has a body (limit
  8 KiB, `Content-Type: application/json`); nothing else sends one.
- **Errors.** 401, 403 and 409 become `upstream_error` with distinct fixed
  messages (key rejected, role too low, conflict), 404 `not_found`, 503
  `upstream_unavailable`, a timeout `upstream_timeout`, everything else
  `upstream_error`. The upstream body is never passed on. A doco-cd API key
  needs the role `read` (or higher) for these actions.
- **Read actions** (all `viewer`, not destructive, target = endpoint name):
  `dococd.api.health`; `dococd.run.list` (`limit` 1..200, default 50, `status` in
  accepted/running/succeeded/failed/skipped, `trigger` in
  webhook/poll/scheduled_job/mirror_compaction, the filters doco-cd offers);
  `dococd.run.get` (`id`, the doco-cd job id); `dococd.project.list`
  (`context`); `dococd.project.get` (`name`, `context`; returns the project's
  containers); `dococd.job.list`; `dococd.syncwindow.list`. A `context` must be
  in the endpoint's `dockerContexts`. Parameters are validated by the action
  schema and again in the client, before any request.
- **Responses.** doco-cd wraps every answer as `{"content": ..., "job_id": ...}`;
  the client unwraps `content` (missing means an empty list) and maps it to
  explicit structs. Unknown upstream fields are dropped, and so are run
  messages, container diagnostics, container labels and networks, and the last
  run of a job. Timestamps are normalised to UTC RFC 3339, lists are sorted and
  capped. A run answer with another job id, or containers of another project,
  is an `upstream_error`.
- **Write actions** (role `operator`, target = endpoint name, each audited by
  the dispatcher with action, target, `destructive` and the declared details;
  parameter values beyond those details and the API key are never logged). The
  doco-cd API key needs the role `write` for them.
  - `dococd.project.start` (`name`, `context`, `timeout`): not destructive.
  - `dococd.project.stop`, `.restart`, `.recreate` (`name`, `context`,
    `timeout`; recreate also `service`): destructive. The confirmation token
    belongs to the dispatcher and is bound to user, action, endpoint and the
    digest of all parameters, so a change of endpoint, context, project or
    service invalidates it. Tokens are single use, expire after 60 s and live
    in memory only.
  - `dococd.poll.trigger` (`name`): not destructive but audited. `name` is a
    repository name from the endpoint's `pollRepositories`; unlisted names, an
    empty list and URL-like input are refused without a request. The request
    body is built from the configuration only:
    `[{"url": ..., "reference": ..., "run_once": true}]` with query
    `wait=false`; a caller cannot add `deployments`, a `target` or anything
    else.
  - `dococd.job.run` (`name`, `context`, `stack`, `wait`, `timeout`):
    destructive. The job must be returned by `dococd.job.list` (including the
    repository filter) with matching name, context and stack; otherwise the
    answer is `not_found` and nothing is posted. An ambiguous name needs
    `context` and `stack`. doco-cd has the final say if the job changed between
    listing and run (404 and 409 map to fixed errors).
  - **Timing.** Project calls are synchronous in doco-cd: `timeout` (seconds,
    1..120, default 30) is passed on as the doco-cd `timeout`, and the HTTP
    timeout is `timeout` plus a fixed 10 s reserve, so doco-cd's own timeout
    answer (408/504, `upstream_timeout`) arrives first. The longest call is
    therefore 130 s; a broker or plugin client must wait longer than that for
    project actions and `job.run` with `wait=true`. `job.run` with
    `wait=false` (the default; `timeout` is then not allowed) returns
    doco-cd's 202 with the job id and polls `GET /v1/api/run/{jobID}` every
    1 s for at most 20 s. A finished run returns its final status
    (`succeeded`, `failed`, `skipped`); when the deadline passes the result is
    `running` or `accepted`, not an error. A failing poll does not fail the
    call (the job was started); only the caller's context ending does.
    `job.run` with `wait=true` sends `wait=true` and uses the same
    `timeout` plus reserve as HTTP timeout.
  - A project write on an endpoint with a `repositories` list is refused, as
    the read actions are.
- **Not offered:** deleting projects or stacks, `storage/compact`, Swarm stack
  actions, the MCP server and profiling endpoints.
- **Source.** Paths, filters and field names were checked against the doco-cd
  REST API documentation and the doco-cd source (`internal/api/openapi.go`,
  `controlplane.Run`, `scheduler.JobInfo`, `syncwindow.Report`).

## UniFi integration

Parts 1 to 4 of the UniFi plugin: the executor can read sites, devices and
clients of a local UniFi Network controller or UniFi OS console and restart a
device (destructive, confirmed, audited). The API broker
(`core.executor.invoke`, see Plugin host) passes these four actions on to
plugins. Package: `services/executor/internal/unifi` (standard library only).

**Plugin (`plugins/unifi`, `@orvo/plugin-unifi`).** Manifest with resources
`unifi.site`, `unifi.device`, `unifi.client` (category `network`, source label
`UniFi`, no navigation), three table views, the destructive `restart` action
for devices and the permissions `resources.read`, `resources.write`,
`executor.invoke`. The process (`dist/index.js`) speaks protocol 3 over stdio
(handshake, health, shutdown, `plugin.invoke`); `src/handlers.ts` maps
`site.list`, `device.list`, `client.list` and `restart` to the four executor
actions via `core.executor.invoke`, with host and site taken from the
`unifi.device` resource id. The plugin never sees a confirmation token and
holds no credentials; it does no network or file access. Link building
(`src/native-url.ts`) accepts only `http`/`https` base URLs without userinfo,
query or fragment and rejects traversal. Open points (source of the base URL,
data path of the views): [docs/unifi.md](docs/unifi.md).

**Configuration.** Named controllers come from `<data-dir>/unifi.json`
(override: `ORVO_EXECUTOR_UNIFI_CONFIG`; mode 0600, max 64 KiB, unknown fields
rejected, max 32 endpoints). The file holds no secrets:

```json
{
  "endpoints": [
    {
      "name": "home",
      "url": "https://192.168.1.1",
      "credential": "unifi-home",
      "variant": "unifios",
      "fingerprintSha256": "<64 hex characters>",
      "timeoutSeconds": 10
    }
  ]
}
```

- `url`: `https` only, host and optional port; no userinfo, path, query.
- `credential`: ID of a credential store entry of type `unifi.login`.
- `variant`: `unifios` (paths below `/proxy/network`) or `classic`.
- Exactly one of `caCert` (PEM file) or `fingerprintSha256`. Neither, both or a
  malformed pin is a configuration error and the executor does not start. A
  missing file means no UniFi actions. An unreachable controller is not a
  start-up error; it is reported per action.

**Credential format.** The secret of a `unifi.login` entry is JSON with exactly
one of two shapes, validated strictly (unknown fields rejected, fields
limited to 1 KiB):

- `{"apiKey": "..."}` - official local API key, sent as `X-API-KEY`.
- `{"username": "...", "password": "..."}` - local user fallback. The client
  logs in once (`/api/auth/login` for UniFi OS, `/api/login` for classic),
  keeps the session cookie in a cookie jar, forwards the CSRF token and logs in
  again exactly once after a 401. The login POST and the restart POST (below) are
  the only non-GET requests of the package; their paths and body shapes are
  fixed.

The secret is read from the store whenever it is needed, so a rotated
credential applies without a restart. A missing entry, a wrong type or an
invalid format yields `upstream_error` without any secret in the message.

**TLS.** Minimum TLS 1.2, no redirects, no proxy from the environment.

- CA mode: standard chain and host name verification against `caCert`.
- Pin mode: controllers are usually self-signed, so the chain check would
  always fail. `InsecureSkipVerify` is set only together with a
  `VerifyConnection` callback that compares the SHA-256 of the leaf certificate
  (DER) with the pin in constant time and fails closed (no certificate, wrong
  or malformed pin). The pin replaces the chain check.

**Actions** (target = endpoint name; unknown endpoint is `not_found`). The
three list actions are read-only and need `viewer`; `unifi.device.restart` is
the only state-changing action:

| Action              | Parameters                           | Result                                                             |
| ------------------- | ------------------------------------ | ------------------------------------------------------------------ |
| `unifi.site.list`   | -                                    | sites: id, name, description                                       |
| `unifi.device.list` | `site` (optional, default `default`) | devices: id, name, model, ip, mac, status, uptimeSeconds, firmware |
| `unifi.client.list` | `site` (optional, default `default`) | clients: name, ip, mac, connection (`wired`/`wireless`), ssid      |

Fixed GET paths (UniFi OS prefix `/proxy/network`, classic without it):
`/api/self/sites`, `/api/s/{site}/stat/device`, `/api/s/{site}/stat/sta`. The
`site` parameter must match `^[A-Za-z0-9][A-Za-z0-9_.-]{0,63}$` and is
path-escaped.

**Response validation.** Bodies are limited to 4 MiB (larger is an error); the
content type must be `application/json`; the envelope must contain
`meta.rc == "ok"` and a `data` array. Only the fields above are copied into
the output DTOs, strings are stripped of control characters and cut to 128
characters, lists are cut at 2000 entries (`truncated: true`). Unknown
upstream fields are ignored; raw controller data never leaves the package.
Failures map to `upstream_unavailable` (connection, TLS), `upstream_timeout`
and `upstream_error`; the caller only sees fixed messages, never URLs, cookies,
tokens or passwords (Go `url.Error` texts are not forwarded).

## Kubernetes access (executor)

`services/executor/internal/kubernetes` reads existing clusters (for example
k3s). There is no provisioning, no manifest apply and no exec into pods.
Decisions: [ADR 0015](docs/decisions/0015-kubernetes-access.md),
[ADR 0016](docs/decisions/0016-kubernetes-mutations-and-log-streaming.md).

**Credentials stay in the executor.** The cluster credential is a credential of
type `kubeconfig` in the credential store (ADR 0002). API, web and plugins only
know its ID. `<data-dir>/kubernetes.json` (override:
`ORVO_EXECUTOR_KUBERNETES_CONFIG`) maps a cluster name to a `credentialRef`; it
contains no secrets. A missing file means no Kubernetes actions, an invalid file
stops the executor. The kubeconfig is decrypted and parsed per call.

```json
{
  "clusters": [{ "name": "homelab", "credentialRef": "<credential id>", "timeoutSeconds": 10 }]
}
```

**kubeconfig format.** JSON only (no YAML parser in the executor). Convert with
`kubectl config view --raw --flatten --minify -o json`. Only known fields are
accepted. Rejected: `exec`, `auth-provider`, `tokenFile`, file paths (only
`*-data` fields), username/password, impersonation, `proxy-url`,
`insecure-skip-tls-verify: true`, non-`https` servers and servers with a path.
Authentication is a bearer `token` or `client-certificate-data` plus
`client-key-data` (exactly one).

**Client.** Standard library only. TLS >= 1.2 with the CA from the kubeconfig,
no proxy from the environment, no redirects. Requests must match a fixed
allowlist of full (method, path) pairs ([ADR 0016](docs/decisions/0016-kubernetes-mutations-and-log-streaming.md)):
GET `/api/v1/namespaces`,
`/apis/apps/v1/namespaces/{ns}/{deployments,statefulsets,daemonsets}`,
`/api/v1/namespaces/{ns}/pods` and `/api/v1/namespaces/{ns}/pods/{pod}/log`;
PATCH `/apis/apps/v1/namespaces/{ns}/{deployments,statefulsets,daemonsets}/{name}`
and `/apis/apps/v1/namespaces/{ns}/{deployments,statefulsets}/{name}/scale`.
A test pins the table. PATCH is never retried. Limits: 4 MiB per response,
request timeout (default 10 s, max 120 s), `limit=500` and at most 500 entries
per list (`truncated` flag).

**Actions** (target = cluster name, except `k8s.cluster.list`):

- `k8s.cluster.list` (viewer, no params; the target is the fixed placeholder
  `_clusters`, which can never be a cluster name) -> `{clusters: [{name}]}`,
  sorted, names only (no credential reference, server URL, CA data or
  timeout). Opens no client and reads no credential. Like the other `k8s.*`
  actions it only exists if `kubernetes.json` is present.
- `k8s.namespace.list` (viewer, no params) -> `{namespaces, truncated}`
- `k8s.workload.list` (viewer; `namespace`: DNS-1123 label, max 63; `kind`:
  `deployment`, `statefulset` or `daemonset`) -> `{workloads, truncated}`
- `k8s.pod.list` (viewer; `namespace`) -> `{pods, truncated}`
- `k8s.pod.logs` (viewer, streaming via `POST /actions/stream`; `namespace`,
  `pod`, optional `container`, `follow`, `tail` 0..5000 default 100, `since`
  seconds up to 7 days). Executor limits: 5 min, 16 MiB, 64 KiB per line.
  Frames carry the timestamp separately; lines are never logged. Audit:
  `stream_start` / `stream_end`.
- `k8s.workload.restart` (operator, destructive, confirmation token; `namespace`,
  `kind`, `name`) -> `{kind, namespace, name, restartedAt}`. Fixed strategic
  merge patch that sets only the pod template annotation
  `kubectl.kubernetes.io/restartedAt`.
- `k8s.workload.scale` (operator, destructive, confirmation token; `namespace`,
  `kind` deployment or statefulset, `name`, `replicas` 0..50) ->
  `{kind, namespace, name, replicas}`. Fixed merge patch `{"spec":{"replicas":N}}`
  on the scale subresource.

Needed Kubernetes RBAC besides the read rights: `get` on `pods/log`, `patch` on
`deployments`, `statefulsets`, `daemonsets` and on `deployments/scale`,
`statefulsets/scale`.

Results are small DTOs (name, namespace, replicas/ready, phase, restarts,
node, `createdAt`); raw Kubernetes JSON, env and annotations never leave the
executor.

**Errors.** Unknown cluster or 404: `not_found`. 401/403 and other statuses:
`upstream_error`. Timeout: `upstream_timeout`. Connection or TLS failure, or an
unusable credential: `upstream_unavailable`. Messages are generic; response
bodies, tokens and certificates never appear in errors or logs.

## Plugin host: catalog and approval

`apps/api/src/plugins` (ADR 0003). This part only knows which plugins
exist and whether the admin allowed them; it starts no process (see below).

- **Discovery** (`PluginCatalogService`): on start-up and on `POST /api/plugins/rescan`
  every directory below the plugin base directory (`ORVO_PLUGINS_DIR`, default
  `<repo>/plugins`; configuration only, never a request value) is read. The
  manifest is `<dir>/manifest.json`, at most 256 KiB, opened without following
  symlinks, and its real path must stay inside the base directory. It is
  validated with `parseManifest`; then `checkCapabilityReferences` runs over all
  valid manifests (duplicate plugin ids, resource kinds owned twice, unresolved
  `requires`). Every plugin involved in such an error becomes `invalid`.
- **State** (table `plugins`, key = directory name): `invalid`, `pending-approval`,
  `approved`, `enabled`, `disabled` (`discovered` is the transient state before
  validation and is not stored). Vanished directories are kept as `invalid` with
  `missing = true`. API responses contain the path relative to the base
  directory only.
- **Approval**: a new valid plugin is `pending-approval` (also with an empty
  permission list). `approve` needs the exact set of requested permissions;
  `deny` leaves the plugin `disabled`. `enable` is only possible from
  `approved` or from `disabled` while a current approval exists (409 otherwise).
  Any change of the requested permission set found by a scan clears the
  approval and puts the plugin back to `pending-approval` (an enabled plugin is
  thereby disabled). A plugin that becomes valid again after `invalid` is never
  re-enabled automatically.
- **Audit**: admin actions are written by the audit interceptor
  (`plugin.approve`, `plugin.deny`, `plugin.enable`, `plugin.disable`,
  `plugin.rescan`, target = plugin id). Changes made by a scan are written by the
  catalog service with actor `null` (`plugin.discover`, `plugin.approval_reset`,
  `plugin.invalid`, `plugin.missing`, `plugin.recover`); the reset entry lists old
  and new permissions.
- Scans and admin actions are serialised in the service; state changes are
  compare-and-set in the repository.

**Web.** Settings > Plugins (`/settings/plugins`, admins only, linked from the
settings overview, not a sidebar entry) lists every plugin with state, process
status, requested versus approved permissions and errors (manifest errors,
missing directory, last runtime error). Admins can rescan, approve, deny, enable
and disable; the actions offered follow the state (`lib/plugins/logic.ts`).
Approving opens a confirmation dialog that lists the requested permissions and
sends `POST /api/plugins/:id/approve` with exactly that set only after the
explicit click; on failure (for example a manifest that changed meanwhile, 409)
the list is reloaded. Plugin names, versions and errors are foreign input and
are rendered as text only. Rendering of declarative plugin views is not part of
this page.

## Plugin host: process supervision

`apps/api/src/plugins` (ADR 0003). Enabled plugins with a
current approval run as own child processes; the core supervises them and a
crashing plugin never affects the core. The capability registry and action
calls are described in the next section.

- **Process model** (`plugin-process.ts`): `PluginSpawner` starts
  `process.execPath <pluginDir>/dist/index.js` with `shell: false`, a fixed
  argument list, the plugin directory as working directory and stdio pipes.
  Manifest v1 has no entry field, so the entry is a fixed convention; the real
  path must stay inside the plugin directory and neither directory nor entry may
  be a symlink, otherwise the start is refused (status `failed`, no retry).
  **stdio is the only transport**; there is no Unix socket.
- **Environment**: allowlist only (`PATH`, `LANG`, `TZ`) plus
  `ORVO_PLUGIN_ID` and `ORVO_PLUGIN_PROTOCOL`. `process.env` is never passed on, so
  plugins get no credentials, database URL or session secrets (ADR 0002).
  stderr is read up to 4 KiB; only a sanitised excerpt of at most 200
  characters is ever logged. Every child stream has an `error` handler.
- **Protocol** (`rpc/protocol.ts`, `rpc/transport.ts`): JSON-RPC 2.0, one message
  per line. Methods the core calls: `core.handshake`, `core.health`,
  `core.shutdown`, `plugin.invoke`, `plugin.resources.list` (protocol 3); the only method a plugin may call is
  `core.executor.invoke` (see below). Nothing else exists (no command or HTTP
  method), everything else from the plugin gets `-32601`. Messages are limited to 64 KiB (enforced while
  buffering) and validated with zod; oversized, non-JSON or schema-violating
  input closes the connection and counts as a failure. Requests time out via
  the injected scheduler.
- **Handshake**: first exchange; the plugin must answer with the same protocol
  version (`3`), a supported `manifestVersion` (current and current - 1) equal to
  its manifest, and its plugin id. Anything else fails the start.
- **Supervision** (`PluginSupervisorService`): spawn, handshake, health polling
  (every 10 s, 5 s timeout, two consecutive misses cause a restart), restart
  with exponential backoff (1 s, doubling, capped at 60 s, plus jitter), a run of
  60 s resets the failure counter, after 5 consecutive failures the plugin is
  `failed` and stays so until an explicit start. Stop sends `core.shutdown`, waits,
  then SIGTERM and after a grace period SIGKILL; it also runs for disable,
  approval reset, a vanished directory and at core shutdown. The supervisor
  follows catalog changes (`PluginCatalogService.onChange`) and re-checks the
  state before every (re)start. Clock and timers are injected, tests use fake
  processes and a fake clock.
- **Status** (in memory, reset by a core restart; no migration): `stopped`,
  `starting`, `running`, `unhealthy`, `backoff`, `failed` with `restartCount`,
  `lastError` (failure class only) and `nextRetryAt`, returned as `runtime` by
  `GET /api/plugins` and `GET /api/plugins/:id`.
- **Audit** (actor `null`, target = plugin id, no secrets): `plugin.start`,
  `plugin.stop`, `plugin.failure` (kind, attempt, exit code or signal),
  `plugin.restart`, `plugin.failed`. A failed audit write is logged and does not
  stop the supervisor (fail open).
- **Status events**: `onStatusChange` fires after every status change; the
  supervisor also offers `invoke(id, params, timeout)`, which only works in
  status `running` (`plugin_unavailable` otherwise).
- **Limitation: no sandbox.** Plugin processes run as the core's user. Apart from
  the clean environment and the missing credentials there is no network, file
  system or syscall isolation yet; a malicious approved plugin can read what the
  core user can read. Approval by the admin is the only barrier for now.

## Deployment

`deploy/compose.yml` runs Orvo on one homelab machine (ADR 0014). Images are
built from the repository root (`services/executor/Dockerfile`,
`apps/api/Dockerfile`, `apps/web/Dockerfile`; multi-stage, base images pinned
by digest, final `USER 10001`).

```
browser ─▶ 127.0.0.1:3000 ─▶ web ──app-net (internal)──▶ api ──executor-net (internal)──▶ executor ─▶ /var/run/docker.sock
```

- **Services.** `init` (one-shot: `executor init -if-missing -san executor
-export-dir /export`), `executor`, `api`, `web`. No database container
  (ADR 0005). Start order via `depends_on` with `service_completed_successfully`
  (init) and `service_healthy` (executor, api).
- **Exposure.** Only `web` publishes a port (`ORVO_BIND_ADDR`, default
  `127.0.0.1`). `app-net` and `executor-net` are `internal: true`.
- **Docker socket.** Only `executor`, as non-root with `group_add: DOCKER_GID`.
  The endpoint comes from a Compose `configs` entry mounted as
  `docker.json` (`ORVO_EXECUTOR_DOCKER_CONFIG`), mode 0400.
- **Hardening.** All services: `read_only`, `cap_drop: ALL`,
  `no-new-privileges`. Writable locations: volume `executor-data`
  (`/data/executor`), volume `api-data` (`/data`), tmpfs `/tmp` and the Next.js
  cache.
- **Volumes.** `executor-data` (PKI, credential key, credentials),
  `executor-client` (API client certificate, key and CA certificate; mounted
  read-only into the API; never the CA key), `api-data` (`orvo.db`).
- **Health checks.** executor: `executor healthcheck` (TCP connect, no
  request); api: `GET /api/health`; web: `GET /`.
- **Policy test.** `scripts/test-deploy.sh` (part of `pnpm check:sh`) checks
  the compose file and Dockerfiles statically: digest pins, non-root, socket
  only in the executor, loopback port binding, hardening options, no database
  service, no secrets.
- **Scripts.** `scripts/install.sh` and `scripts/update.sh` wrap the manual
  steps (prerequisite checks, `.env` creation, pin check, backup, health wait,
  printed rollback steps); `scripts/test-deploy-scripts.sh` tests them with fake
  `docker`/`git`.
- **Backup.** SQLite file (consistent copy) plus `executor-data`; the
  credential key is kept separately (see `deploy/README.md`).

## Plugin host: capability registry and action calls

`apps/api/src/plugins` (ADR 0003, ADR 0002/0009/0012). The ADR is unchanged;
this section specifies the two protocol methods added in protocol version 2
(the handshake rejects every other version).

- **Registry** (`CapabilityRegistryService`): built from the catalog (enabled,
  approval equal to the requested permissions, valid manifest) and rebuilt after
  every catalog change (approve, enable, disable, rescan). The runtime status is
  read live from the supervisor, so a crash, failure or disable takes effect at
  once; status changes also notify registry listeners. It never talks to a plugin
  process. Per action the manifest's input schema is turned into a strict zod
  validator (unknown fields rejected, size limits, defaults filled in, no
  `secret` type); if a schema cannot be validated the action is dropped at build
  time instead of passing input through.
- **Availability rule**: an action is offered for a resource kind only if the
  plugin itself is enabled and running, the kind is one of its `targets`, and
  every capability in the action's `requires` is provided for that kind by a
  plugin that is enabled and running (it may be the plugin itself). Example:
  B's action needing `container.exec` disappears when A is disabled, crashed or
  `failed` and returns after A runs again. Order: plugin id, then manifest order.
- **Routes** (all under `/api`): `GET /plugin-registry/plugins` (viewer: enabled
  plugins, name, version, runtime status, navigation entries; no paths or
  error details - the admin catalog `GET /plugins` stays admin-only),
  `GET /resources/:kind/:id/actions` (viewer), `POST /resources/:kind/:id/actions/:action`
  (operator, CSRF). Body `{ confirm?: boolean, input?: object }`, strict. Path
  parameters are validated (identifier / opaque id up to 100 characters). There is no
  route that takes a command or a URL.
- **Invoke order** (`PluginActionsService`), each failure is an audit entry:
  role at least operator (403) -> action exists and is available for the kind
  (404 `action_not_found`) -> body and input valid (400) -> destructive needs
  `confirm: true` (409 `confirmation_required`) -> the approval is re-read
  and still includes `executor.invoke` for plugins that requested it (403
  `permission_denied`) -> `plugin.invoke` (503 `plugin_unavailable`, 502
  `plugin_error`, 504 `plugin_timeout`; 30 s). Plugin text is never passed on.
- **`plugin.resources.list`** (core -> plugin, protocol 3, `ResourceListService`):
  `{ invokeId, kind, filter? }` (filter: closed object with `host` and `all`) ->
  `{ items: [{ id, ...scalar fields }] }`, at most 32 KiB and 500 items, 15 s
  timeout. Provider: the running, enabled plugin that declares the kind under
  `resources`, holds `resources.read` and has a table view for it
  (`CapabilityRegistryService.providerFor`); none means an empty list. The
  answer is validated against the table's column fields (+ `id`; unknown keys,
  non-scalar values and values over 500 characters are rejected, 502
  `plugin_error`; 503/504 as for `plugin.invoke`); plugin text is never passed
  on and reads are not audited. The call runs in a **read-only broker context**:
  `core.executor.invoke` accepts only the enumerated actions of
  `READ_ONLY_EXECUTOR_ACTIONS` (the `*.list` actions and `proxmox.cluster.status`),
  every other action is `permission_denied` without audit side effects or tokens,
  and the context ends with the list call.
- **Generic log route**: `GET /api/resources/:kind/:id/logs`
  (`ResourceLogsController`) uses a fixed core table kind -> executor stream
  action (`docker.container` -> `docker.container.logs`, with the parser of the
  `<host>:<container>` id); a new kind needs its own entry. The gate (kind in the
  table, running enabled plugin with `container.logs`, else 404) runs before the
  shared `LogStreamLimiter` (`streams/`, module singleton, also used by the
  legacy `/api/docker` log route). Pump logic (`streams/log-pump.ts`), heartbeat
  and 5-minute limit are shared; audit entries `plugin.resource_logs_start` and
  `plugin.resource_logs_end` carry counts, duration and reason, never log lines.
- **`plugin.invoke`** (core -> plugin): `{ invokeId, action, resourceKind,
resourceId, input }` -> `{ data? }` (result at most 32 KiB). `invokeId` is the
  correlation id of this user call.
- **`core.executor.invoke`** (plugin -> core, `ExecutorBroker`): `{ invokeId,
action, host, args }` with `action` from the fixed list
  `docker.container.{list,inspect,start,stop,restart}` and
  `unifi.{site.list,device.list,client.list,device.restart}` and
  `proxmox.{cluster.status,node.list,guest.list,guest.status,guest.start,guest.shutdown,guest.reboot,guest.stop}`;
  `k8s.{cluster.list,namespace.list,workload.list,pod.list,workload.restart,workload.scale}`;
  `wireguard.{interface.list,peer.list,peer.add,peer.remove}`;
  `dococd.*` (see below); strict schema.
  `args` is checked per action family: Docker actions take `id`/`all` only,
  UniFi actions `site`/`mac` only, Proxmox actions `node`/`type`/`vmid` only,
  Kubernetes actions `namespace`/`kind`/`name`/`replicas` only, WireGuard actions
  `interface`/`allowedIps`/`endpoint`/`publicKey` only
  (the other families' fields are rejected). `node` matches the executor's node
  pattern, `type` is `qemu` or `lxc` (`all` only as filter of
  `proxmox.guest.list`), `vmid` an integer 100..999999999.
  `mac` is six hex pairs separated by `:`; it is lower-cased once at parsing, so
  confirmation token request and action carry identical params. The core
  accepts it only while the user invoke named by `invokeId` of the same plugin is in
  flight; the actor (user id, role) always comes from that invoke, never from the
  plugin. The plugin needs the approved permission `executor.invoke`. Scope: a
  resource of kind `docker.container` has the id `<host>:<container>`; writes may
  only target that container, list/inspect only its host; anything else is
  `permission_denied`. `stop` and `restart` only if the invoked action is
  `destructive` and the user sent `confirm: true`; the core fetches the
  confirmation token and calls the executor, the token never reaches the plugin.
  At most 10 calls per invoke, none after its 30 s deadline. Executor errors are
  mapped to `executor_error:<code>` (fixed codes, no executor text). All calls go
  through `ExecutorClient`; the plugin holds no credentials (ADR 0002).
  `container.exec` is a capability only and has no executor action.
  A resource of kind `unifi.device` has the id `<endpoint>:<site>:<mac>`
  (endpoint and site contain no `:`); `host` is the executor's UniFi endpoint
  name. Scope: `host` must be the endpoint of the resource; `unifi.site.list`
  only there; `unifi.device.list`/`unifi.client.list` only with `site` equal to
  the site of the resource (a missing `site` is `invalid_args`, never the
  executor's `default`); `unifi.device.restart` only for the resource's own
  `site` and `mac`, only if the invoked action is `destructive` and the user
  sent `confirm: true`. The core requests the token itself
  (`requestUnifiRestartConfirmation`) and passes it only to the executor; it is
  never part of the plugin reply, an error text, a log line or an audit entry.
  Docker actions on a `unifi.device` resource and the reverse are
  `out_of_scope`.
  A resource of kind `proxmox.guest` has the id
  `<cluster>:<node>:<type>:<vmid>` (cluster and node contain no `:`, `type` is
  `qemu` or `lxc`); `host` is the executor's cluster name. Scope: `host` must be
  the cluster of the resource. `proxmox.cluster.status` and
  `proxmox.node.list` take no args; `proxmox.guest.list` takes optional
  `type`/`node` (no `vmid`) and only lists within the cluster;
  `proxmox.guest.status` and the four power actions need `node`, `type` and
  `vmid` equal to the resource's own (missing fields are `invalid_args`, other
  values `out_of_scope`). `shutdown`, `reboot` and `stop` only if the invoked
  action is `destructive` and the user sent `confirm: true`; `start` is
  `operator` and not destructive. The core requests the token itself
  (`requestProxmoxPowerConfirmation`, bound to cluster, node, type and vmid with
  `vmid` as a number in both calls) and passes it only to the executor; it is
  never part of the plugin reply, an error text, a log line or an audit entry.
  Timeouts of a power action: the executor polls the Proxmox task for at most
  20 s and ends the call after 25 s; the client timeout is 27 s
  (`PROXMOX_POWER_TIMEOUT_MS`); the invoke deadline is 30 s. A timeout is
  `upstream_timeout` and the call is not repeated. Docker and UniFi actions on a
  A resource of kind `kubernetes.workload` has the id
  `<cluster>:<namespace>/<kind>/<name>` (`kind` is `deployment`, `statefulset`
  or `daemonset`); a `kubernetes.pod` has `<cluster>:<namespace>/pod/<name>`.
  `host` is the executor's cluster name. Both ids are validated with the
  executor's patterns (DNS-1123 label for the namespace, DNS-1123 subdomain for
  the name). The generic resource id schema allows `/` only for these ids: at
  most three segments, none empty, none `.` or containing `..`, and up to 300
  characters (ids without `/` keep the old limit of 100). A client that puts a
  resource id into a URL path must encode it with `encodeURIComponent`; Express
  decodes `%2F` before the id is validated. Allowed actions: `k8s.cluster.list`,
  `k8s.namespace.list`, `k8s.workload.list`, `k8s.pod.list`,
  `k8s.workload.restart`, `k8s.workload.scale`. Args: `namespace`, `kind`,
  `name`, `replicas` (k8s actions only; the other families' fields are
  rejected, and these fields are rejected on other actions). Scope: `host` must
  be the cluster of the resource. `k8s.cluster.list` and `k8s.namespace.list`
  take no args (the executor answers `k8s.cluster.list` with names only, under
  the fixed target `_clusters`). `k8s.workload.list` needs `namespace` and
  `kind`, `k8s.pod.list` needs `namespace`; the namespace must be the one of
  the resource (a missing value is `invalid_args`, never guessed).
  `restart` and `scale` only on the invoked workload itself (`namespace`,
  `kind`, `name` equal, otherwise `out_of_scope`; a pod resource has no write
  access), and only if the invoked action is `destructive` and the user sent
  `confirm: true`. `scale` needs `replicas` as an integer 0..50 and refuses
  DaemonSets (`invalid_args`). The core requests the token itself
  (`requestKubernetesRestartConfirmation`/`requestKubernetesScaleConfirmation`,
  bound to cluster, namespace, kind, name and, for scale, replicas as a number;
  one shared function builds the params of token request and action) and passes
  it only to the executor; it is never part of the plugin reply, an error text,
  a log line or an audit entry. `k8s.pod.logs` is a stream action (ADR
  0011/0016) and is not part of the broker allowlist; it must not be tunnelled
  through `core.executor.invoke`. Pod logs for the plugin need the generic
  log-stream path (#90/#91); until it exists, this is a follow-up. Other
  families' actions on a Kubernetes resource and the reverse are `out_of_scope`.
  `proxmox.guest` resource and the reverse are `out_of_scope`.
  WireGuard: `wireguard.{interface.list,peer.list,peer.add,peer.remove}` (nothing
  else with the prefix `wireguard.`). `host` is the id of the host agent (the
  executor's target). Args: `interface`, `allowedIps`, `endpoint`, `publicKey`
  (wireguard actions only, and these fields are rejected on other families).
  `interface` matches `^[A-Za-z0-9_.][A-Za-z0-9_.-]{0,14}$` and is not `.`, `..`,
  `all` or `interfaces`; this is deliberately narrower than the agent's pattern
  (`=` and `+` cannot appear in resource ids). `publicKey` is standard base64 of
  32 bytes. `allowedIps` is a comma separated list of 1..8 canonical CIDRs
  (host bits zero, no default route, no duplicates, like the executor);
  `endpoint` is `host:port` (IPv6 in brackets, port 1..65535). The broker checks
  the value ranges of `allowedIps` and `endpoint` (audited `invalid_args`).
  Two resource kinds: `wireguard.interface` has the id `<host>:<iface>`,
  `wireguard.peer` has `<host>:<iface>:<key>`. Because `/` is a segment separator
  of resource ids, the key in the id is base64url without padding (43
  characters, `-`/`_`); the broker converts it exactly to standard base64 for
  comparisons and rejects anything that is not 32 bytes after decoding. Existing
  id rules are unchanged (ids of the form `<32 hex>:<iface>:<key>` fit into the
  100 character limit). Scope: `host` must be the host of the resource. Reads
  are limited to the resource's interface: `peer.list` needs `interface`, and
  `interface.list` without `interface` is sent to the executor with the
  resource's interface (the request is narrowed, the answer is not filtered
  afterwards). `peer.add` cannot be scoped to a peer that does not exist yet, so
  it is allowed on a `wireguard.interface` resource only, with `interface` equal
  to the resource's and `allowedIps` required (`endpoint` optional).
  `peer.remove` only on a `wireguard.peer` resource itself (`interface` and
  `publicKey` equal), and only if the invoked action is `destructive` and the
  user sent `confirm: true`. The core requests the token itself
  (`requestWireGuardPeerRemoveConfirmation`, one shared function builds the
  params of token request and action) and passes it only to the executor. `peer.add`
  and `peer.remove` are audited (`interface`, `publicKey`, `allowedIps`,
  resource kind/id); the result of `peer.add` (private key, `.conf`) is returned
  to the caller unchanged and exactly once: it is not part of any audit entry,
  log line, error text, cache or database row of the API. The client keeps the
  result out of `toString`/`util.inspect`, and audit redaction also masks
  `privateKey`, `presharedKey` and config-like keys as defence in depth
  (key names only). Other families' actions on a WireGuard resource and the
  reverse are `out_of_scope`.
  doco-cd: `dococd.{api.health,run.list,run.get,project.list,project.get,job.list,syncwindow.list}`
  (reads) and `dococd.{project.start,project.stop,project.restart,project.recreate,poll.trigger,job.run}`
  (writes, all audited). Nothing else with the prefix `dococd.` is accepted:
  there is no project delete, no `storage.compact`, no Swarm stack action, no
  MCP and no profiling action, and no generic forwarding. `host` is the
  endpoint name from the executor's `dococd.json`. Args (doco-cd actions only,
  rejected on other families): `id` (run id), `name` (project, job or
  repository, pattern per action as in the executor), `context` (1..63), `service`
  (1..63), `stack`, `wait`, `timeout` (1..120), `limit` (1..200), `status`
  (`accepted|running|succeeded|failed|skipped`), `trigger`
  (`webhook|poll|scheduled_job|mirror_compaction`). The shared fields `id` and
  `name` are matched per family and action in the schema refinement, so the
  Docker and Kubernetes patterns are unchanged. Resource kind `dococd.project`
  has the id `<endpoint>:<context>:<project>` (exactly three parts, validated
  with the executor's patterns, otherwise `resource_without_host`). Scope: `host`
  must be the resource's endpoint. Reads (`api.health`, `run.*`, `job.list`,
  `syncwindow.list`) are limited to that endpoint; `project.list` needs
  `context` (never guessed) and only for the resource's context; `project.get`
  only for the resource's own project (`name` and `context`). `project.start|stop|
restart|recreate` need `name` and `context` equal to the resource (`recreate`:
  `service` optional); `job.run` needs `context` and `stack` equal to the
  resource's context and project (`timeout` only together with `wait: true`).
  `poll.trigger` names a repository, which is not bound to a project, so it is
  limited to the endpoint. Missing or surplus fields are `invalid_args`, a
  foreign project, context or stack `out_of_scope`. `stop`, `restart`, `recreate`
  and `job.run` only if the invoked action is `destructive` and the user sent
  `confirm: true`, otherwise `confirmation_missing` and no executor call; the
  core requests the token (`requestDococdConfirmation`) with exactly the
  params of the action (unset optionals are left out in both, so the executor's
  params digest matches) and hands it to the executor call; it never reaches the
  plugin, an error text, a log line or an audit entry. `start` and
  `poll.trigger` need no token. A `forbidden` answer of the executor is passed on
  as `executor_error:forbidden` without retry. Audit details: `endpoint`, `name`,
  `context`, `service`, `stack`, `runId`, resource kind/id. The read actions are
  in the read-only context of `plugin.resources.list`, the writes are not.
- **Audit**: one `plugin.action_invoke` entry per user call (actor = user,
  target = plugin id, details: action id, resource kind/id, result or rejection
  reason, input field _names_ only, `confirmed`) plus `plugin.executor_invoke`
  for every broker write and every broker refusal (executor action, host,
  container id or site/mac, for doco-cd endpoint, name, context, service, stack and run id, for Proxmox cluster, node, type and vmid, for Kubernetes cluster, namespace, kind, name and replicas, reason). The invoke route uses `@SkipAudit` because the
  service writes these entries itself. Input values are never audited. A failed audit write is
  logged and does not fail the call (fail open, ADR 0012).

## Web design system

`apps/web` uses the Orvo design tokens defined in `apps/web/src/app/globals.css`
(dark is the only theme). Raw colours are allowed only in `globals.css` and the
logo (`components/brand/logo.tsx`, `app/icon.svg`). The old shadcn names
(`background`, `card`, `primary`, `destructive`, `border`, `input`, `ring`,
`sidebar`, ...) remain as aliases onto the new tokens.

| Token          | Hex       | Contrast on ground / surface / sidebar |
| -------------- | --------- | -------------------------------------- |
| `ground`       | `#0b0f14` | page background                        |
| `surface`      | `#131a22` | cards, dialogs, tables                 |
| `sidebar-bg`   | `#0e141b` | sidebar                                |
| `line`         | `#2a3644` | decorative dividers (not text)         |
| `input-border` | `#6b7c90` | 4.5 / 4.1 / 4.3 (needs 3:1)            |
| `text`         | `#e8edf3` | 16.3 / 14.9 / 15.7                     |
| `text-muted`   | `#a3b0bf` | 8.7 / 7.9 / 8.4                        |
| `text-faint`   | `#8c9aab` | 6.7 / 6.1 / 6.5                        |
| `signal`       | `#3ddc97` | 10.9 / 9.9 / 10.5                      |
| `warning`      | `#f5b942` | 10.9 / 9.9 / 10.5                      |
| `danger`       | `#ff7a7a` | 7.6 / 6.9 / 7.3                        |
| `stopped`      | `#9aa7b8` | 7.9 / 7.2 / 7.6                        |
| `signal-ink`   | `#06231a` | 9.4 on `signal` (primary button text)  |
| `danger-ink`   | `#2b0707` | 7.3 on `danger` (danger button text)   |

All text tokens meet 4.5:1 (WCAG 2.x); input border and focus ring (`signal`)
meet 3:1. `apps/web/src/lib/contrast.test.ts` parses the hex values from
`globals.css` and enforces these ratios, so changing a token that drops below
the limit fails the tests. The active sidebar item and hover state use `text`
on `line` (10.4:1); `text-muted` on `line` is 5.6:1
(both text, 4.5:1); `danger` on `surface` is 6.9:1.

`apps/web/src/lib/hard-colors.test.ts` scans `apps/web/src` (tests excluded) and
fails on hex colours, `rgb()/hsl()`, Tailwind palette classes, `black`/`white`
classes and gradients outside `globals.css` and `components/brand/logo.tsx`. The
only other exception is `components/totp-qr.tsx` (black on white, so
authenticator apps can scan the QR code).

- Radii: controls 10 px (`rounded-control`), panels 14-16 px (`rounded-panel`).
- Interactive elements have a minimum height of 44 px (`min-h-control`); table
  rows use the same height (`.orvo-table`, `components/ui/table.tsx`).
- Fonts via `next/font/google` in `layout.tsx`: Space Grotesk (`font-display`,
  headings and wordmark), Inter (`font-sans`), JetBrains Mono (`font-mono`).
  They are downloaded at build time and served by the app itself; there is no
  request to Google at runtime. **The build therefore needs network access.**
  For offline builds, switch to `next/font/local` with checked-in font files
  (OFL licence).
- Components: `Logo`/`LogoMark`, `StatusBadge` (dot plus word, mapping in
  `lib/status.ts`), `Button` (`primary`, `secondary`, `danger`; the old
  `default`, `destructive`, `outline`, `ghost`, `link` stay as compatible
  variants), `Dialog`, `Card`, `Table`.
- Rules: no gradients; the dialog backdrop is the only dimming/shadow layer;
  `prefers-reduced-motion` disables transitions and animations; state is never
  conveyed by colour alone.

Follow-ups (not part of this change):

- SDK changes (`navigation`, summary in `packages/plugin-sdk`).
- Command palette behind "Search or jump", and dashboard cards.
- Content for the Hosts, Network and Activity pages.
- SDK change for plugin `navigation` / summary (placement of plugin views in
  the fixed sections).
- Remove the compatibility button variants.

### Dashboard

The overview page (`/`) shows one `PluginSummaryCard` per enabled plugin in a
grid (`repeat(auto-fill, minmax(300px, 1fr))`), followed by "Needs attention"
and "Recent actions". The summary contract lives in
`apps/web/src/lib/dashboard/summary.ts` (zod): `id`, `name`, `abbr`, `status`
(`connected` | `warning` | `not-configured`), at most three `metrics`
(`label`/`value`) and exactly one `link`. Summaries are foreign input: strings
are length-limited, invalid entries are dropped, links must be relative paths
(single leading `/`; no `//`, scheme or backslash) and everything is rendered as
text only. A plugin without summary renders the dimmed card "Set up in
settings" (link to `/settings/plugins`). Dimming uses the `text-faint` token,
not opacity: `text-faint` on `surface` is 6.1:1 (>= 4.5), `warning`/`signal` on
`surface` 9.9:1, focus ring 3:1 (enforced by `contrast.test.ts`). Until #42
there is no summary source, so the page shows dimmed cards and empty sections.

Dashboard follow-ups: add `summary` and `navigation` to `packages/plugin-sdk`
(needs human review), real summary source (#42), recent actions from the audit
log, Docker summary.

## Conventions

- Monorepo with pnpm workspaces; Node >= 22.13; TypeScript strict.
- Go modules in `services/executor` (standard library first) and
  `services/agent` (standard library only).
- Every package has `typecheck` and `test` scripts; root `pnpm check` runs
  everything (see [AGENTS.md](AGENTS.md)).

## Docker plugin

`plugins/docker` (`@orvo/plugin-docker`, ADR 0003) is the first first-party plugin. It holds no
credentials and only talks to the core over stdio JSON-RPC (protocol v3).

- **Manifest** (`manifest.json`, the file the catalog reads): resources `docker.host` (category
  `host`) and `docker.container` (category `workload`), both with source label `Docker`, so they
  appear in the fixed Hosts and Workloads sections; the plugin adds no sidebar entries. Actions
  `start`, `stop`, `restart` (`stop` and `restart` are `destructive` with a confirm text).
  `container.logs`, `container.sidecar` and `container.exec` are pure capability declarations
  without an action or code. A logs view is a follow-up: the broker allowlist does not expose the
  stream action.
- **Process** (`src/`): `rpc.ts` answers `core.handshake`, `core.health`, `core.shutdown` and
  `plugin.invoke` and sends `core.executor.invoke` with the `invokeId` of the running invoke.
  `executor.ts` is a thin client for the five fixed broker actions (`docker.container.list`,
  `inspect`, `start`, `stop`, `restart`); every upstream answer is checked with zod and failures
  map to stable error codes without raw text. `protocol.ts` mirrors the core protocol constants;
  `protocol.test.ts` compares them with the core sources.
- The entry point is `dist/index.js` (run `pnpm build`). The core Docker code stays in place until
  a later ticket removes it.
