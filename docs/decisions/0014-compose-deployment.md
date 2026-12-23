# 0014 - Docker Compose deployment for homelabs

## Status

Accepted

## Context

Users need a simple, safe way to run Orvo on a homelab machine. The ticket
"Packaging" asked for a Compose file with web, api, executor and PostgreSQL.
When approving the plan (2026-12-19) the operator confirmed that ADR 0005
stays binding: SQLite, no database container. ADR 0007 decided that there is
no Compose file; that was written for local development and is narrowed here.

## Decision

1. ADR 0007 point 1 ("no Compose file") now applies to **local development
   only**. `deploy/compose.yml` is the supported way to _run_ Orvo. There is
   still no database container (ADR 0005): the SQLite file lives in a volume
   of the API container.
2. Services: `init` (one-shot), `executor`, `api`, `web`. Only `web`
   publishes a port, by default `127.0.0.1:3000`. `api` and `executor` are
   attached to networks with `internal: true` and are not reachable from the
   host or LAN. LAN or Tailscale access is an explicit choice, always with TLS
   terminated by a reverse proxy or `tailscale serve`.
3. Only `executor` mounts `/var/run/docker.sock`. It runs as a non-root user
   (uid 10001) with the host's docker group (`group_add` from `DOCKER_GID`),
   `read_only`, `cap_drop: ALL` and `no-new-privileges`. `api` and `web` use
   the same hardening and also run as uid 10001.
4. `init` runs `executor init -if-missing`. It creates PKI and credential key
   only if they do not exist, never replaces anything (it rejects `-force`)
   and refreshes the API client certificates in a separate volume. The
   compose file never uses `-force`.
5. No secrets in images or in the compose file. Keys and certificates are
   generated at runtime into volumes. `deploy/.env` is gitignored;
   `deploy/.env.example` documents the settings.
6. Base images are pinned by digest. `scripts/pin-images.sh` resolves tags to
   digests; until it has been run, the Dockerfiles carry `REPLACE_ME`
   placeholders that make the build fail on purpose. Digests are never guessed.
7. `ORVO_API_URL` must be read at runtime. Next.js evaluates `rewrites()` at
   build time, so the `/api` proxy of the web app is a route handler that
   reads the variable per request. It forwards only below `/api/` to the fixed
   API host.
8. Backup scope: the SQLite database (consistent copy via `sqlite3 .backup`
   or with the API stopped) and the executor data directory. The credential
   key must be stored separately from the credentials it protects.
9. CI builds the images but does not publish them.

## Consequences

- The Docker socket gives the executor root-equivalent access to the host.
  Hardening reduces the blast radius but does not remove the risk; the README
  says so.
- The executor gained two small CLI features for containers: `init
-if-missing` and `healthcheck` (TCP connect only; the distroless image has no
  shell or curl).
- The `/api` proxy is application code in `apps/web` instead of
  configuration; it is covered by unit tests.
- Publishing images, signing and PostgreSQL remain later tickets.
