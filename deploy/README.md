# Running Orvo with Docker Compose

This directory contains the supported way to run Orvo on a homelab machine
(ADR 0014). Four containers are started: `init` (one-shot bootstrap),
`executor`, `api` and `web`. There is no database container: Orvo uses SQLite
(ADR 0005), stored in a volume.

## Security model in short

- Only `web` publishes a port, by default **`127.0.0.1:3000`**. `api` and
  `executor` are on internal Compose networks and are not reachable from the
  host or the LAN.
- Only `executor` mounts **`/var/run/docker.sock`**. Anyone who can use that
  socket has root-equivalent access to the host. The container is hardened
  (non-root user, `read_only`, `cap_drop: ALL`, `no-new-privileges`, no
  published port, mTLS-only API with a fixed list of actions), which reduces
  but does not remove this risk. Do not expose the executor, and keep the
  machine's own access rules (SSH, firewall) tight.
- Images contain no secrets. The PKI, the credential key and all certificates
  are generated at first start into volumes.
- All containers run as a non-root user (uid 10001) with a read-only root file
  system.

## Requirements

- A Linux host with Docker Engine and Docker Compose v2.23 or newer.
- A clone of this repository (the images are built locally; nothing is
  published yet).
- Network access for the build (base images, npm packages).

## Quick install and update

From a clone of this repository (never pipe the scripts into a shell). The
manual steps below stay valid; the scripts only automate them.

```sh
scripts/install.sh              # first install, safe to run again
scripts/update.sh               # backup, git pull --ff-only, rebuild, health check
```

`scripts/install.sh` checks Linux, Docker Engine, Compose v2.23+, buildx, git
and the free port, creates `deploy/.env` (mode 0600, `DOCKER_GID` detected) if
it is missing and never overwrites an existing one, refuses Dockerfiles that
still contain `REPLACE_ME` digests (run `scripts/pin-images.sh` first, the
script never pins silently), builds, starts, waits until `executor`, `api` and
`web` are healthy and prints the URL and the command that shows the one-time
setup token (it does not print the token). It binds to `127.0.0.1` unless you
pass `--bind <ipv4>` and/or `--origin <https-url>`, which edit only the known
keys in `deploy/.env` and print the TLS note (see "Access from the LAN"
below). Other options: `--timeout <sec>`, `--dry-run`, `--help`.

`scripts/update.sh` refuses to run with local changes, fetches, shows the
commits that will be applied, takes the backup described under "Backup" (in
`~/orvo-backups/orvo-<timestamp>`, change with `--backup-dir`; encrypt
`executor-key.tgz` and store it separately), updates (`--ref <tag|commit>`
instead of a pull), rebuilds, restarts and waits for health. If anything fails
it exits non-zero and prints the exact rollback steps; it never rolls back by
itself. `--no-backup` skips the backup with a warning. Other options:
`--timeout <sec>`, `--dry-run`, `--help`.

## Pin the base images (once, and on every base image update)

Base images in the Dockerfiles are pinned by digest. A fresh checkout may still
contain `REPLACE_ME` placeholders, which make the build fail on purpose.
Resolve them with a machine that has Docker with buildx and network access:

```sh
scripts/pin-images.sh --dry-run   # shows tag -> digest
scripts/pin-images.sh             # rewrites the FROM lines
git diff                          # review before you commit
```

To update the base images later, run the script again and review the diff.
Never type digests by hand.

## Install

```sh
cp deploy/.env.example deploy/.env
stat -c %g /var/run/docker.sock          # group id of the docker socket
$EDITOR deploy/.env                      # set DOCKER_GID to that number
docker compose -f deploy/compose.yml --env-file deploy/.env up -d --build
```

`deploy/.env` is ignored by git and by the Docker build context; it holds
settings, not secrets.

### Smoke test (clean machine)

1. `docker compose -f deploy/compose.yml --env-file deploy/.env ps` shows
   `executor`, `api` and `web` as `healthy`; `init` has exited with code 0.
2. Only one port is published, on loopback:
   `docker compose -f deploy/compose.yml --env-file deploy/.env port web 3000`
   prints `127.0.0.1:3000`.
3. Get the one-time setup token from the API log:
   `docker compose -f deploy/compose.yml --env-file deploy/.env logs api | grep -i setup`
4. Open `http://127.0.0.1:3000/setup`, enter the token, create the admin
   account and enrol TOTP, then log in at `/login`.
5. Open the Docker page: the `local` host is listed with its containers
   (including the Orvo containers themselves).
6. Optional negative check: from another machine
   `curl http://<host-ip>:3000` must not connect.

### Settings (`deploy/.env`)

| Variable             | Default                 | Meaning                                                  |
| -------------------- | ----------------------- | -------------------------------------------------------- |
| `DOCKER_GID`         | (required)              | Group id of `/var/run/docker.sock`                       |
| `ORVO_BIND_ADDR`     | `127.0.0.1`             | Address the web UI is published on                       |
| `ORVO_WEB_PORT`      | `3000`                  | Host port of the web UI                                  |
| `ORVO_WEB_ORIGIN`    | `http://127.0.0.1:3000` | Origin the browser uses (scheme, host, port); must match |
| `ORVO_COOKIE_SECURE` | `false`                 | `true` as soon as the browser uses HTTPS                 |
| `ORVO_IMAGE_TAG`     | `local`                 | Tag of the locally built images                          |

## Access from the LAN or over Tailscale (with TLS)

Do not simply set `ORVO_BIND_ADDR=0.0.0.0`: that serves the login over plain
HTTP. Keep Orvo on loopback and put a TLS terminator in front. In both cases
set in `deploy/.env`:

```sh
ORVO_WEB_ORIGIN=https://<the name you use in the browser>
ORVO_COOKIE_SECURE=true
```

then `docker compose ... up -d` again. If the origin does not match, state
changing requests are rejected with 403; with `ORVO_COOKIE_SECURE=true` over
plain HTTP the login cookie is not accepted.

### Tailscale

```sh
tailscale serve --bg --https=443 http://127.0.0.1:3000
# ORVO_WEB_ORIGIN=https://<machine>.<tailnet>.ts.net
```

`tailscale serve` (not `funnel`) keeps Orvo reachable inside your tailnet only
and uses a Tailscale-managed certificate.

### LAN with a reverse proxy (Caddy example)

Run Caddy on the same host (outside this Compose project) so it can reach
`127.0.0.1:3000`:

```caddyfile
orvo.home.example {
    tls internal            # or a certificate from your own CA / ACME DNS challenge
    reverse_proxy 127.0.0.1:3000 {
        flush_interval -1   # do not buffer the live container logs (SSE)
    }
}
```

Traefik or nginx work the same way; make sure response buffering is off for
`text/event-stream`. Allow only the proxy port in your firewall. Orvo is not
meant to be reachable from the internet.

## Upgrade

```sh
git pull
scripts/pin-images.sh --dry-run          # optional: see whether base images changed
docker compose -f deploy/compose.yml --env-file deploy/.env build --pull
docker compose -f deploy/compose.yml --env-file deploy/.env up -d
```

Take a backup first (below). Database migrations run automatically when the
API starts. `init` runs again but never replaces an existing PKI or credential
key (it uses `-if-missing`, never `-force`); it only refreshes the client
certificate files in the `executor-client` volume. Check `ps` and the API log
afterwards; to roll back, restore the backup and check out the previous
version.

## Backup

What needs a backup:

| Volume               | Contents                                                         |
| -------------------- | ---------------------------------------------------------------- |
| `orvo_api-data`      | `orvo.db` (SQLite: users, sessions, audit log, plugin state)     |
| `orvo_executor-data` | PKI, `credentials.key`, `credentials/` (encrypted entries), logs |

`orvo_executor-client` is derived from the PKI and does not need a backup.

> **The credential key must be stored separately.** `credentials.key` decrypts
> everything in `credentials/`. Keep the two in different places with
> different access rights, and encrypt the key backup (for example with `age`
> or `gpg`). A backup that contains both gives its reader every stored secret.
> Losing the key means losing the stored credentials. See
> [docs/backup-credentials.md](../docs/backup-credentials.md).

The commands use the already built API image as a tool container (it has
`tar`); no extra image is pulled. `BK` is the backup directory.

```sh
BK=/path/to/backups/orvo-$(date +%F); mkdir -p "$BK"
C="docker compose -f deploy/compose.yml --env-file deploy/.env"

# Stop writers for a consistent snapshot (a few seconds of downtime).
$C stop web api executor

tool() { docker run --rm --user 0 --entrypoint tar "$@"; }
# 1. SQLite database (WAL mode: the -wal/-shm files are part of the snapshot).
tool -v orvo_api-data:/data:ro -v "$BK":/backup orvo/api:local \
  czf /backup/api-data.tgz -C /data .
# 2. Executor data WITHOUT the credential key ...
tool -v orvo_executor-data:/data:ro -v "$BK":/backup orvo/api:local \
  czf /backup/executor-data.tgz --exclude=./credentials.key -C /data .
# 3. ... and the key as its own archive.
tool -v orvo_executor-data:/data:ro -v "$BK":/backup orvo/api:local \
  czf /backup/executor-key.tgz -C /data ./credentials.key

$C start executor api web
# Now encrypt executor-key.tgz and move it away from the other two files.
```

Without downtime, `orvo.db` can instead be copied consistently while the API
runs, with SQLite's own backup:

```sh
sqlite3 "$(docker volume inspect -f '{{.Mountpoint}}' orvo_api-data)/orvo.db" \
  ".backup '$BK/orvo.db'"          # run as root, needs the sqlite3 CLI on the host
```

Copying `orvo.db` with `cp` while the API runs is **not** safe.

## Restore

```sh
BK=/path/to/backups/orvo-2026-12-19        # the backup to restore
C="docker compose -f deploy/compose.yml --env-file deploy/.env"
$C down                                    # keeps the volumes
tool() { docker run --rm --user 0 --entrypoint tar "$@"; }

# Decrypt executor-key.tgz and put it next to the other archives first.
# Wipe the target volumes' contents, then unpack (ownership is restored).
docker run --rm --user 0 --entrypoint sh -v orvo_api-data:/data orvo/api:local \
  -c 'find /data -mindepth 1 -delete'
docker run --rm --user 0 --entrypoint sh -v orvo_executor-data:/data orvo/api:local \
  -c 'find /data -mindepth 1 -delete'
tool -v orvo_api-data:/data -v "$BK":/backup:ro orvo/api:local xzf /backup/api-data.tgz -C /data
tool -v orvo_executor-data:/data -v "$BK":/backup:ro orvo/api:local xzf /backup/executor-data.tgz -C /data
tool -v orvo_executor-data:/data -v "$BK":/backup:ro orvo/api:local xzf /backup/executor-key.tgz -C /data

$C up -d
```

On a new machine, run `$C create` first so the volumes exist (or let
`up` create them and run the restore with the stack stopped), and set
`DOCKER_GID` for that machine in `deploy/.env`.

Verify the restore:

1. `ps` shows `executor`, `api` and `web` as `healthy`. The executor refuses to
   start without a valid PKI and credential key, so a healthy executor means
   both were restored.
2. Log in at the web UI with an existing account; the audit log still shows
   the earlier entries.
3. The Docker page lists your containers.
4. No new setup token appears in the API log (a new one means the database was
   not restored).

If you restored a database without the matching executor volume (or the other
way round), the old credentials are unreadable; re-create them. Never run
`executor init -force` on a working installation.

## Uninstall

`docker compose -f deploy/compose.yml --env-file deploy/.env down` stops
Orvo and keeps the data. Add `-v` only if you really want to delete the
volumes (database, PKI and credentials).
