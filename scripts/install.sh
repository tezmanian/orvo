#!/usr/bin/env bash
# Installs Orvo with Docker Compose from this clone (see deploy/README.md).
# Run it from a clone; never pipe it into a shell. Safe to run again.
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
# shellcheck source=scripts/lib-deploy.sh
. "$ROOT/scripts/lib-deploy.sh"

usage() {
  cat <<'USAGE'
Usage: scripts/install.sh [options]

Checks prerequisites, creates deploy/.env if missing (mode 0600, DOCKER_GID
detected), refuses unpinned Dockerfiles, builds and starts Orvo and waits until
executor, api and web are healthy. An existing deploy/.env is never overwritten.

Options:
  --bind <ipv4>     Publish the web UI on this address (default 127.0.0.1).
                    Changes deploy/.env only when given. Needs TLS, see below.
  --origin <url>    Origin the browser uses, e.g. https://orvo.home.example
                    (scheme://host[:port], no path). Changes deploy/.env only
                    when given; sets ORVO_COOKIE_SECURE to match the scheme.
  --timeout <sec>   Health wait timeout (default 300).
  --dry-run         Print the steps; change nothing.
  -h, --help        Show this help.
USAGE
}

bind="" origin="" timeout=300
while [ $# -gt 0 ]; do
  case "$1" in
    --bind) [ $# -ge 2 ] || die "--bind needs a value"; bind="$2"; shift 2 ;;
    --origin) [ $# -ge 2 ] || die "--origin needs a value"; origin="$2"; shift 2 ;;
    --timeout) [ $# -ge 2 ] || die "--timeout needs a value"; timeout="$2"; shift 2 ;;
    --dry-run) DRY_RUN=1; shift ;;
    -h | --help) usage; exit 0 ;;
    *) usage >&2; die "unknown option: $1" ;;
  esac
done

is_uint "$timeout" || die "--timeout must be a number of seconds"

valid_ipv4() {
  local ip="$1" o
  local -a parts
  [[ "$ip" =~ ^[0-9]{1,3}(\.[0-9]{1,3}){3}$ ]] || return 1
  IFS=. read -r -a parts <<<"$ip"
  for o in "${parts[@]}"; do ((10#$o <= 255)) || return 1; done
}
[ -z "$bind" ] || valid_ipv4 "$bind" || die "--bind must be an IPv4 address like 127.0.0.1 or 192.168.1.10"
if [ -n "$origin" ]; then
  [[ "$origin" =~ ^https?://[A-Za-z0-9]([A-Za-z0-9.-]*[A-Za-z0-9])?(:[0-9]{1,5})?$ ]] ||
    die "--origin must look like https://host[:port] (no path, no spaces or special characters)"
fi

cd "$ROOT"
[ -f deploy/compose.yml ] || die "deploy/compose.yml not found; run this from a clone of the repository."

check_prereqs
sock="${ORVO_DOCKER_SOCK:-/var/run/docker.sock}"
[ -e "$sock" ] || die "$sock not found; the executor needs the Docker socket."

# 1. deploy/.env (never overwritten)
if [ -e "$ENV_FILE" ]; then
  info "Keeping existing $ENV_FILE."
elif [ "$DRY_RUN" = 1 ]; then
  info "[dry-run] create $ENV_FILE from deploy/.env.example (mode 0600) with DOCKER_GID=$(stat -c %g "$sock")"
else
  [ -f deploy/.env.example ] || die "deploy/.env.example not found."
  (umask 077 && cp deploy/.env.example "$ENV_FILE")
  chmod 0600 "$ENV_FILE"
  gid="$(stat -c %g "$sock")"
  is_uint "$gid" || die "could not determine the group id of $sock"
  set_env_key DOCKER_GID "$gid"
  info "Created $ENV_FILE (mode 0600, DOCKER_GID=$gid)."
fi

# 2. explicit --bind / --origin only
if [ -n "$bind" ] || [ -n "$origin" ]; then
  if [ "$DRY_RUN" = 1 ]; then
    [ -z "$bind" ] || info "[dry-run] set ORVO_BIND_ADDR=$bind in $ENV_FILE"
    [ -z "$origin" ] || info "[dry-run] set ORVO_WEB_ORIGIN=$origin and ORVO_COOKIE_SECURE in $ENV_FILE"
  else
    [ -z "$bind" ] || set_env_key ORVO_BIND_ADDR "$bind"
    if [ -n "$origin" ]; then
      set_env_key ORVO_WEB_ORIGIN "$origin"
      if [[ "$origin" == https://* ]]; then set_env_key ORVO_COOKIE_SECURE true; else set_env_key ORVO_COOKIE_SECURE false; fi
    fi
  fi
  [ -z "$bind" ] || [ "$bind" = 127.0.0.1 ] || warn "binding to $bind makes the web UI reachable from the network."
  if { [ -n "$bind" ] && [ "$bind" != 127.0.0.1 ]; } || [ -n "$origin" ]; then
    case "$origin" in
      https://*) ;;
      *)
        if [ -n "$bind" ] && [ "$bind" != 127.0.0.1 ]; then
          warn "no https origin given: the login would be served over plain HTTP. Do not do this on a LAN."
        elif [ -n "$origin" ] && [[ "$origin" != http://127.0.0.1* && "$origin" != http://localhost* ]]; then
          warn "the origin is plain http on a non-loopback host."
        fi
        ;;
    esac
  fi
  info "TLS note: do not serve Orvo over plain HTTP on a LAN. Keep it on 127.0.0.1 and put a TLS"
  info "terminator (Tailscale serve, Caddy, ...) in front, with ORVO_WEB_ORIGIN=https://<name> and"
  info "ORVO_COOKIE_SECURE=true. See deploy/README.md, section 'Access from the LAN or over Tailscale'."
fi

if [ -f "$ENV_FILE" ] && [ -z "$(env_get DOCKER_GID '')" ]; then
  die "DOCKER_GID is empty in $ENV_FILE. Set it to: $(stat -c %g "$sock")"
fi

# 3. pins
check_pins

# 4. free port (our own running web container does not count)
port="$(env_get ORVO_WEB_PORT 3000)"
is_uint "$port" || die "ORVO_WEB_PORT in $ENV_FILE is not a number"
host="$(env_get ORVO_BIND_ADDR 127.0.0.1)"
[ -z "$bind" ] || host="$bind"
[ "$host" != 0.0.0.0 ] || host=127.0.0.1
own=""
if [ -f "$ENV_FILE" ]; then own="$(compose ps -q web 2>/dev/null || true)"; fi
if [ -z "$own" ] && (exec 3<>"/dev/tcp/$host/$port") 2>/dev/null; then
  die "port $port on $host is already in use. Free it or set ORVO_WEB_PORT in $ENV_FILE."
fi

# 5. build and start
run compose up -d --build
if ! wait_healthy "$timeout"; then
  info "Look at the logs: docker compose -f deploy/compose.yml --env-file deploy/.env logs --tail=100"
  die "Orvo did not become healthy."
fi

if [ "$DRY_RUN" = 1 ]; then
  info "Dry run finished; nothing was changed."
  exit 0
fi
url="$(env_get ORVO_WEB_ORIGIN http://127.0.0.1:3000)"
info ""
info "Orvo is running. Open ${url}/setup"
token_hint
