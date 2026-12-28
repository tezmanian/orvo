#!/usr/bin/env bash
# Shared helpers for scripts/install.sh and scripts/update.sh. Sourced, not run.
# Callers set ROOT (repository root) and cd into it before using these.
# shellcheck disable=SC2034

DRY_RUN=0
SERVICES=(executor api web)
ENV_FILE=deploy/.env
POLL_INTERVAL="${ORVO_POLL_INTERVAL:-3}"

info() { printf '%s\n' "$*"; }
warn() { printf 'WARNING: %s\n' "$*" >&2; }
die() {
  printf 'ERROR: %s\n' "$*" >&2
  exit 1
}

# compose <args>: the fixed Compose invocation (relative to the repository root).
compose() { docker compose -f deploy/compose.yml --env-file deploy/.env "$@"; }

# run <cmd...>: executes the command, or only prints it with --dry-run.
run() {
  if [ "$DRY_RUN" = 1 ]; then
    printf '[dry-run] %s\n' "$*"
  else
    "$@"
  fi
}

# version_ge <have> <want>: dotted numeric versions, true if have >= want.
version_ge() {
  local have="${1#v}" want="$2" i h w
  local -a hv wv
  IFS=. read -r -a hv <<<"$have"
  IFS=. read -r -a wv <<<"$want"
  for i in 0 1 2; do
    h="${hv[i]:-0}"
    w="${wv[i]:-0}"
    h="${h%%[!0-9]*}"
    h="${h:-0}"
    ((10#$h > 10#$w)) && return 0
    ((10#$h < 10#$w)) && return 1
  done
  return 0
}

# check_prereqs [git]: stops with a clear message if something is missing.
# Never uses sudo; root is only warned about.
check_prereqs() {
  [ "$(uname -s)" = Linux ] || die "Linux is required (found $(uname -s))."
  command -v git >/dev/null 2>&1 || die "git is required but was not found."
  command -v docker >/dev/null 2>&1 || die "Docker Engine is required but 'docker' was not found."
  docker info >/dev/null 2>&1 ||
    die "Cannot talk to the Docker daemon. Is it running, and is your user in the docker group? (This script never uses sudo.)"
  local cv
  cv="$(docker compose version --short 2>/dev/null)" ||
    die "Docker Compose v2 is required ('docker compose' not found)."
  version_ge "$cv" 2.23 || die "Docker Compose v2.23 or newer is required (found $cv)."
  docker buildx version >/dev/null 2>&1 ||
    die "Docker buildx is required but 'docker buildx' was not found."
  if [ "$(id -u)" = 0 ]; then
    warn "running as root. This is not needed if your user may use Docker."
  fi
}

# env_get <key> <default>: value of a key in deploy/.env (else .env.example, else default).
env_get() {
  local key="$1" def="$2" f v
  for f in "$ENV_FILE" deploy/.env.example; do
    if [ -f "$f" ]; then
      v="$(grep -E "^${key}=" "$f" | tail -n 1 | cut -d= -f2- || true)"
      if [ -n "$v" ]; then
        printf '%s' "$v"
        return 0
      fi
    fi
  done
  printf '%s' "$def"
}

# set_env_key <key> <value>: replaces the whole line of a known key in deploy/.env.
# The value must already be validated by the caller; it is written verbatim.
set_env_key() {
  local key="$1" val="$2" tmp line found=0
  tmp="$(mktemp "$ENV_FILE.XXXXXX")"
  while IFS= read -r line || [ -n "$line" ]; do
    if [[ "$line" == "$key="* ]]; then
      printf '%s=%s\n' "$key" "$val"
      found=1
    else
      printf '%s\n' "$line"
    fi
  done <"$ENV_FILE" >"$tmp"
  if [ "$found" != 1 ]; then
    rm -f -- "$tmp"
    die "$ENV_FILE has no $key= line; refusing to guess. Edit it by hand."
  fi
  mv -- "$tmp" "$ENV_FILE"
}

# check_pins: no Dockerfile may still contain REPLACE_ME digests. Never pins silently.
check_pins() {
  local -a files hits=()
  local f
  shopt -s nullglob
  files=(apps/*/Dockerfile services/*/Dockerfile)
  shopt -u nullglob
  for f in "${files[@]}"; do
    if grep -q '@sha256:REPLACE_ME' "$f"; then hits+=("$f"); fi
  done
  if [ "${#hits[@]}" -gt 0 ]; then
    warn "these Dockerfiles still contain REPLACE_ME digests: ${hits[*]}"
    die "Pin the base images first: scripts/pin-images.sh --dry-run, then scripts/pin-images.sh, and review 'git diff'."
  fi
}

# wait_healthy <timeout-seconds>: waits for executor, api and web to be healthy.
wait_healthy() {
  local timeout="$1" svc id st all summary deadline
  if [ "$DRY_RUN" = 1 ]; then
    info "[dry-run] wait up to ${timeout}s for ${SERVICES[*]} to be healthy"
    return 0
  fi
  deadline=$((SECONDS + timeout))
  while :; do
    all=1
    summary=""
    for svc in "${SERVICES[@]}"; do
      id="$(compose ps -q "$svc" 2>/dev/null || true)"
      id="${id%%$'\n'*}"
      st=missing
      if [ -n "$id" ]; then
        st="$(docker inspect -f '{{if .State.Health}}{{.State.Health.Status}}{{else}}{{.State.Status}}{{end}}' "$id" 2>/dev/null || echo unknown)"
      fi
      summary+=" $svc=$st"
      [ "$st" = healthy ] || all=0
    done
    if [ "$all" = 1 ]; then
      info "All services are healthy:$summary"
      return 0
    fi
    if [ "$SECONDS" -ge "$deadline" ]; then
      warn "services not healthy after ${timeout}s:$summary"
      return 1
    fi
    sleep "$POLL_INTERVAL"
  done
}

token_hint() {
  info "The one-time setup token is in the API log. Show it with:"
  info "  docker compose -f deploy/compose.yml --env-file deploy/.env logs api | grep -i setup"
}

is_uint() { [[ "$1" =~ ^[0-9]+$ ]]; }
