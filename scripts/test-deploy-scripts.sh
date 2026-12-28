#!/usr/bin/env bash
# Tests scripts/install.sh and scripts/update.sh with fake docker/git binaries
# on PATH and a temporary repository copy (no network, no real Docker).
set -euo pipefail

root="$(cd "$(dirname "$0")/.." && pwd)"
work="$(mktemp -d)"
trap 'rm -rf -- "$work"' EXIT

fails=0
pass() { echo "ok   - $1"; }
fail() { echo "FAIL - $1" >&2; fails=$((fails + 1)); }

secret="s3cret-setup-token-XYZ"
bin="$work/bin"
mkdir -p "$bin"

cat >"$bin/docker" <<'EOF2'
#!/usr/bin/env bash
echo "docker $*" >>"$FAKE_LOG"
case "$1" in
  info) exit "${FAKE_INFO_RC:-0}" ;;
  buildx) exit "${FAKE_BUILDX_RC:-0}" ;;
  inspect) echo "${FAKE_HEALTH:-healthy}"; exit 0 ;;
  run) exit "${FAKE_RUN_RC:-0}" ;;
  compose)
    shift
    while [ "${1:-}" = -f ] || [ "${1:-}" = --env-file ]; do shift 2; done
    case "$1" in
      version) echo "${FAKE_COMPOSE_VERSION:-2.29.1}" ;;
      ps) [ ! -f "$FAKE_STATE/up" ] || echo "cid-${*: -1}" ;;
      up) touch "$FAKE_STATE/up"; exit "${FAKE_UP_RC:-0}" ;;
      logs) echo "Setup token: $FAKE_SECRET" ;;
    esac
    ;;
esac
exit 0
EOF2
cat >"$bin/git" <<'EOF2'
#!/usr/bin/env bash
echo "git $*" >>"$FAKE_LOG"
case "$1" in
  status) [ -z "${FAKE_GIT_DIRTY:-}" ] || echo " M README.md" ;;
  rev-parse)
    case "$*" in
      *--abbrev-ref*) echo main ;;
      *--verify*) case "$*" in *badref*) exit 1 ;; esac; echo bbbb2222 ;;
      *) echo aaaa1111 ;;
    esac
    ;;
  log) echo "bbbb2222 feat: new thing" ;;
esac
exit 0
EOF2
chmod 0755 "$bin/docker" "$bin/git"

# new_repo <name>: a minimal pinned repository copy; prints its path
new_repo() {
  local r="$work/$1"
  mkdir -p "$r/scripts" "$r/deploy" "$r/apps/api" "$r/apps/web" "$r/services/executor"
  cp "$root"/scripts/install.sh "$root"/scripts/update.sh "$root"/scripts/lib-deploy.sh "$r/scripts/"
  cp "$root"/deploy/compose.yml "$r/deploy/"
  sed 's/^ORVO_WEB_PORT=.*/ORVO_WEB_PORT=39517/' "$root/deploy/.env.example" >"$r/deploy/.env.example"
  for d in apps/api apps/web services/executor; do
    echo "FROM base@sha256:0000000000000000000000000000000000000000000000000000000000000000" >"$r/$d/Dockerfile"
  done
  echo "$r"
}

# run_s <repo> <script> [args]: runs with fakes; output in $work/out, log in $work/log
run_s() {
  local r="$1" s="$2"
  shift 2
  rm -rf "$work/state"
  mkdir -p "$work/state"
  : >"$work/log"
  FAKE_LOG="$work/log" FAKE_STATE="$work/state" FAKE_SECRET="$secret" \
    ORVO_POLL_INTERVAL=1 ORVO_DOCKER_SOCK="$work/sock" HOME="$work/home" \
    PATH="$bin:$PATH" bash "$r/scripts/$s" "$@" >"$work/out" 2>&1
}
: >"$work/sock"
mkdir -p "$work/home"
sock_gid="$(stat -c %g "$work/sock")"

# --- install
r="$(new_repo r1)"
if run_s "$r" install.sh --timeout 5 &&
  [ "$(stat -c %a "$r/deploy/.env")" = 600 ] &&
  grep -q "^DOCKER_GID=$sock_gid$" "$r/deploy/.env" &&
  grep -q '^ORVO_BIND_ADDR=127.0.0.1$' "$r/deploy/.env" &&
  grep -q 'up -d --build' "$work/log" &&
  grep -q 'http://127.0.0.1:3000/setup' "$work/out" &&
  grep -q 'logs api | grep -i setup' "$work/out"; then
  pass "install creates .env (0600, DOCKER_GID), starts and prints the token command"
else fail "install creates .env"; cat "$work/out" >&2; fi

if ! grep -rq "$secret" "$work/out" "$r/deploy/.env"; then pass "setup token is never printed"; else fail "token printed"; fi

echo "# my edit" >>"$r/deploy/.env"
before="$(cat "$r/deploy/.env")"
if run_s "$r" install.sh --timeout 5 && [ "$(cat "$r/deploy/.env")" = "$before" ]; then
  pass "second run keeps the existing .env unchanged"
else fail "existing .env kept"; cat "$work/out" >&2; fi

# --- prerequisites
r="$(new_repo r2)"
if ! FAKE_COMPOSE_VERSION=2.20.1 run_s "$r" install.sh && grep -q 'v2.23 or newer' "$work/out" && [ ! -e "$r/deploy/.env" ]; then
  pass "old Compose stops the install with a clear message"
else fail "old compose"; fi
if ! FAKE_BUILDX_RC=1 run_s "$r" install.sh && grep -q 'buildx is required' "$work/out"; then
  pass "missing buildx stops the install"
else fail "buildx"; fi
if ! FAKE_INFO_RC=1 run_s "$r" install.sh && grep -q 'Docker daemon' "$work/out"; then
  pass "unreachable Docker daemon stops the install"
else fail "docker info"; fi

# --- pins
sed -i 's/@sha256:0*/@sha256:REPLACE_ME_x/' "$r/apps/web/Dockerfile"
if ! run_s "$r" install.sh && grep -q 'scripts/pin-images.sh' "$work/out" && ! grep -q 'up -d' "$work/log"; then
  pass "REPLACE_ME digests stop the install and point to pin-images.sh"
else fail "REPLACE_ME"; cat "$work/out" >&2; fi

# --- health timeout
r="$(new_repo r3)"
if ! FAKE_HEALTH=starting run_s "$r" install.sh --timeout 2 && grep -q 'not healthy after 2s' "$work/out"; then
  pass "health timeout exits non-zero"
else fail "health timeout"; fi

# --- dry-run and --bind/--origin
r="$(new_repo r4)"
if run_s "$r" install.sh --dry-run --bind 192.168.1.5 --origin https://orvo.example && [ ! -e "$r/deploy/.env" ] &&
  ! grep -Ev ' version' "$work/log" | grep -Eq '^docker (compose|run)' && grep -q 'dry-run' "$work/out"; then
  pass "install --dry-run changes nothing"
else fail "dry-run"; cat "$work/out" >&2; fi
run_s "$r" install.sh --timeout 5 >/dev/null || true
if grep -q '^ORVO_BIND_ADDR=127.0.0.1$' "$r/deploy/.env" && grep -q '^ORVO_COOKIE_SECURE=false$' "$r/deploy/.env"; then
  pass "default bind address stays 127.0.0.1 without flags"
else fail "default bind"; fi
if run_s "$r" install.sh --timeout 5 --bind 0.0.0.0 --origin http://orvo.lan &&
  grep -q '^ORVO_BIND_ADDR=0.0.0.0$' "$r/deploy/.env" && grep -q '^ORVO_WEB_ORIGIN=http://orvo.lan$' "$r/deploy/.env" &&
  grep -q 'WARNING' "$work/out" && grep -q 'TLS note' "$work/out"; then
  pass "--bind/--origin change .env only with the flags, warn and print the TLS note"
else fail "bind flags"; cat "$work/out" >&2; fi
if run_s "$r" install.sh --timeout 5 --origin https://orvo.example && grep -q '^ORVO_COOKIE_SECURE=true$' "$r/deploy/.env"; then
  pass "https origin sets ORVO_COOKIE_SECURE=true"
else fail "cookie secure"; fi
cp "$r/deploy/.env" "$work/env.before"
for bad in 'x
y=1' 'http://a;rm -rf' 'https://host/path' '$(id)'; do
  if run_s "$r" install.sh --origin "$bad" 2>/dev/null; then fail "bad origin accepted"; fi
done
for bad in '1.2.3' '999.1.1.1' '1.1.1.1;ls'; do
  if run_s "$r" install.sh --bind "$bad" 2>/dev/null; then fail "bad bind accepted"; fi
done
if cmp -s "$r/deploy/.env" "$work/env.before"; then pass "invalid --bind/--origin values are rejected, .env untouched"; else fail "bad values changed .env"; fi

# --- update
r="$(new_repo u1)"
run_s "$r" install.sh --timeout 5 >/dev/null
if FAKE_GIT_DIRTY=1 run_s "$r" update.sh; then fail "dirty tree accepted"; else
  if grep -q 'local changes' "$work/out" && ! grep -Eq 'git (pull|checkout)' "$work/log"; then pass "update refuses a dirty tree"; else fail "dirty message"; fi
fi

if run_s "$r" update.sh --backup-dir "$work/bk" --timeout 5; then
  stop_n="$(grep -n 'compose .* stop web api executor' "$work/log" | head -1 | cut -d: -f1)"
  build_n="$(grep -n 'compose .* build --pull' "$work/log" | head -1 | cut -d: -f1)"
  pull_n="$(grep -n '^git pull --ff-only' "$work/log" | head -1 | cut -d: -f1)"
  runs="$(grep -c '^docker run .*tar' "$work/log" || true)"
  if [ -n "$stop_n" ] && [ -n "$build_n" ] && [ "$stop_n" -lt "$build_n" ] && [ "$runs" = 3 ] && [ "$pull_n" -gt "$stop_n" ] &&
    grep -q 'feat: new thing' "$work/out" && [ "$(stat -c %a "$work/bk"/orvo-*)" = 700 ] && grep -q 'encrypt' "$work/out"; then
    pass "update: backup (3 archives) runs before pull and rebuild; range shown; key reminder"
  else fail "update order"; cat "$work/log" >&2; fi
else fail "update run"; cat "$work/out" >&2; fi

if ! FAKE_RUN_RC=1 run_s "$r" update.sh --backup-dir "$work/bk" &&
  awk '/ stop web api executor/{s=NR} / start executor api web/{if(s)t=NR} END{exit !(s&&t&&t>s)}' "$work/log" &&
  ! grep -q 'build --pull' "$work/log"; then
  pass "failed backup restarts the stopped services and aborts the update"
else fail "backup trap"; cat "$work/log" >&2; fi

if ! FAKE_HEALTH=unhealthy run_s "$r" update.sh --backup-dir "$work/bk" --timeout 2 &&
  grep -q 'git checkout --detach aaaa1111' "$work/out" && grep -q 'executor-key' "$work/out" && grep -q "$work/bk/orvo-" "$work/out"; then
  pass "health failure prints rollback steps with the backup path and exits non-zero"
else fail "rollback hints"; cat "$work/out" >&2; fi

if run_s "$r" update.sh --no-backup --timeout 5 && grep -q 'WARNING: --no-backup' "$work/out" && ! grep -q 'stop web api executor' "$work/log"; then
  pass "--no-backup warns and skips the backup"
else fail "no-backup"; fi

if ! run_s "$r" update.sh --ref badref 2>/dev/null && ! run_s "$r" update.sh --ref '-x;ls' 2>/dev/null; then
  pass "--ref accepts only verified refs"
else fail "ref validation"; fi
if run_s "$r" update.sh --ref v1.2.0 --no-backup --timeout 5 && grep -q 'git checkout --detach bbbb2222' "$work/log"; then
  pass "--ref checks out the resolved commit"
else fail "ref checkout"; fi

if run_s "$r" update.sh --dry-run && ! grep -Eq 'git (pull|checkout|fetch)|^docker (compose|run)' "$work/log" | grep -v 'version'; then
  pass "update --dry-run changes nothing"
else fail "update dry-run"; cat "$work/log" >&2; fi

if ! grep -rq "$secret" "$work/out"; then pass "no secret in update output"; else fail "secret in output"; fi

[ "$fails" -eq 0 ] || { echo "test-deploy-scripts: $fails failure(s)" >&2; exit 1; }
echo "test-deploy-scripts: all passed"
