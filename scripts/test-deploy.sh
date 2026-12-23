#!/usr/bin/env bash
# Static policy checks for the Compose deployment (deploy/compose.yml and the
# three Dockerfiles). No Docker, no network. Negative tests mutate temporary
# copies and expect the matching violation.
#
# ORVO_REQUIRE_PINNED=1 additionally fails on REPLACE_ME digest placeholders
# (use before a release; scripts/pin-images.sh fills them in).
set -euo pipefail

root="$(cd "$(dirname "$0")/.." && pwd)"
work="$(mktemp -d)"
trap 'rm -rf -- "$work"' EXIT

fails=0
pass() { echo "ok   - $1"; }
fail() { echo "FAIL - $1" >&2; fails=$((fails + 1)); }

dockerfiles=(services/executor/Dockerfile apps/api/Dockerfile apps/web/Dockerfile)
secret_re='(PASSWORD|PASSWD|SECRET|TOKEN|API_?KEY|PRIVATE_?KEY|CREDENTIAL)'
port_re='^["'"'"']?(127\.0\.0\.1|\$\{ORVO_BIND_ADDR:-127\.0\.0\.1\}):'

# svc_block <compose> <service>: lines of one top-level service.
svc_block() {
  awk -v want="$2" '
    /^services:/ { ins = 1; next }
    ins && /^[^ #]/ { ins = 0 }
    ins && /^  [A-Za-z0-9_-]+:/ { name = $1; sub(/:$/, "", name); on = (name == want); next }
    ins && on { print }
  ' "$1"
}

# service_names <compose>
service_names() {
  awk '
    /^services:/ { ins = 1; next }
    ins && /^[^ #]/ { ins = 0 }
    ins && /^  [A-Za-z0-9_-]+:/ { n = $1; sub(/:$/, "", n); print n }
  ' "$1"
}

# top_block <compose> <key>: lines of a top-level section such as networks.
top_block() {
  awk -v want="$2" '
    /^[^ #]/ { on = ($1 == want ":"); next }
    on { print }
  ' "$1"
}

# ports_of <block-on-stdin>: entries below "ports:".
ports_of() {
  awk '
    /^    ports:/ { p = 1; next }
    p && /^    [A-Za-z_]+:/ { p = 0 }
    p && /^      - / { sub(/^      - /, ""); print }
  '
}

# policy <root>: prints one violation per line.
policy() {
  local r="$1" c="$1/deploy/compose.yml" f svc line
  [ -f "$c" ] || { echo "missing deploy/compose.yml"; return; }

  # --- Dockerfiles
  for f in "${dockerfiles[@]}"; do
    [ -f "$r/$f" ] || { echo "missing $f"; continue; }
    local stages=""
    while IFS= read -r line; do
      [[ "$line" =~ ^FROM[[:space:]]+([^[:space:]]+)([[:space:]]+[Aa][Ss][[:space:]]+([^[:space:]]+))? ]] || continue
      local ref="${BASH_REMATCH[1]}" stage="${BASH_REMATCH[3]}"
      case " $stages " in *" $ref "*) ;; *)
        if [[ "$ref" =~ @sha256:[0-9a-f]{64}$ ]]; then
          :
        elif [[ "$ref" =~ @sha256:REPLACE_ME ]]; then
          if [ "${ORVO_REQUIRE_PINNED:-0}" = 1 ]; then echo "$f: placeholder digest in FROM $ref"; fi
        else
          echo "$f: FROM $ref is not pinned by @sha256 digest"
        fi
      esac
      stages="$stages $stage"
    done <"$r/$f"

    local user
    user="$(grep -E '^USER[[:space:]]' "$r/$f" | tail -n1 | awk '{print $2}')"
    case "$user" in
      "" | root | root:* | 0 | 0:*) echo "$f: final USER is missing or root" ;;
    esac
    if grep -Eiq "^(ENV|ARG)[[:space:]]+[A-Za-z0-9_]*${secret_re}[A-Za-z0-9_]*" "$r/$f"; then
      echo "$f: ENV/ARG with a secret-like name"
    fi
    if grep -Eiq "^[[:space:]]+[A-Za-z0-9_]*${secret_re}[A-Za-z0-9_]*=" "$r/$f"; then
      echo "$f: ENV continuation with a secret-like name"
    fi
  done
  grep -Eq '^VOLUME[[:space:]]+\[?"?/data/executor' "$r/services/executor/Dockerfile" 2>/dev/null ||
    echo "services/executor/Dockerfile: /data/executor is not a VOLUME"

  # --- Compose
  if grep -Eiq 'postgres|mariadb|mysql' "$c"; then echo "compose: database container or reference found (ADR 0005)"; fi
  for svc in init executor api web; do
    local b
    b="$(svc_block "$c" "$svc")"
    if [ -z "$b" ]; then echo "compose: service $svc missing"; continue; fi
    grep -Eq '^    read_only: true' <<<"$b" || echo "compose: $svc is not read_only"
    grep -Eq 'no-new-privileges:true' <<<"$b" || echo "compose: $svc lacks no-new-privileges"
    grep -Eq '^      - ALL$' <<<"$b" || echo "compose: $svc does not cap_drop ALL"
    if grep -Eq '^    (user|privileged|network_mode|pid|cap_add):' <<<"$b" &&
      grep -Eq '^    (user: *"?(root|0)|privileged: *true|network_mode: *host|pid: *host|cap_add:)' <<<"$b"; then
      echo "compose: $svc runs privileged, as root or in the host namespace"
    fi
  done
  while IFS= read -r svc; do
    if svc_block "$c" "$svc" | grep -q 'docker\.sock'; then
      [ "$svc" = executor ] || echo "compose: $svc mounts the Docker socket (only executor may)"
    fi
    if [ "$svc" != web ] && svc_block "$c" "$svc" | grep -Eq '^    ports:'; then
      echo "compose: $svc publishes a port (only web may)"
    fi
  done < <(service_names "$c")
  svc_block "$c" executor | grep -q '/var/run/docker.sock' || echo "compose: executor has no Docker socket mount"
  svc_block "$c" executor | grep -Eq 'DOCKER_GID' || echo "compose: executor lacks group_add DOCKER_GID"
  svc_block "$c" executor | grep -Eq 'service_completed_successfully' || echo "compose: executor does not wait for init"
  svc_block "$c" api | grep -Eq 'service_healthy' || echo "compose: api does not wait for a healthy executor"
  svc_block "$c" web | grep -Eq 'service_healthy' || echo "compose: web does not wait for a healthy api"
  svc_block "$c" init | grep -Eq -- '-force' && echo "compose: init uses -force (would replace PKI and credential key)"
  svc_block "$c" init | grep -Eq -- '-if-missing' || echo "compose: init is not idempotent (-if-missing)"

  local ports
  ports="$(svc_block "$c" web | ports_of)"
  [ -n "$ports" ] || echo "compose: web publishes no port"
  while IFS= read -r line; do
    [ -n "$line" ] || continue
    [[ "$line" =~ $port_re ]] ||
      echo "compose: published port $line is not bound to 127.0.0.1 by default"
  done <<<"$ports"

  top_block "$c" networks | awk '/^  executor-net:/ {on=1; next} /^  [A-Za-z]/ {on=0} on' | grep -Eq 'internal: true' ||
    echo "compose: executor-net is not internal: true"
  top_block "$c" volumes | grep -Eq '^  executor-data:' || echo "compose: executor-data volume missing"

  # No literal secret values in the environment of any service.
  if grep -Ev '^[[:space:]]*#' "$c" | grep -Ei "${secret_re}[A-Za-z_]*\"?:[[:space:]]+[^\$/[:space:]]" | grep -q .; then
    echo "compose: literal secret-like value in environment"
  fi

  # Ignore files keep secrets out of git and the build context.
  grep -Eq '^\.env$' "$r/.gitignore" 2>/dev/null || echo ".gitignore does not ignore .env"
  grep -Eq '\.env' "$r/.dockerignore" 2>/dev/null || echo ".dockerignore does not exclude .env files"
}

copy_tree() {
  local dest="$1" f
  mkdir -p "$dest/deploy" "$dest/services/executor" "$dest/apps/api" "$dest/apps/web"
  cp "$root/deploy/compose.yml" "$dest/deploy/"
  for f in "${dockerfiles[@]}"; do cp "$root/$f" "$dest/$f"; done
  cp "$root/.gitignore" "$root/.dockerignore" "$dest/"
}

# --- positive: the real files
out="$(policy "$root")"
if [ -z "$out" ]; then pass "deploy files satisfy the policy"; else fail "policy violations: $out"; fi
if grep -q 'REPLACE_ME' "$root"/services/executor/Dockerfile "$root"/apps/api/Dockerfile "$root"/apps/web/Dockerfile; then
  echo "note - base image digests are still placeholders; run scripts/pin-images.sh" >&2
fi

# --- negative: mutate a copy, expect the violation
# expect_violation <name> <expected substring> <file> <sed expression>
expect_violation() {
  local name="$1" want="$2" file="$3" expr="$4" t got
  t="$(mktemp -d -p "$work")"
  copy_tree "$t"
  sed -i -E "$expr" "$t/$file"
  if cmp -s "$t/$file" "$root/$file"; then fail "$name: mutation changed nothing"; return; fi
  got="$(policy "$t")"
  if grep -qF -- "$want" <<<"$got"; then pass "$name"; else fail "$name: expected '$want', got: $got"; fi
}

expect_violation "unpinned FROM is rejected" "not pinned by" apps/web/Dockerfile 's/@sha256:[^ ]+//'
expect_violation "root USER is rejected" "USER is missing or root" apps/api/Dockerfile 's/^USER .*/USER root/'
expect_violation "secret-like ENV is rejected" "secret-like name" apps/api/Dockerfile 's/^ENV NODE_ENV=production/ENV SESSION_SECRET=x NODE_ENV=production/;s/^    ORVO_API_PORT=4000/    API_TOKEN=abc/'
expect_violation "missing VOLUME is rejected" "not a VOLUME" services/executor/Dockerfile 's/^VOLUME/#VOLUME/'
expect_violation "Docker socket in api is rejected" "api mounts the Docker socket" deploy/compose.yml 's#^      - executor-client:/run/executor-client:ro#&\n      - /var/run/docker.sock:/var/run/docker.sock#'
expect_violation "LAN binding is rejected" "not bound to 127.0.0.1" deploy/compose.yml 's#\$\{ORVO_BIND_ADDR:-127\.0\.0\.1\}#0.0.0.0#'
expect_violation "default binding without address is rejected" "not bound to 127.0.0.1" deploy/compose.yml 's#(["\x27])\$\{ORVO_BIND_ADDR:-127\.0\.0\.1\}:#\1#'
expect_violation "published api port is rejected" "api publishes a port" deploy/compose.yml 's#^    restart: unless-stopped#&\n    ports:\n      - "127.0.0.1:4000:4000"#;t'
expect_violation "missing read_only is rejected" "web is not read_only" deploy/compose.yml '/^  web:/,/^networks:/ s/^    read_only: true/    read_only: false/'
expect_violation "missing no-new-privileges is rejected" "lacks no-new-privileges" deploy/compose.yml '/^  api:/,/^  web:/ s/no-new-privileges:true/seccomp:default/'
expect_violation "database service is rejected" "database container" deploy/compose.yml 's#^volumes:#  postgres: {}\n&#'
expect_violation "non-internal executor network is rejected" "executor-net is not internal" deploy/compose.yml '/^  executor-net:/,/^  app-net:/ s/internal: true/internal: false/'
expect_violation "init with -force is rejected" "init uses -force" deploy/compose.yml 's#-if-missing#-force -if-missing#'
expect_violation "literal secret in compose is rejected" "literal secret" deploy/compose.yml 's#^      ORVO_API_URL: .*#&\n      ORVO_SESSION_SECRET: hunter2#'
expect_violation "missing .env ignore is rejected" ".dockerignore does not exclude" .dockerignore 's/\.env/.nothing/'

# Placeholder digests are only a violation when pinning is required.
t="$(mktemp -d -p "$work")"
copy_tree "$t"
sed -i -E '0,/@sha256:[^ ]+/ s//@sha256:REPLACE_ME_run_scripts_pin-images_sh/' "$t/apps/web/Dockerfile"
if [ -n "$(policy "$t")" ]; then
  fail "placeholder digests must pass without ORVO_REQUIRE_PINNED: $(policy "$t")"
else
  pass "placeholder digests are tolerated by default"
fi
got="$(ORVO_REQUIRE_PINNED=1 policy "$t")"
if grep -q 'placeholder digest' <<<"$got"; then
  pass "ORVO_REQUIRE_PINNED rejects placeholder digests"
else
  fail "ORVO_REQUIRE_PINNED did not reject placeholders"
fi

# Fully pinned files pass even with ORVO_REQUIRE_PINNED=1.
t="$(mktemp -d -p "$work")"
copy_tree "$t"
digest="$(printf 'a%.0s' {1..64})"
sed -i "s/@sha256:REPLACE_ME_run_scripts_pin-images_sh/@sha256:$digest/" "$t"/services/executor/Dockerfile "$t"/apps/api/Dockerfile "$t"/apps/web/Dockerfile
got="$(ORVO_REQUIRE_PINNED=1 policy "$t")"
if [ -z "$got" ]; then pass "pinned digests satisfy ORVO_REQUIRE_PINNED"; else fail "pinned digests rejected: $got"; fi

if [ "$fails" -ne 0 ]; then
  echo "test-deploy: $fails check(s) failed" >&2
  exit 1
fi
echo "test-deploy: all checks passed"
