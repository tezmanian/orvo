#!/usr/bin/env bash
# Updates Orvo from this clone: backup, git update, rebuild, health check.
# See deploy/README.md. Never rolls back automatically; it prints the steps.
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
# shellcheck source=scripts/lib-deploy.sh
. "$ROOT/scripts/lib-deploy.sh"

usage() {
  cat <<'USAGE'
Usage: scripts/update.sh [options]

Refuses to run with local changes. Shows the commits that will be applied, takes
a backup (database volume and executor data; the credential key in its own
archive), updates the clone (git pull --ff-only, or --ref), rebuilds, restarts
and waits for health. If that fails, the exact rollback steps are printed.

Options:
  --ref <tag|commit>  Check out this existing tag or commit instead of pulling.
  --no-backup         Skip the backup (not recommended).
  --backup-dir <dir>  Parent directory for backups (default: ~/orvo-backups,
                      outside the clone). A directory orvo-<timestamp> is
                      created inside, mode 0700.
  --timeout <sec>     Health wait timeout (default 300).
  --dry-run           Print the steps; change nothing.
  -h, --help          Show this help.
USAGE
}

ref="" backup=1 backup_parent="${HOME:-/tmp}/orvo-backups" timeout=300
while [ $# -gt 0 ]; do
  case "$1" in
    --ref) [ $# -ge 2 ] || die "--ref needs a value"; ref="$2"; shift 2 ;;
    --no-backup) backup=0; shift ;;
    --backup-dir) [ $# -ge 2 ] || die "--backup-dir needs a value"; backup_parent="$2"; shift 2 ;;
    --timeout) [ $# -ge 2 ] || die "--timeout needs a value"; timeout="$2"; shift 2 ;;
    --dry-run) DRY_RUN=1; shift ;;
    -h | --help) usage; exit 0 ;;
    *) usage >&2; die "unknown option: $1" ;;
  esac
done

is_uint "$timeout" || die "--timeout must be a number of seconds"
if [ -n "$ref" ]; then
  [[ "$ref" =~ ^[A-Za-z0-9][A-Za-z0-9._/-]*$ ]] || die "--ref contains characters that are not allowed"
fi
case "$backup_parent" in
  *$'\n'* | "") die "--backup-dir is not valid" ;;
esac

cd "$ROOT"
[ -f deploy/compose.yml ] || die "deploy/compose.yml not found; run this from a clone of the repository."
check_prereqs
[ -f "$ENV_FILE" ] || die "$ENV_FILE not found. Run scripts/install.sh first."

if [ -n "$(git status --porcelain)" ]; then
  die "the clone has local changes. Commit, stash or discard them first (git status)."
fi

prev="$(git rev-parse HEAD)"
prev_branch="$(git rev-parse --abbrev-ref HEAD || true)"
tag="$(env_get ORVO_IMAGE_TAG local)"
image="orvo/api:$tag"

# 1. Fetch and show what will be applied.
target=""
if [ "$DRY_RUN" = 1 ]; then
  info "[dry-run] git fetch --tags"
  info "[dry-run] show the commit range, then ${ref:+git checkout --detach <$ref>}${ref:-git pull --ff-only}"
else
  git fetch --tags
  if [ -n "$ref" ]; then
    target="$(git rev-parse --verify --quiet "$ref^{commit}")" || die "--ref '$ref' is not an existing tag or commit."
  else
    target="$(git rev-parse --verify --quiet '@{u}')" || die "the current branch has no upstream; use --ref <tag>."
  fi
  info "Commits that will be applied ($prev..$target):"
  if [ "$target" = "$prev" ]; then
    info "  (none, already at this commit)"
  else
    git log --oneline "$prev..$target"
  fi
fi

# 2. Backup (before anything is changed).
bk=""
restart_needed=0
restart_cmd="docker compose -f deploy/compose.yml --env-file deploy/.env start executor api web"
on_exit() {
  local rc=$?
  trap - EXIT
  if [ "$restart_needed" = 1 ]; then
    warn "the backup did not finish; bringing the stopped services back up."
    compose start executor api web || warn "could not restart them. Run: $restart_cmd"
  fi
  exit "$rc"
}

backup_tar() { # <volume> <archive> <tar args...>
  local vol="$1" out="$2"
  shift 2
  docker run --rm --user 0 --entrypoint sh -v "$vol:/data:ro" -v "$bk:/backup" "$image" \
    -c 'umask 077; out="/backup/$1"; owner="$2"; shift 2; tar czf "$out" "$@" && chown "$owner" "$out"' \
    sh "$out" "$(id -u):$(id -g)" "$@"
}

if [ "$backup" = 1 ]; then
  bk="$backup_parent/orvo-$(date +%Y-%m-%d-%H%M%S)"
  if [ "$DRY_RUN" = 1 ]; then
    info "[dry-run] mkdir $bk (mode 0700)"
    info "[dry-run] stop web api executor"
    info "[dry-run] archive orvo_api-data -> api-data.tgz, orvo_executor-data (without credentials.key) -> executor-data.tgz, credentials.key -> executor-key.tgz"
    info "[dry-run] start executor api web"
  else
    trap on_exit EXIT
    trap 'exit 130' INT TERM
    (umask 077 && mkdir -p -- "$bk") || die "cannot create $bk"
    chmod 0700 "$bk"
    info "Backup in $bk (services are stopped for a few seconds)."
    restart_needed=1
    compose stop web api executor
    backup_tar orvo_api-data api-data.tgz -C /data .
    backup_tar orvo_executor-data executor-data.tgz --exclude=./credentials.key -C /data .
    backup_tar orvo_executor-data executor-key.tgz -C /data ./credentials.key
    compose start executor api web
    restart_needed=0
    trap - EXIT
    info "Backup done. executor-key.tgz decrypts all stored credentials: encrypt it (age or gpg)"
    info "and keep it apart from the other archives. See docs/backup-credentials.md."
  fi
else
  warn "--no-backup: skipping the backup. If the update fails, the database and credentials cannot be restored."
fi

# 3. Update the clone.
if [ "$DRY_RUN" = 1 ]; then
  info "[dry-run] check Dockerfiles for REPLACE_ME digests"
else
  if [ -n "$ref" ]; then git checkout --detach "$target"; else git pull --ff-only; fi
fi

rollback_steps() {
  local q
  q="$(printf '%q' "$bk")"
  info ""
  info "Update failed. Nothing was rolled back automatically. To go back:"
  info "  1. git checkout --detach $prev"
  [ -z "$prev_branch" ] || [ "$prev_branch" = HEAD ] || info "     (later: git switch $prev_branch)"
  info "  2. docker compose -f deploy/compose.yml --env-file deploy/.env up -d --build"
  if [ -n "$bk" ] && [ "$backup" = 1 ]; then
    info "  3. Only if data is damaged, restore the backup (see deploy/README.md, 'Restore'):"
    info "     decrypt the key archive first, then with BK=$q:"
    info "       docker compose -f deploy/compose.yml --env-file deploy/.env down"
    info "       for v in orvo_api-data orvo_executor-data; do docker run --rm --user 0 --entrypoint sh -v \$v:/data $image -c 'find /data -mindepth 1 -delete'; done"
    info "       for p in api-data:orvo_api-data executor-data:orvo_executor-data executor-key:orvo_executor-data; do docker run --rm --user 0 --entrypoint tar -v \"\${p#*:}\":/data -v \"\$BK\":/backup:ro $image xzf \"/backup/\${p%%:*}.tgz\" -C /data; done"
    info "       docker compose -f deploy/compose.yml --env-file deploy/.env up -d"
  fi
  info "Logs: docker compose -f deploy/compose.yml --env-file deploy/.env logs --tail=100"
}

# 4. Rebuild, restart, wait.
if [ "$DRY_RUN" != 1 ]; then
  if ! check_pins_quiet=$(check_pins 2>&1); then
    printf '%s\n' "$check_pins_quiet" >&2
    rollback_steps
    exit 1
  fi
fi
if ! { run compose build --pull && run compose up -d && wait_healthy "$timeout"; }; then
  rollback_steps
  exit 1
fi

info "Update finished. Check the API log and the UI."
