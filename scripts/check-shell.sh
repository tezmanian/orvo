#!/usr/bin/env bash
# Syntax-checks the shell scripts, runs shellcheck (required when CI=true or
# ORVO_REQUIRE_SHELLCHECK=1, otherwise skipped with a notice) and runs the
# installer and deployment policy tests (local files only, no network).
set -euo pipefail

root="$(cd "$(dirname "$0")/.." && pwd)"
cd "$root"

for f in scripts/*.sh; do
  bash -n "$f"
done

if command -v shellcheck >/dev/null 2>&1; then
  shellcheck scripts/*.sh
else
  if [ "${CI:-}" = "true" ] || [ "${ORVO_REQUIRE_SHELLCHECK:-}" = "1" ]; then
    echo "check-shell: shellcheck not installed - required in CI." >&2
    exit 1
  fi
  echo "check-shell: shellcheck not installed - skipping (CI requires it)." >&2
fi

# Used by test-check-shell.sh to test only the shellcheck presence handling.
if [ "${ORVO_CHECK_SHELL_STOP_AFTER_SHELLCHECK:-}" = "1" ]; then
  exit 0
fi

if ! command -v ssh-keygen >/dev/null 2>&1; then
  echo "check-shell: ssh-keygen not installed - the release signature tests are skipped (CI requires OpenSSH)." >&2
fi

bash scripts/test-check-shell.sh
bash scripts/test-install-agent.sh
bash scripts/test-deploy.sh
bash scripts/test-deploy-scripts.sh
