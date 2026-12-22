#!/usr/bin/env bash
# Syntax-checks the shell scripts, runs shellcheck if installed and runs the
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
  echo "check-shell: shellcheck not installed - skipping (CI should run it)." >&2
fi

bash scripts/test-install-agent.sh
bash scripts/test-deploy.sh
bash scripts/test-deploy-scripts.sh
