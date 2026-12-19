#!/usr/bin/env bash
# Tests that check-shell.sh fails in CI when shellcheck is missing.
set -euo pipefail

root="$(cd "$(dirname "$0")/.." && pwd)"
tmp="$(mktemp -d)"
trap 'rm -rf "$tmp"' EXIT

# PATH without shellcheck: only the tools check-shell.sh needs.
for t in bash dirname; do
  ln -s "$(command -v "$t")" "$tmp/$t"
done

run() {
  env -i PATH="$tmp" "$@" ORVO_CHECK_SHELL_STOP_AFTER_SHELLCHECK=1 \
    "$tmp/bash" "$root/scripts/check-shell.sh" >/dev/null 2>&1
}

fail() { echo "test-check-shell: FAIL: $1" >&2; exit 1; }

if run CI=true; then fail "CI=true without shellcheck must fail"; fi
if run ORVO_REQUIRE_SHELLCHECK=1; then fail "ORVO_REQUIRE_SHELLCHECK=1 without shellcheck must fail"; fi
run CI=false || fail "local run without shellcheck must skip with exit 0"
echo "test-check-shell: ok"
