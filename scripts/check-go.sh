#!/usr/bin/env bash
# Formats, vets and tests the Go executor.
# If Go is not installed (e.g. in a Node-only sandbox), this prints a notice and
# exits 0 so the Node checks still run; CI always runs the Go checks.
set -euo pipefail

cd "$(dirname "$0")/../services/executor"

if ! command -v go >/dev/null 2>&1; then
  echo "check-go: Go toolchain not found - skipping executor checks (CI runs them)." >&2
  exit 0
fi

unformatted="$(gofmt -l .)"
if [ -n "$unformatted" ]; then
  echo "check-go: these files need gofmt:" >&2
  echo "$unformatted" >&2
  exit 1
fi

go vet ./...
go test -race -count=1 ./...
