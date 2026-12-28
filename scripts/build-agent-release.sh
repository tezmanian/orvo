#!/usr/bin/env bash
# Builds the host agent for linux/amd64 and linux/arm64 into dist/agent and
# writes dist/agent/SHA256SUMS (plain file names, no paths).
# Without Go this prints a notice and exits 0, unless CI=true or
# ORVO_REQUIRE_GO=1 is set (then a missing Go is an error).
set -euo pipefail

root="$(cd "$(dirname "$0")/.." && pwd)"
out="${ORVO_RELEASE_DIR:-$root/dist/agent}"
version="${ORVO_AGENT_VERSION:-dev}"

if ! command -v go >/dev/null 2>&1; then
  if [ "${CI:-}" = "true" ] || [ "${ORVO_REQUIRE_GO:-}" = "1" ]; then
    echo "build-agent-release: Go toolchain not found." >&2
    exit 1
  fi
  echo "build-agent-release: Go toolchain not found - skipping (CI runs it)." >&2
  exit 0
fi

rm -rf -- "$out"
mkdir -p -- "$out"
for arch in amd64 arm64; do
  (cd "$root/services/agent" &&
    CGO_ENABLED=0 GOOS=linux GOARCH="$arch" go build -trimpath -buildvcs=false \
      -ldflags "-s -w -X main.version=$version" \
      -o "$out/orvo-agent-linux-$arch" ./cmd/agent)
done

(cd "$out" && sha256sum orvo-agent-linux-amd64 orvo-agent-linux-arm64 >SHA256SUMS)
(cd "$out" && sha256sum -c --status SHA256SUMS)
echo "build-agent-release: wrote $out/SHA256SUMS (verified)" >&2
