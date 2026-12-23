#!/usr/bin/env bash
# Signs dist/agent/SHA256SUMS with an SSH key (ssh-keygen -Y sign) and verifies
# the result against release/allowed_signers. The key is passed as a file path
# only; it is never read into a variable, printed or logged.
#
# Usage: sign-agent-release.sh --key FILE [--dir DIR] [--allowed-signers FILE]
set -euo pipefail

root="$(cd "$(dirname "$0")/.." && pwd)"
dir="${ORVO_RELEASE_DIR:-$root/dist/agent}"
signers="$root/release/allowed_signers"
key=""
principal="orvo-release"
namespace="orvo-agent-release"

die() {
  echo "sign-agent-release: $*" >&2
  exit 1
}

while [ $# -gt 0 ]; do
  [ $# -ge 2 ] || die "option $1 needs a value"
  case "$1" in
    --key) key="$2" ;;
    --dir) dir="$2" ;;
    --allowed-signers) signers="$2" ;;
    *) die "unknown option: $1" ;;
  esac
  shift 2
done

[ -n "$key" ] || die "--key FILE is required"
[ -f "$key" ] || die "key file not found"
[ -f "$dir/SHA256SUMS" ] || die "$dir/SHA256SUMS not found (run pnpm release:agent first)"
[ -f "$signers" ] || die "allowed_signers file not found: $signers"
command -v ssh-keygen >/dev/null 2>&1 || die "ssh-keygen (OpenSSH 8.0 or newer) is required"

rm -f -- "$dir/SHA256SUMS.sig"
ssh-keygen -Y sign -f "$key" -n "$namespace" "$dir/SHA256SUMS" >/dev/null 2>&1 ||
  die "signing failed (check the key file and its permissions)"

if grep -q 'REPLACE_WITH_RELEASE_PUBLIC_KEY' "$signers" ||
  ! ssh-keygen -Y verify -f "$signers" -I "$principal" -n "$namespace" \
    -s "$dir/SHA256SUMS.sig" <"$dir/SHA256SUMS" >/dev/null 2>&1; then
  rm -f -- "$dir/SHA256SUMS.sig"
  die "the new signature does not verify against $signers - removed it"
fi
echo "sign-agent-release: wrote $dir/SHA256SUMS.sig (verified)" >&2
