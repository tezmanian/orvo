#!/usr/bin/env bash
# Resolves the base image tags in the Dockerfiles to immutable digests and
# rewrites the FROM lines as  image:tag@sha256:<digest>.
#
# Needs Docker with buildx and network access to the registries. It never
# invents digests: if a lookup fails, the file is left untouched.
#
#   scripts/pin-images.sh             pin or refresh all Dockerfiles
#   scripts/pin-images.sh --dry-run   only print what would change
#
# Review the resulting diff before committing (ADR 0004, ADR 0014).
set -euo pipefail

root="$(cd "$(dirname "$0")/.." && pwd)"
dry=0
case "${1:-}" in
  "") ;;
  --dry-run) dry=1 ;;
  *) echo "usage: pin-images.sh [--dry-run]" >&2; exit 2 ;;
esac

dockerfiles=(
  "$root/services/executor/Dockerfile"
  "$root/apps/api/Dockerfile"
  "$root/apps/web/Dockerfile"
)

declare -A cache=()

resolve() {
  local ref="$1"
  if [ -z "${cache[$ref]:-}" ]; then
    local digest
    digest="$(docker buildx imagetools inspect "$ref" --format '{{.Manifest.Digest}}')"
    if ! [[ "$digest" =~ ^sha256:[0-9a-f]{64}$ ]]; then
      echo "pin-images: unexpected digest for $ref: $digest" >&2
      return 1
    fi
    cache[$ref]="$digest"
  fi
  printf '%s' "${cache[$ref]}"
}

for file in "${dockerfiles[@]}"; do
  tmp="$(mktemp)"
  changed=0
  while IFS= read -r line || [ -n "$line" ]; do
    if [[ "$line" =~ ^FROM[[:space:]]+([^[:space:]@]+)@sha256:([^[:space:]]+)(.*)$ ]]; then
      ref="${BASH_REMATCH[1]}"
      old="${BASH_REMATCH[2]}"
      rest="${BASH_REMATCH[3]}"
      digest="$(resolve "$ref")" || { rm -f "$tmp"; exit 1; }
      new="FROM ${ref}@${digest}${rest}"
      if [ "sha256:$old" != "$digest" ]; then
        changed=1
        echo "pin-images: ${file#"$root"/}: $ref -> $digest"
      fi
      printf '%s\n' "$new" >>"$tmp"
    else
      printf '%s\n' "$line" >>"$tmp"
    fi
  done <"$file"
  if [ "$dry" -eq 0 ] && [ "$changed" -eq 1 ]; then
    cat "$tmp" >"$file"
  fi
  rm -f "$tmp"
done
