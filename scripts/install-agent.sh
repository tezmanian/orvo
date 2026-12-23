#!/usr/bin/env bash
# Installs the Orvo host agent: verifies the SSH signature of SHA256SUMS and
# the SHA-256 checksum of the binary, creates an unprivileged user and state directory, installs a hardened systemd
# unit and starts the service only after a successful enrolment.
#
# Download this script, read it, then run it from disk. Never pipe it into a
# shell. See docs/host-agent.md.
#
# The enrolment token is never an argument: use --token-file (mode 0600, owned
# by root or orvo-agent) or pipe it to stdin. It is never printed.
set -euo pipefail

usage() {
  cat >&2 <<'USAGE'
Usage: install-agent.sh --executor URL --ca-file FILE [options]

  --executor URL    https URL of the executor agent listener (required)
  --ca-file FILE    executor CA certificate (PEM, public; required to enrol)
  --token-file FILE enrolment token file (mode 0600); default: read stdin
  --units LIST      comma-separated systemd units the agent may query
  --enable-wireguard  allow the wireguard.* actions: writes a systemd drop-in that
                    grants CAP_NET_ADMIN, AF_NETLINK and write access to
                    /etc/wireguard (needs wireguard-tools)
  --wg-interfaces LIST  comma-separated WireGuard interfaces the agent may query
                    (only with --enable-wireguard; default: any valid name)
  --base-url URL    https URL that serves the binary and SHA256SUMS
  --version V       release version, appended to --base-url as /V
  --binary FILE     local binary instead of a download (offline install)
  --sums FILE       local SHA256SUMS instead of a download
  --sums-sig FILE   local signature of SHA256SUMS (required with --binary/--sums)
  --insecure-skip-signature
                    skip the signature check. Only for local tests: needs
                    --binary, --sums and --prefix. Never use it on a real host.
  --dry-run         verify signature and checksum, change nothing, print the plan
  --prefix DIR      install below DIR instead of / (testing, no root needed)
USAGE
  exit 2
}

die() {
  echo "install-agent: $*" >&2
  exit 1
}

# Release signing: SHA256SUMS is signed with an SSH key (ssh-keygen -Y sign,
# namespace below). The public key is pinned here because this script is
# downloaded on its own; release/allowed_signers in the repository must hold
# exactly the same lines (checked by scripts/test-install-agent.sh).
# While the placeholder is in place every signature check fails (fail closed).
# See docs/host-agent.md for rotation (valid-after/valid-before) and revocation.
release_principal="orvo-release"
release_namespace="orvo-agent-release"
# BEGIN ALLOWED_SIGNERS
release_allowed_signers() {
  cat <<'SIGNERS'
orvo-release namespaces="orvo-agent-release" ssh-ed25519 REPLACE_WITH_RELEASE_PUBLIC_KEY
SIGNERS
}
# END ALLOWED_SIGNERS

executor="" ca_file="" token_file="" units="" base_url="" version=""
binary="" sums="" sums_sig="" insecure_skip=0 dry_run=0 prefix="" enable_wg=0 wg_ifaces=""

while [ $# -gt 0 ]; do
  case "$1" in
    --token | --token=*) die "the token must not be passed as an argument; use --token-file or stdin" ;;
    --help | -h) usage ;;
    --dry-run) dry_run=1; shift; continue ;;
    --enable-wireguard) enable_wg=1; shift; continue ;;
    --insecure-skip-signature) insecure_skip=1; shift; continue ;;
  esac
  [ $# -ge 2 ] || die "option $1 needs a value"
  case "$1" in
    --executor) executor="$2" ;;
    --ca-file) ca_file="$2" ;;
    --token-file) token_file="$2" ;;
    --units) units="$2" ;;
    --wg-interfaces) wg_ifaces="$2" ;;
    --base-url) base_url="$2" ;;
    --version) version="$2" ;;
    --binary) binary="$2" ;;
    --sums) sums="$2" ;;
    --sums-sig) sums_sig="$2" ;;
    --prefix) prefix="$2" ;;
    *) die "unknown option: $1" ;;
  esac
  shift 2
done

# --- 1. validate arguments (no side effects) --------------------------------

[[ "$executor" =~ ^https://[][A-Za-z0-9._:-]+(/[A-Za-z0-9._~/-]*)?$ ]] ||
  die "--executor must be an https URL (got none or an invalid one)"
if [ -n "$base_url" ]; then
  [[ "$base_url" =~ ^https://[][A-Za-z0-9._:-]+(/[A-Za-z0-9._~/%-]*)?$ ]] ||
    die "--base-url must be an https URL"
fi
if [ -n "$version" ]; then
  [[ "$version" =~ ^[A-Za-z0-9._-]{1,64}$ ]] || die "invalid --version"
fi
if [ -z "$binary$sums" ] && [ -z "$base_url" ]; then
  die "give --base-url (download) or --binary and --sums (local files)"
fi
{ [ -n "$binary" ] && [ -n "$sums" ]; } || { [ -z "$binary$sums" ] || die "--binary and --sums go together"; }
[ -z "$prefix" ] || [[ "$prefix" == /* ]] || die "--prefix must be an absolute path"
if [ -n "$prefix" ]; then
  # Canonicalise (//, /., /./, /a/.., symlinks to /) so that every spelling of
  # the system root is treated as "no prefix".
  prefix="$(realpath -m -- "$prefix")" || die "cannot normalise --prefix"
  [ "$prefix" != "/" ] || prefix=""
fi
if [ "$insecure_skip" -eq 1 ]; then
  { [ -n "$binary" ] && [ -n "$sums" ] && [ -n "$prefix" ]; } ||
    die "--insecure-skip-signature is only allowed with --binary, --sums and a non-root --prefix (local tests)"
  [ -z "$sums_sig" ] || die "--sums-sig and --insecure-skip-signature exclude each other"
elif [ -n "$binary" ]; then
  [ -n "$sums_sig" ] || die "--sums-sig is required with --binary/--sums (the signature of SHA256SUMS)"
fi
[ -z "$sums_sig" ] || [ -n "$binary" ] || die "--sums-sig goes with --binary and --sums"

if [ -n "$units" ]; then
  IFS=',' read -r -a unit_list <<<"$units"
else
  unit_list=()
fi
unit_re='^[A-Za-z0-9:_.@-]{1,200}\.(service|socket|timer|target|mount)$'
for u in "${unit_list[@]+"${unit_list[@]}"}"; do
  [[ "$u" =~ $unit_re ]] && [[ "$u" != -* ]] || die "invalid unit name: $u"
done

if [ -n "$wg_ifaces" ]; then
  [ "$enable_wg" -eq 1 ] || die "--wg-interfaces needs --enable-wireguard"
  IFS=',' read -r -a wg_list <<<"$wg_ifaces"
else
  wg_list=()
fi
# Linux interface names: 1..15 bytes, no leading dash, not . or ..
wg_re='^[A-Za-z0-9_=+.-]{1,15}$'
for w in "${wg_list[@]+"${wg_list[@]}"}"; do
  [[ "$w" =~ $wg_re ]] && [[ "$w" != -* ]] && [ "$w" != . ] && [ "$w" != .. ] || die "invalid WireGuard interface name: $w"
done

case "$(uname -m)" in
  x86_64 | amd64) arch="amd64" ;;
  aarch64 | arm64) arch="arm64" ;;
  *) die "unsupported architecture: $(uname -m)" ;;
esac
name="orvo-agent-linux-$arch"

# Paths (below --prefix for tests).
bin_path="$prefix/usr/local/bin/orvo-agent"
conf_dir="$prefix/etc/orvo-agent"
conf_path="$conf_dir/config.json"
state_dir="$prefix/var/lib/orvo-agent"
unit_path="$prefix/etc/systemd/system/orvo-agent.service"
dropin_dir="$prefix/etc/systemd/system/orvo-agent.service.d"
dropin_path="$dropin_dir/wireguard.conf"
wg_path="$prefix/usr/bin/wg"
svc_user="orvo-agent"

if [ -n "$token_file" ]; then
  [ -f "$token_file" ] && [ ! -L "$token_file" ] || die "token file not found or a symlink"
  tok_stat="$(stat -c '%a %U' -- "$token_file")"
  [ "${tok_stat%% *}" = "600" ] || die "token file must have mode 0600"
  tok_owner="${tok_stat#* }"
  if [ -n "$prefix" ]; then
    [ "$tok_owner" = "$(id -un)" ] || [ "$tok_owner" = "root" ] || die "token file has the wrong owner"
  else
    [ "$tok_owner" = "root" ] || [ "$tok_owner" = "$svc_user" ] || die "token file must be owned by root or $svc_user"
  fi
fi
if [ -n "$ca_file" ]; then
  [ -f "$ca_file" ] || die "CA file not found: $ca_file"
fi

# --- 2. fetch binary and SHA256SUMS into a private temp dir -----------------

tmp="$(mktemp -d)"
cleanup() { rm -rf -- "$tmp"; }
trap cleanup EXIT

if [ -n "$binary" ]; then
  [ -f "$binary" ] && [ -f "$sums" ] || die "--binary or --sums not found"
  cp -- "$binary" "$tmp/$name"
  cp -- "$sums" "$tmp/SHA256SUMS"
  if [ "$insecure_skip" -eq 0 ]; then
    [ -f "$sums_sig" ] || die "signature file not found: $sums_sig"
    cp -- "$sums_sig" "$tmp/SHA256SUMS.sig"
  fi
else
  url="${base_url%/}"
  [ -z "$version" ] || url="$url/$version"
  command -v curl >/dev/null 2>&1 || die "curl is required for the download"
  for f in "$name" SHA256SUMS SHA256SUMS.sig; do
    curl --proto '=https' --tlsv1.2 --fail --silent --show-error --location \
      --proto-redir '=https' --output "$tmp/$f" -- "$url/$f" ||
      die "download failed: $url/$f"
  done
fi

# --- 3. verify the signature, then the checksum, BEFORE anything is changed --

if [ "$insecure_skip" -eq 1 ]; then
  echo "install-agent: WARNING: --insecure-skip-signature - the signature of SHA256SUMS is NOT verified (local test only)" >&2
else
  [ -s "$tmp/SHA256SUMS.sig" ] || die "SHA256SUMS.sig is missing or empty - refusing to install an unsigned release"
  command -v ssh-keygen >/dev/null 2>&1 ||
    die "ssh-keygen (OpenSSH 8.0 or newer) is required to verify the release signature"
  if command -v ssh >/dev/null 2>&1; then
    ssh_ver="$(ssh -V 2>&1 || true)"
    if [[ "$ssh_ver" =~ OpenSSH_([0-9]+)\. ]] && [ "${BASH_REMATCH[1]}" -lt 8 ]; then
      die "OpenSSH 8.0 or newer is required to verify the release signature (found ${BASH_REMATCH[0]})"
    fi
  fi
  signers="$tmp/allowed_signers"
  if [ -n "$prefix" ] && [ -n "${ORVO_TEST_ALLOWED_SIGNERS:-}" ]; then
    # Test hook, honoured only together with --prefix.
    cp -- "$ORVO_TEST_ALLOWED_SIGNERS" "$signers"
  else
    release_allowed_signers >"$signers"
  fi
  if grep -q 'REPLACE_WITH_RELEASE_PUBLIC_KEY' "$signers"; then
    die "no release public key is pinned in this installer yet (placeholder) - refusing to install"
  fi
  if ! ssh-keygen -Y verify -f "$signers" -I "$release_principal" -n "$release_namespace" \
    -s "$tmp/SHA256SUMS.sig" <"$tmp/SHA256SUMS" >"$tmp/verify.out" 2>&1; then
    die "SIGNATURE INVALID for SHA256SUMS - aborting, nothing was changed (OpenSSH 8.0 or newer is required)"
  fi
  echo "install-agent: signature of SHA256SUMS verified" >&2
fi

# --- 3b. verify the checksum ------------------------------------------------

awk -v n="$name" '($2 == n || $2 == "*" n) { print $1 "  " n }' "$tmp/SHA256SUMS" >"$tmp/entry"
[ "$(wc -l <"$tmp/entry")" -eq 1 ] || die "SHA256SUMS has no (or an ambiguous) entry for $name"
if ! (cd "$tmp" && sha256sum -c --status entry); then
  die "CHECKSUM MISMATCH for $name - aborting, nothing was changed"
fi
echo "install-agent: checksum of $name verified" >&2

# wireguard-tools is optional: only the wireguard.* actions need it.
if [ ! -x "$wg_path" ]; then
  echo "install-agent: warning: $wg_path not found - install wireguard-tools to use the wireguard.* actions (the agent works without it)" >&2
fi

if [ "$dry_run" -eq 1 ]; then
  echo "install-agent: dry run - signature and checksum checked; would install $bin_path, $conf_path, $unit_path and enrol" >&2
  if [ "$enable_wg" -eq 1 ]; then
    echo "install-agent: dry run - would also write $dropin_path (CAP_NET_ADMIN, AF_NETLINK)" >&2
  fi
  exit 0
fi

# --- 4. system changes -------------------------------------------------------

if [ -z "$prefix" ]; then
  [ "$(id -u)" -eq 0 ] || die "run as root (after verification) to install"
  own_dir=(-o root -g root)
  own_conf=(-o root -g "$svc_user")
  own_state=(-o "$svc_user" -g "$svc_user")
  systemctl_cmd="systemctl"
  useradd_cmd="useradd"
else
  # Test hooks, honoured only together with --prefix.
  own_dir=() own_conf=() own_state=()
  systemctl_cmd="${ORVO_TEST_SYSTEMCTL:-}"
  useradd_cmd="${ORVO_TEST_USERADD:-}"
fi

has_cert=0
[ -f "$state_dir/agent.crt" ] && has_cert=1
if [ "$has_cert" -eq 0 ]; then
  [ -n "$ca_file" ] || die "--ca-file is required to enrol"
  if [ -z "$token_file" ] && [ -t 0 ]; then
    die "give --token-file or pipe the token to stdin"
  fi
fi
if [ ! -f "$conf_path" ] && [ -z "$executor" ]; then
  die "--executor is required"
fi

if [ -n "$useradd_cmd" ] && ! id -u "$svc_user" >/dev/null 2>&1; then
  "$useradd_cmd" --system --no-create-home --home-dir /nonexistent \
    --shell /usr/sbin/nologin "$svc_user"
fi

install -d -m 0755 "${own_dir[@]+"${own_dir[@]}"}" "$conf_dir" "$(dirname "$bin_path")" "$(dirname "$unit_path")"
install -d -m 0700 "${own_state[@]+"${own_state[@]}"}" "$state_dir"
install -m 0755 "${own_dir[@]+"${own_dir[@]}"}" "$tmp/$name" "$bin_path"

json_units=""
for u in "${unit_list[@]+"${unit_list[@]}"}"; do
  json_units="${json_units:+$json_units, }\"$u\""
done
json_wg=""
for w in "${wg_list[@]+"${wg_list[@]}"}"; do
  json_wg="${json_wg:+$json_wg, }\"$w\""
done
wg_line=""
[ -z "$json_wg" ] || wg_line="$(printf ',\n  "wireguardInterfaces": [%s]' "$json_wg")"
printf '{\n  "executor": "%s",\n  "stateDir": "/var/lib/orvo-agent",\n  "units": [%s]%s\n}\n' \
  "$executor" "$json_units" "$wg_line" >"$tmp/config.json"
install -m 0640 "${own_conf[@]+"${own_conf[@]}"}" "$tmp/config.json" "$conf_path"
if [ -n "$ca_file" ]; then
  install -m 0644 "${own_dir[@]+"${own_dir[@]}"}" "$ca_file" "$conf_dir/ca.crt"
fi

cat >"$tmp/orvo-agent.service" <<'UNIT'
[Unit]
Description=Orvo host agent
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
User=orvo-agent
Group=orvo-agent
ExecStart=/usr/local/bin/orvo-agent run
Restart=on-failure
RestartSec=5
# Exit code 3: certificate revoked or unknown - enrol again with a new token.
RestartPreventExitStatus=3

# Hardening. AF_UNIX is needed for `systemctl show` (system D-Bus socket).
NoNewPrivileges=yes
ProtectSystem=strict
ProtectHome=yes
PrivateTmp=yes
PrivateDevices=yes
ReadWritePaths=/var/lib/orvo-agent
ProtectKernelTunables=yes
ProtectKernelModules=yes
ProtectKernelLogs=yes
ProtectControlGroups=yes
RestrictAddressFamilies=AF_INET AF_INET6 AF_UNIX
RestrictRealtime=yes
RestrictNamespaces=yes
LockPersonality=yes
CapabilityBoundingSet=
SystemCallFilter=@system-service
SystemCallArchitectures=native

[Install]
WantedBy=multi-user.target
UNIT
install -m 0644 "${own_dir[@]+"${own_dir[@]}"}" "$tmp/orvo-agent.service" "$unit_path"

# WireGuard drop-in: a deliberate, narrow exception to the empty capability set
# (docs/decisions/0013). `wg show`/`wg set` need CAP_NET_ADMIN and netlink
# sockets; wireguard.peer.add/remove edit /etc/wireguard/<iface>.conf, which
# ProtectSystem=strict would make read-only. The installer never changes the
# permissions of /etc/wireguard (see docs/host-agent.md).
# Without --enable-wireguard the main unit is all there is.
if [ "$enable_wg" -eq 1 ]; then
  cat >"$tmp/wireguard.conf" <<'DROPIN'
[Service]
AmbientCapabilities=CAP_NET_ADMIN
CapabilityBoundingSet=CAP_NET_ADMIN
RestrictAddressFamilies=AF_NETLINK
ReadWritePaths=-/etc/wireguard
DROPIN
  install -d -m 0755 "${own_dir[@]+"${own_dir[@]}"}" "$dropin_dir"
  install -m 0644 "${own_dir[@]+"${own_dir[@]}"}" "$tmp/wireguard.conf" "$dropin_path"
elif [ -e "$dropin_path" ]; then
  echo "install-agent: note: $dropin_path exists and still applies; remove it to drop the WireGuard capability" >&2
fi

[ -z "$systemctl_cmd" ] || "$systemctl_cmd" daemon-reload

# --- 5. enrol, then start ----------------------------------------------------

if [ "$has_cert" -eq 1 ]; then
  echo "install-agent: agent.crt exists - enrolment skipped, certificate kept" >&2
else
  # The token reaches the agent on stdin only (never argv or environment).
  enrol=("$bin_path" enrol -config "$conf_path" -state-dir "$state_dir"
    -ca-file "$conf_dir/ca.crt" -token-file -)
  if [ -z "$prefix" ]; then
    if command -v runuser >/dev/null 2>&1; then
      enrol=(runuser -u "$svc_user" -- "${enrol[@]}")
    else
      enrol=(setpriv --reuid "$svc_user" --regid "$svc_user" --init-groups -- "${enrol[@]}")
    fi
  fi
  ok=1
  if [ -n "$token_file" ]; then
    "${enrol[@]}" <"$token_file" || ok=0
  else
    "${enrol[@]}" || ok=0
  fi
  if [ "$ok" -eq 0 ]; then
    echo "install-agent: enrolment FAILED - the service was not started." >&2
    echo "install-agent: create a new token in Orvo (tokens are single-use) and run this script again." >&2
    exit 1
  fi
  if [ -n "$token_file" ]; then
    rm -f -- "$token_file"
  else
    echo "install-agent: remember to delete any copy of the token." >&2
  fi
fi

if [ -n "$systemctl_cmd" ]; then
  "$systemctl_cmd" enable --now orvo-agent
fi
echo "install-agent: done" >&2
