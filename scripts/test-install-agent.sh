#!/usr/bin/env bash
# Tests scripts/install-agent.sh with local files only (no network, no root).
set -euo pipefail

root="$(cd "$(dirname "$0")/.." && pwd)"
script="$root/scripts/install-agent.sh"
work="$(mktemp -d)"
trap 'rm -rf -- "$work"' EXIT

fails=0
pass() { echo "ok   - $1"; }
fail() { echo "FAIL - $1" >&2; fails=$((fails + 1)); }

case "$(uname -m)" in
  x86_64 | amd64) arch=amd64 ;;
  aarch64 | arm64) arch=arm64 ;;
  *) echo "test-install-agent: unsupported arch, skipping" >&2; exit 0 ;;
esac
name="orvo-agent-linux-$arch"
secret="s3cret-token-value-XYZ"

# Fake agents: 'enrol' reads the token from stdin and writes agent.crt.
cat >"$work/agent-ok" <<'AGENT'
#!/usr/bin/env bash
if [ "$1" = enrol ]; then
  cat >/dev/null
  prev=""
  for a in "$@"; do [ "$prev" = "-state-dir" ] && echo cert >"$a/agent.crt"; prev="$a"; done
fi
AGENT
cat >"$work/agent-bad" <<'AGENT'
#!/usr/bin/env bash
cat >/dev/null
exit 1
AGENT
chmod 0755 "$work/agent-ok" "$work/agent-bad"

# Fake systemctl / useradd record their calls.
cat >"$work/systemctl" <<EOF2
#!/usr/bin/env bash
echo "\$*" >>"$work/systemctl.log"
EOF2
cat >"$work/useradd" <<EOF2
#!/usr/bin/env bash
echo "\$*" >>"$work/useradd.log"
EOF2
chmod 0755 "$work/systemctl" "$work/useradd"

echo "CA" >"$work/ca.crt"
mk_sums() { (cd "$work" && cp "$1" "$name" && sha256sum "$name" >"$2"); }
mk_sums agent-ok sums-ok
mk_sums agent-bad sums-bad-agent
sed 's/^./0/' "$work/sums-ok" >"$work/sums-wrong"
echo "$(printf 'a%.0s' {1..64})  other-file" >"$work/sums-missing"
cp "$work/agent-ok" "$work/$name"

# run_install <prefix> (existing tests skip the signature check, which is allowed
# only with local files and --prefix; the signature tests are at the end)
# run_install <prefix> <sums> <binary> [extra args]; token from stdin
run_install() {
  local prefix="$1" sums="$2" bin="$3"
  shift 3
  rm -f "$work/systemctl.log" "$work/useradd.log"
  ORVO_TEST_SYSTEMCTL="$work/systemctl" ORVO_TEST_USERADD="$work/useradd" \
    bash "$script" --prefix "$prefix" --binary "$bin" --sums "$sums" \
    --executor https://executor.example.lan:4101 --ca-file "$work/ca.crt" \
    --units sshd.service,wg-quick@wg0.service --insecure-skip-signature "$@" \
    <<<"$secret" >"$work/out" 2>&1
}

# (a) valid checksum installs
p="$work/p-a"
if run_install "$p" "$work/sums-ok" "$work/agent-ok" &&
  [ -x "$p/usr/local/bin/orvo-agent" ] && [ -f "$p/etc/orvo-agent/config.json" ] &&
  [ -f "$p/etc/orvo-agent/ca.crt" ] && [ -f "$p/var/lib/orvo-agent/agent.crt" ] &&
  grep -q '^NoNewPrivileges=yes' "$p/etc/systemd/system/orvo-agent.service" &&
  grep -q '^ProtectSystem=strict' "$p/etc/systemd/system/orvo-agent.service" &&
  grep -q 'enable --now orvo-agent' "$work/systemctl.log" &&
  [ "$(stat -c %a "$p/var/lib/orvo-agent")" = 700 ] &&
  [ "$(stat -c %a "$p/etc/orvo-agent/config.json")" = 640 ] &&
  grep -q '"units": \["sshd.service", "wg-quick@wg0.service"\]' "$p/etc/orvo-agent/config.json"; then
  pass "valid checksum installs into the prefix"
else
  fail "valid checksum installs into the prefix"; cat "$work/out" >&2
fi

# (f) the token never shows up in the output
if ! grep -q "$secret" "$work/out"; then pass "token not in output"; else fail "token not in output"; fi

# idempotent re-run keeps agent.crt
echo keep >"$p/var/lib/orvo-agent/agent.crt"
if run_install "$p" "$work/sums-ok" "$work/agent-ok" && [ "$(cat "$p/var/lib/orvo-agent/agent.crt")" = keep ]; then
  pass "re-run keeps agent.crt"
else
  fail "re-run keeps agent.crt"
fi

# (b) wrong checksum aborts without any change
p="$work/p-b"
if ! run_install "$p" "$work/sums-wrong" "$work/agent-ok" && [ ! -e "$p" ] &&
  [ ! -e "$work/systemctl.log" ] && [ ! -e "$work/useradd.log" ] && grep -qi 'mismatch' "$work/out"; then
  pass "wrong checksum aborts, nothing changed"
else
  fail "wrong checksum aborts, nothing changed"; cat "$work/out" >&2
fi

# (c) binary not listed in SHA256SUMS
p="$work/p-c"
if ! run_install "$p" "$work/sums-missing" "$work/agent-ok" && [ ! -e "$p" ]; then
  pass "missing SHA256SUMS entry aborts"
else
  fail "missing SHA256SUMS entry aborts"
fi

# (d) http:// base URL is rejected
p="$work/p-d"
if ! bash "$script" --prefix "$p" --base-url http://example.invalid/rel \
  --executor https://executor.example.lan:4101 --ca-file "$work/ca.crt" </dev/null >"$work/out" 2>&1 &&
  [ ! -e "$p" ] && grep -q 'https' "$work/out"; then
  pass "http:// base URL rejected"
else
  fail "http:// base URL rejected"
fi

# (e) failed enrolment does not start the service
p="$work/p-e"
if ! run_install "$p" "$work/sums-bad-agent" "$work/agent-bad" &&
  ! grep -q 'enable' "$work/systemctl.log" && grep -q 'FAILED' "$work/out"; then
  pass "failed enrolment does not start the service"
else
  fail "failed enrolment does not start the service"; cat "$work/out" >&2
fi

# (f) token as argument is rejected
if ! bash "$script" --token "$secret" --prefix "$work/p-f" >"$work/out" 2>&1 &&
  ! grep -q "$secret" "$work/out" && [ ! -e "$work/p-f" ]; then
  pass "token argument rejected"
else
  fail "token argument rejected"
fi

# token file with loose mode is rejected
echo "$secret" >"$work/tok"; chmod 0644 "$work/tok"
if ! run_install "$work/p-g" "$work/sums-ok" "$work/agent-ok" --token-file "$work/tok" && [ ! -e "$work/p-g" ]; then
  pass "token file with mode 0644 rejected"
else
  fail "token file with mode 0644 rejected"
fi

# token file 0600 works and is deleted afterwards
chmod 0600 "$work/tok"
if run_install "$work/p-h" "$work/sums-ok" "$work/agent-ok" --token-file "$work/tok" && [ ! -e "$work/tok" ]; then
  pass "token file used and deleted"
else
  fail "token file used and deleted"; cat "$work/out" >&2
fi

# (g) no pipe-to-shell in docs and scripts
pipe_re='(curl|wget)[^|]*\|[[:space:]]*(sudo[[:space:]]+)?(ba|z)?sh'
bad=0
for f in "$root/README.md" "$root/docs/host-agent.md" "$root/ARCHITECTURE.md" "$root"/scripts/*.sh; do
  [ -f "$f" ] || continue
  [ "$f" = "$root/scripts/test-install-agent.sh" ] && continue
  if grep -Eq "$pipe_re" "$f"; then echo "pipe into a shell in $f" >&2; bad=1; fi
done
if [ "$bad" -eq 0 ]; then pass "no curl|sh in docs and scripts"; else fail "no curl|sh in docs and scripts"; fi

# (h) ADR 0013 keeps its original sentences; the installer text is only appended
if grep -q '^- Out of scope here: the agent program, API routes, UI and installer script\.$' "$root/docs/decisions/0013-host-agent.md"; then
  pass "ADR 0013 keeps the 'Out of scope here' sentence"
else
  fail "ADR 0013 keeps the 'Out of scope here' sentence"
fi

# (i) wireguard-tools: a missing wg only warns, a present one is silent
p="$work/p-wg-missing"
if run_install "$p" "$work/sums-ok" "$work/agent-ok" &&
  grep -q 'warning: .*usr/bin/wg not found - install wireguard-tools' "$work/out"; then
  pass "missing wg: warning, exit 0"
else
  fail "missing wg: warning, exit 0"; cat "$work/out" >&2
fi
p="$work/p-wg-present"
mkdir -p "$p/usr/bin"
printf '#!/bin/sh\nexit 0\n' >"$p/usr/bin/wg"
chmod 0755 "$p/usr/bin/wg"
if run_install "$p" "$work/sums-ok" "$work/agent-ok" && ! grep -q 'wireguard-tools' "$work/out"; then
  pass "present wg: no warning"
else
  fail "present wg: no warning"; cat "$work/out" >&2
fi

# (j) without --enable-wireguard: no drop-in, unit unchanged, no capabilities
p="$work/p-wg-off"
if run_install "$p" "$work/sums-ok" "$work/agent-ok" &&
  [ ! -e "$p/etc/systemd/system/orvo-agent.service.d" ] &&
  grep -qx 'CapabilityBoundingSet=' "$p/etc/systemd/system/orvo-agent.service" &&
  grep -qx 'RestrictAddressFamilies=AF_INET AF_INET6 AF_UNIX' "$p/etc/systemd/system/orvo-agent.service" &&
  ! grep -q 'NET_ADMIN\|NETLINK' "$p/etc/systemd/system/orvo-agent.service" &&
  ! grep -q wireguardInterfaces "$p/etc/orvo-agent/config.json"; then
  pass "no --enable-wireguard: no drop-in, unit unchanged"
else
  fail "no --enable-wireguard: no drop-in, unit unchanged"; cat "$work/out" >&2
fi
cp "$p/etc/systemd/system/orvo-agent.service" "$work/unit-off"

# (k) with --enable-wireguard: drop-in with exactly CAP_NET_ADMIN and AF_NETLINK
p="$work/p-wg-on"
if run_install "$p" "$work/sums-ok" "$work/agent-ok" --enable-wireguard --wg-interfaces wg0,wg-lan &&
  d="$p/etc/systemd/system/orvo-agent.service.d/wireguard.conf" && [ -f "$d" ] &&
  [ "$(grep -c . "$d")" -eq 5 ] &&
  grep -qx '\[Service\]' "$d" &&
  grep -qx 'AmbientCapabilities=CAP_NET_ADMIN' "$d" &&
  grep -qx 'CapabilityBoundingSet=CAP_NET_ADMIN' "$d" &&
  grep -qx 'RestrictAddressFamilies=AF_NETLINK' "$d" &&
  grep -qx 'ReadWritePaths=-/etc/wireguard' "$d" &&
  cmp -s "$p/etc/systemd/system/orvo-agent.service" "$work/unit-off" &&
  grep -q '"wireguardInterfaces": \["wg0", "wg-lan"\]' "$p/etc/orvo-agent/config.json"; then
  pass "--enable-wireguard: drop-in grants only CAP_NET_ADMIN, AF_NETLINK and /etc/wireguard"
else
  fail "--enable-wireguard: drop-in grants only CAP_NET_ADMIN, AF_NETLINK and /etc/wireguard"; cat "$work/out" >&2
fi

# (l) invalid --wg-interfaces are rejected before anything changes
for bad_if in 'wg/0' '-wg0' '..' '0123456789abcdef' 'wg 0' 'wg0,;id'; do
  p="$work/p-wg-bad"
  rm -rf -- "$p"
  if ! run_install "$p" "$work/sums-ok" "$work/agent-ok" --enable-wireguard --wg-interfaces "$bad_if" &&
    [ ! -e "$p" ] && grep -q 'invalid WireGuard interface name' "$work/out"; then
    pass "invalid --wg-interfaces '$bad_if' rejected"
  else
    fail "invalid --wg-interfaces '$bad_if' rejected"; cat "$work/out" >&2
  fi
done
p="$work/p-wg-noflag"
if ! run_install "$p" "$work/sums-ok" "$work/agent-ok" --wg-interfaces wg0 && [ ! -e "$p" ]; then
  pass "--wg-interfaces without --enable-wireguard rejected"
else
  fail "--wg-interfaces without --enable-wireguard rejected"
fi

# --- release signature ------------------------------------------------------

# (m) the key pinned in the installer equals release/allowed_signers
embedded="$(sed -n "/^  cat <<'SIGNERS'\$/,/^SIGNERS\$/p" "$script" | sed '1d;$d')"
filed="$(grep -v '^[[:space:]]*#' "$root/release/allowed_signers" | grep -v '^[[:space:]]*$')"
if [ -n "$embedded" ] && [ "$embedded" = "$filed" ]; then
  pass "pinned key in install-agent.sh equals release/allowed_signers"
else
  fail "pinned key in install-agent.sh equals release/allowed_signers"
fi

# (n) --insecure-skip-signature is refused outside local tests
for args in "--base-url https://example.invalid/rel --prefix $work/p-n1" \
  "--binary $work/agent-ok --sums $work/sums-ok" \
  "--binary $work/agent-ok --sums $work/sums-ok --prefix /" \
  "--binary $work/agent-ok --sums $work/sums-ok --prefix //" \
  "--binary $work/agent-ok --sums $work/sums-ok --prefix /." \
  "--binary $work/agent-ok --sums $work/sums-ok --prefix /./" \
  "--binary $work/agent-ok --sums $work/sums-ok --prefix /tmp/.."; do
  # shellcheck disable=SC2086
  if ! bash "$script" --insecure-skip-signature $args --executor https://executor.example.lan:4101 \
    --ca-file "$work/ca.crt" </dev/null >"$work/out" 2>&1 &&
    grep -q 'only allowed with --binary, --sums and a non-root --prefix' "$work/out" &&
    [ ! -e "$work/p-n1" ]; then
    pass "--insecure-skip-signature refused: $args"
  else
    fail "--insecure-skip-signature refused: $args"; cat "$work/out" >&2
  fi
done

# (o) the flag warns on stderr and installs with local files
p="$work/p-o"
if run_install "$p" "$work/sums-ok" "$work/agent-ok" && grep -q 'WARNING: --insecure-skip-signature' "$work/out" &&
  [ -x "$p/usr/local/bin/orvo-agent" ]; then
  pass "--insecure-skip-signature warns and runs with local files"
else
  fail "--insecure-skip-signature warns and runs with local files"; cat "$work/out" >&2
fi

# (p) without the flag a local install needs --sums-sig
p="$work/p-p"
if ! bash "$script" --prefix "$p" --binary "$work/agent-ok" --sums "$work/sums-ok" \
  --executor https://executor.example.lan:4101 --ca-file "$work/ca.crt" </dev/null >"$work/out" 2>&1 &&
  grep -q -- '--sums-sig is required' "$work/out" && [ ! -e "$p" ]; then
  pass "local install without --sums-sig is refused"
else
  fail "local install without --sums-sig is refused"; cat "$work/out" >&2
fi

if ! command -v ssh-keygen >/dev/null 2>&1; then
  if [ "${CI:-}" = "true" ]; then
    fail "ssh-keygen is required for the signature tests in CI"
  else
    echo "test-install-agent: ssh-keygen not installed - skipping signature tests (CI requires them)" >&2
  fi
else
  sk="$work/sk"
  mkdir -p "$sk"
  ssh-keygen -q -t ed25519 -N '' -C test -f "$sk/good" >/dev/null
  ssh-keygen -q -t ed25519 -N '' -C other -f "$sk/other" >/dev/null
  mk_signers() { printf 'orvo-release namespaces="orvo-agent-release" %s\n' "$(cut -d' ' -f1,2 "$1.pub")" >"$2"; }
  mk_signers "$sk/good" "$sk/signers-good"
  mk_signers "$sk/other" "$sk/signers-other"
  cp "$work/sums-ok" "$sk/SHA256SUMS"
  ssh-keygen -q -Y sign -f "$sk/good" -n orvo-agent-release "$sk/SHA256SUMS" >/dev/null 2>&1
  mv "$sk/SHA256SUMS.sig" "$sk/sig-good"
  ssh-keygen -q -Y sign -f "$sk/other" -n orvo-agent-release "$sk/SHA256SUMS" >/dev/null 2>&1
  mv "$sk/SHA256SUMS.sig" "$sk/sig-otherkey"
  ssh-keygen -q -Y sign -f "$sk/good" -n some-other-namespace "$sk/SHA256SUMS" >/dev/null 2>&1
  mv "$sk/SHA256SUMS.sig" "$sk/sig-wrongns"
  : >"$sk/sig-empty"
  # SHA256SUMS content changed after signing (the checksum entry still matches)
  { cat "$work/sums-ok"; echo "# tampered"; } >"$sk/sums-tampered"
  # tampered AND checksum mismatch: the signature error must come first
  cp "$work/sums-wrong" "$sk/sums-tampered-bad"

  # run_signed <prefix> <sums> <sig> <signers> [extra args]
  run_signed() {
    local prefix="$1" sums="$2" sig="$3" signers="$4"
    shift 4
    rm -f "$work/systemctl.log" "$work/useradd.log"
    ORVO_TEST_ALLOWED_SIGNERS="$signers" ORVO_TEST_SYSTEMCTL="$work/systemctl" ORVO_TEST_USERADD="$work/useradd" \
      bash "$script" --prefix "$prefix" --binary "$work/agent-ok" --sums "$sums" --sums-sig "$sig" \
      --executor https://executor.example.lan:4101 --ca-file "$work/ca.crt" "$@" \
      <<<"$secret" >"$work/out" 2>&1
  }
  expect_refused() { # <label> <prefix> <message regex> ; the last run_signed must have failed
    if [ ! -e "$2" ] && [ ! -e "$work/systemctl.log" ] && [ ! -e "$work/useradd.log" ] && grep -Eq "$3" "$work/out"; then
      pass "$1"
    else
      fail "$1"; cat "$work/out" >&2
    fi
  }

  p="$work/p-sig-ok"
  if run_signed "$p" "$work/sums-ok" "$sk/sig-good" "$sk/signers-good" &&
    grep -q 'signature of SHA256SUMS verified' "$work/out" && [ -x "$p/usr/local/bin/orvo-agent" ]; then
    pass "valid signature installs"
  else
    fail "valid signature installs"; cat "$work/out" >&2
  fi

  p="$work/p-sig-dry"
  if run_signed "$p" "$work/sums-ok" "$sk/sig-good" "$sk/signers-good" --dry-run &&
    grep -q 'signature of SHA256SUMS verified' "$work/out" && [ ! -e "$p" ]; then
    pass "--dry-run verifies the signature and changes nothing"
  else
    fail "--dry-run verifies the signature and changes nothing"; cat "$work/out" >&2
  fi
  p="$work/p-sig-dry-bad"
  if ! run_signed "$p" "$sk/sums-tampered" "$sk/sig-good" "$sk/signers-good" --dry-run && [ ! -e "$p" ]; then
    pass "--dry-run rejects a bad signature"
  else
    fail "--dry-run rejects a bad signature"
  fi

  p="$work/p-sig-tamper"
  run_signed "$p" "$sk/sums-tampered" "$sk/sig-good" "$sk/signers-good" && fail "tampered SHA256SUMS accepted"
  expect_refused "tampered SHA256SUMS fails" "$p" 'SIGNATURE INVALID'

  p="$work/p-sig-tamper2"
  run_signed "$p" "$sk/sums-tampered-bad" "$sk/sig-good" "$sk/signers-good" && fail "tampered SHA256SUMS accepted"
  expect_refused "signature is checked before the checksum" "$p" 'SIGNATURE INVALID'
  if grep -qi 'checksum' "$work/out"; then fail "checksum must not be evaluated first"; fi

  p="$work/p-sig-missing"
  run_signed "$p" "$work/sums-ok" "$sk/does-not-exist" "$sk/signers-good" && fail "missing signature accepted"
  expect_refused "missing signature file fails" "$p" 'signature file not found'

  p="$work/p-sig-empty"
  run_signed "$p" "$work/sums-ok" "$sk/sig-empty" "$sk/signers-good" && fail "empty signature accepted"
  expect_refused "empty signature file fails" "$p" 'missing or empty'

  p="$work/p-sig-otherkey"
  run_signed "$p" "$work/sums-ok" "$sk/sig-otherkey" "$sk/signers-good" && fail "wrong key accepted"
  expect_refused "signature of the wrong key fails" "$p" 'SIGNATURE INVALID'

  p="$work/p-sig-wrongns"
  run_signed "$p" "$work/sums-ok" "$sk/sig-wrongns" "$sk/signers-good" && fail "wrong namespace accepted"
  expect_refused "signature with the wrong namespace fails" "$p" 'SIGNATURE INVALID'

  # placeholder key (hook file with the placeholder, and the pinned default)
  printf 'orvo-release namespaces="orvo-agent-release" ssh-ed25519 REPLACE_WITH_RELEASE_PUBLIC_KEY\n' >"$sk/signers-placeholder"
  p="$work/p-sig-placeholder"
  run_signed "$p" "$work/sums-ok" "$sk/sig-good" "$sk/signers-placeholder" && fail "placeholder key accepted"
  expect_refused "placeholder key fails" "$p" 'placeholder'

  # without the test hook only the pinned key counts: a signature by a test key never passes
  p="$work/p-sig-pinned"
  if ! bash "$script" --prefix "$p" --binary "$work/agent-ok" --sums "$work/sums-ok" --sums-sig "$sk/sig-good" \
    --executor https://executor.example.lan:4101 --ca-file "$work/ca.crt" </dev/null >"$work/out" 2>&1 &&
    [ ! -e "$p" ]; then
    pass "pinned key rejects a signature by an unknown key"
  else
    fail "pinned key rejects a signature by an unknown key"
  fi

  # --- sign-agent-release.sh ---
  sign="$root/scripts/sign-agent-release.sh"
  rel="$work/rel"
  mkdir -p "$rel"
  cp "$work/sums-ok" "$rel/SHA256SUMS"
  if bash "$sign" --key "$sk/good" --dir "$rel" --allowed-signers "$sk/signers-good" >"$work/out" 2>&1 &&
    [ -s "$rel/SHA256SUMS.sig" ] &&
    ssh-keygen -Y verify -f "$sk/signers-good" -I orvo-release -n orvo-agent-release \
      -s "$rel/SHA256SUMS.sig" <"$rel/SHA256SUMS" >/dev/null 2>&1; then
    pass "sign-agent-release.sh signs and verifies"
  else
    fail "sign-agent-release.sh signs and verifies"; cat "$work/out" >&2
  fi
  p="$work/p-sig-signed"
  if run_signed "$p" "$rel/SHA256SUMS" "$rel/SHA256SUMS.sig" "$sk/signers-good" && [ -x "$p/usr/local/bin/orvo-agent" ]; then
    pass "installer accepts the signature written by sign-agent-release.sh"
  else
    fail "installer accepts the signature written by sign-agent-release.sh"; cat "$work/out" >&2
  fi
  if ! bash "$sign" --key "$sk/other" --dir "$rel" --allowed-signers "$sk/signers-good" >"$work/out" 2>&1 &&
    [ ! -e "$rel/SHA256SUMS.sig" ] && grep -q 'does not verify' "$work/out"; then
    pass "sign-agent-release.sh removes a signature that does not verify"
  else
    fail "sign-agent-release.sh removes a signature that does not verify"; cat "$work/out" >&2
  fi
  if ! bash "$sign" --key "$sk/good" --dir "$rel" >"$work/out" 2>&1 && [ ! -e "$rel/SHA256SUMS.sig" ]; then
    pass "sign-agent-release.sh fails against the placeholder allowed_signers"
  else
    fail "sign-agent-release.sh fails against the placeholder allowed_signers"
  fi
fi

if [ "$fails" -ne 0 ]; then
  echo "test-install-agent: $fails test(s) failed" >&2
  exit 1
fi
echo "test-install-agent: all tests passed"
