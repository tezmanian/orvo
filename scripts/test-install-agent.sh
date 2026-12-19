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

# run_install <prefix> <sums> <binary> [extra args]; token from stdin
run_install() {
  local prefix="$1" sums="$2" bin="$3"
  shift 3
  rm -f "$work/systemctl.log" "$work/useradd.log"
  ORVO_TEST_SYSTEMCTL="$work/systemctl" ORVO_TEST_USERADD="$work/useradd" \
    bash "$script" --prefix "$prefix" --binary "$bin" --sums "$sums" \
    --executor https://executor.example.lan:4101 --ca-file "$work/ca.crt" \
    --units sshd.service,wg-quick@wg0.service "$@" \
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

if [ "$fails" -ne 0 ]; then
  echo "test-install-agent: $fails test(s) failed" >&2
  exit 1
fi
echo "test-install-agent: all tests passed"
