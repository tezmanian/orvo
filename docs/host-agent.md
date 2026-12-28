# Installing the host agent

The host agent is a small Go program that runs on a host as a systemd service.
It enrols once with a one-time token, then connects to the executor itself
(mutual TLS, pull) and runs a small set of fixed actions: `host.system.info` and
`host.service.status` for an allowlist of systemd units, plus the
WireGuard actions `wireguard.interface.list`, `wireguard.peer.list` (read-only),
`wireguard.peer.add` and `wireguard.peer.remove`. There is no generic
shell or command action. See [ADR 0013](decisions/0013-host-agent.md).

## Security model

- The only credential on the host is the agent's own client certificate. The
  private key is generated on the host and never leaves it.
- The enrolment token is valid for 15 minutes and works once. It is never
  passed as a command line argument and never logged.
- The installer verifies the SSH signature of `SHA256SUMS` and then the
  SHA-256 checksum of the binary **before** it changes anything on the system, and starts the service only after a
  successful enrolment.
- Nothing in this guide pipes a download into a shell. Download, check, read,
  then run.

**Release signature.** A checksum file from the same place as the binary only
protects against broken downloads. Therefore `SHA256SUMS` is signed with an SSH
key (`SHA256SUMS.sig`, namespace `orvo-agent-release`, principal
`orvo-release`). The installer verifies the signature with
`ssh-keygen -Y verify` against the public key pinned in the script (the same
lines as `release/allowed_signers` in the repository) **before** it checks the
checksum and before it changes anything. A missing or invalid signature, a
placeholder key, a missing `ssh-keygen` or OpenSSH older than 8.0 abort the
installation (fail closed).

The pinned key only helps if the installer script itself is genuine: get
`install-agent.sh` from a Git tag of the repository, and compare the
fingerprint of the pinned key with a second channel (release notes, the
repository's web page, the owner):

```sh
# print the fingerprint of the key pinned in release/allowed_signers
grep -v '^#' release/allowed_signers | cut -d' ' -f3,4 > /tmp/orvo-release.pub
ssh-keygen -lf /tmp/orvo-release.pub
```

Public key fingerprint of the current release key: `SHA256:` (to be filled in
by the owner when the key is created; until then the installer refuses every
release).

## Verify a release by hand

Download `SHA256SUMS`, `SHA256SUMS.sig` and the binary into a new directory,
and use the `release/allowed_signers` file from the Git tag of the release:

```sh
ssh-keygen -Y verify -f release/allowed_signers -I orvo-release \
  -n orvo-agent-release -s SHA256SUMS.sig < SHA256SUMS
sha256sum -c --ignore-missing SHA256SUMS
```

The first command must print `Good "orvo-agent-release" signature`.

## Key rotation and revocation

- **Rotation:** add a second line to `release/allowed_signers` and to the
  installer with the new key and limit the validity of both with
  `valid-before=YYYYMMDD` (old key) and `valid-after=YYYYMMDD` (new key). Both
  files must stay identical (a test checks this). Publish a new installer
  release; the release workflow signs with the new key afterwards.
- **Revocation:** remove the compromised key from both files (or mark it with
  an `ssh-keygen` revocation list) and publish a new installer. This only
  affects **future installations**; an agent that is already installed is not
  changed or re-checked. Hosts that still use an old installer keep trusting
  the old key, so tell users to fetch the installer from the new tag.
- The private key lives only in the GitHub secret of the owner; no agent or
  script in this repository creates or stores it.

`--insecure-skip-signature` skips the signature check. It only works together
with `--binary`, `--sums` and `--prefix` (local tests, never a real system),
and prints a warning. Never use it to install an agent on a real host.

## Requirements

- Linux with systemd, `amd64` or `arm64`, root access, `bash`, `sha256sum` and
  `ssh-keygen` from OpenSSH 8.0 or newer (needed to verify the signature).
- The executor agent listener must be reachable from the host (see
  ARCHITECTURE.md, "Host agents").
- The executor CA certificate (public, PEM).

## Step by step

1. **Create a token.** In Orvo open Settings > Agents (admins only) and create
   a token. It is shown once and expires after 15 minutes. Save it into a file
   on the host with mode `0600`, and copy the CA certificate to the host as
   `ca.crt`.

   ```sh
   install -m 0600 /dev/null token
   # paste the token into the file, then:
   ```

2. **Download the release files** `orvo-agent-linux-<arch>` (`amd64` or
   `arm64`), `SHA256SUMS` and `SHA256SUMS.sig` from your release location into a new directory.

3. **Verify the signature and compare the checksum** (see "Verify a release by
   hand" below):

   ```sh
   ssh-keygen -Y verify -f allowed_signers -I orvo-release \
     -n orvo-agent-release -s SHA256SUMS.sig < SHA256SUMS
   sha256sum -c --ignore-missing SHA256SUMS
   ```

   The line for your binary must say `OK`. Otherwise stop and discard the files.

4. **Download `install-agent.sh`, read it, then run it from disk** (never via a
   pipe). It verifies the checksum again and aborts on a mismatch:

   ```sh
   sudo bash install-agent.sh \
     --binary ./orvo-agent-linux-amd64 --sums ./SHA256SUMS \
     --sums-sig ./SHA256SUMS.sig \
     --executor https://executor.example.lan:4101 \
     --ca-file ./ca.crt --token-file ./token \
     --units sshd.service,wg-quick@wg0.service
   ```

   Instead of `--binary`/`--sums` you can use `--base-url https://...` (https
   only) and optionally `--version`; the script then downloads the three files with
   `curl --proto '=https'` into a private temporary directory. The script
   appends `/<version>` to the base URL, so for a GitHub release tagged
   `agent-vX.Y.Z` (assets `orvo-agent-linux-amd64`, `orvo-agent-linux-arm64`,
   `SHA256SUMS`; URL pattern
   `https://github.com/tezmanian/orvo/releases/download/agent-vX.Y.Z/...`):

   ```sh
   sudo bash install-agent.sh \\
     --base-url https://github.com/tezmanian/orvo/releases/download \\
     --version agent-vX.Y.Z ...
   ```

   The token can also be piped to stdin instead of `--token-file`.
   `--dry-run` only verifies signature and checksum.

   The script creates the user `orvo-agent` (no login, no home), the state
   directory `/var/lib/orvo-agent` (0700), `/usr/local/bin/orvo-agent`,
   `/etc/orvo-agent/config.json` and the unit
   `/etc/systemd/system/orvo-agent.service`, runs `orvo-agent enrol` and only
   then `systemctl enable --now orvo-agent`. The token file is deleted after a
   successful enrolment. If enrolment fails the service is not started; create
   a new token and run the script again.

5. **Check:** `systemctl status orvo-agent` and see the agent in Settings >
   Agents.

## Operation

- **Allowed units:** edit `units` in `/etc/orvo-agent/config.json` (the
  executor has its own allowlist too), then `systemctl restart orvo-agent`.
- **Update:** verify the new binary as above and run the script again. An
  existing `agent.crt` is kept and enrolment is skipped.
- **Revoke:** Settings > Agents > revoke. This is destructive and needs a
  confirmation. The agent then exits with code 3 and is not restarted.
- **Uninstall:** `systemctl disable --now orvo-agent`, remove the unit,
  `/usr/local/bin/orvo-agent`, `/etc/orvo-agent`, `/var/lib/orvo-agent` and the
  user `orvo-agent`; revoke the agent in Orvo.

## WireGuard (optional)

`wireguard.interface.list` and `wireguard.peer.list` read
`/usr/bin/wg show <interface> dump` and return fixed, validated fields only.
They need the package `wireguard-tools` (`/usr/bin/wg`). The installer prints a
warning if `/usr/bin/wg` is missing; this does not stop the installation, the
other actions work without it.

- `wireguard.interface.list`: optional `interface`; without it every interface
  in `wireguardInterfaces` is queried. Result per interface: `name`,
  `publicKey`, `listenPort`, `fwmark` (0 = off), `peerCount`.
- `wireguard.peer.list`: `interface` (required). Result: `interface` and
  `peers`, each with `publicKey`, `endpoint` (empty = unknown), `allowedIps`,
  `latestHandshake` (unix seconds, 0 = never), `transferRx`, `transferTx`,
  `persistentKeepalive` (seconds, 0 = off).
- `wireguard.peer.add`: `interface` and `allowedIps` (required, 1 to 8
  canonical CIDRs, host bits zero, no default route), `endpoint` (optional
  `host:port` for the client config). The agent creates the key pair itself
  (X25519 from Go's `crypto/ecdh`, not `wg genkey`), appends a `[Peer]` section
  with `PublicKey` and `AllowedIPs` to `<iface>.conf` and runs
  `wg set <iface> peer <pubkey> allowed-ips <cidrs>`. The peer is live at once;
  no `wg syncconf` and no interface restart is needed. Result: `interface`,
  `publicKey`, `allowedIps`, `privateKey` and `config` (the client `.conf`,
  also the input for a QR code). The client `Address` and its `AllowedIPs`
  are the peer's `allowedIps`; adjust the routes in the client config if it
  should send other traffic through the tunnel. `PersistentKeepalive = 25` is
  added when an `endpoint` is given. DNS is not part of the config.
- `wireguard.peer.remove` (destructive): `interface` and `publicKey`. Removes
  the `[Peer]` section from `<iface>.conf` and runs
  `wg set <iface> peer <pubkey> remove`. Needs a confirmation token that is
  bound to the host, the interface and the public key (and the user).
- **The private key appears exactly once**, in the answer to `wireguard.peer.add`.
  It is never written to the server config (only public key and `AllowedIPs`),
  never passed to `wg`, never logged, never part of an audit entry or an error
  text, and not kept by the agent, the executor or the hub (no retry, no cached
  job result; a result that cannot be delivered is dropped). If the answer is
  lost (for example the 30 s job timeout of the executor passes after the peer
  was created), the private key is gone: remove the peer and add it again.
  Residual risk: Go strings cannot be wiped reliably, so copies of the key may
  stay in process memory until the garbage collector reuses it. The agent wipes
  the byte buffers it controls; the executor and the API pass the key on as a
  string.
- **Config file.** `<iface>.conf` in `/etc/wireguard` (`wireguardConfigDir` in
  the agent configuration overrides the directory). The path is built from the
  validated interface name only (and the allowlist applies), symlinks are
  refused (`O_NOFOLLOW`). Editing is atomic: the previous version is saved as
  `<iface>.conf.bak` (mode 0600), the new content is written to a temporary file
  in the same directory (0600), synced, renamed over the config and the
  directory is synced. Everything outside the added or removed `[Peer]` section
  stays byte-identical (comments, `PostUp`, CRLF line endings). The parser
  rejects anything unclear (unknown sections, a `[Peer]` without a single valid
  `PublicKey`, stray lines, mixed line endings, NUL) instead of guessing. The
  agent never calls `wg-quick save`. Comments above a removed `[Peer]` stay.
- **Order and rollback.** add: validate, create key pair, read the server public
  key from `wg show`, write the config (with backup), then `wg set`; remove:
  validate, edit config, then `wg set ... remove`. If `wg set` fails, the old
  config is written back. If that fails too, the error asks for a manual check
  of the interface and `<iface>.conf` (a crash between the two steps leaves the
  file and the running interface out of step in the same way).
- Both actions write an audit entry with host, interface, public key and
  allowed IPs only.
- Private and preshared keys are read by `wg` but skipped by the parser; they
  are never returned, logged or put into error messages.
- The interface name must follow the Linux rules (1 to 15 characters of
  `A-Za-z0-9_=+.-`, no leading `-`, not `.` or `..`). `wireguardInterfaces` in
  the configuration is an optional allowlist; empty means any valid name.

`wg` needs `CAP_NET_ADMIN` and netlink sockets, which the main unit does
not grant (empty `CapabilityBoundingSet`). Run the installer with
`--enable-wireguard` (optionally `--wg-interfaces wg0,wg1`) to write the drop-in
`/etc/systemd/system/orvo-agent.service.d/wireguard.conf` with exactly
`AmbientCapabilities=CAP_NET_ADMIN`, `CapabilityBoundingSet=CAP_NET_ADMIN`,
`RestrictAddressFamilies=AF_NETLINK` and `ReadWritePaths=-/etc/wireguard`.
This is a deliberate, narrow exception to the hardening of
[ADR 0013](decisions/0013-host-agent.md) (no new ADR): the agent process then
holds `CAP_NET_ADMIN`, and `ProtectSystem=strict` is lifted for
`/etc/wireguard` only, because `wireguard.peer.add` and `wireguard.peer.remove`
edit the interface config there. The only processes the agent can start are the
fixed forms `wg show <iface> dump`, `wg set <iface> peer <pubkey> allowed-ips
<cidrs>` and `wg set <iface> peer <pubkey> remove`; no argument form carries a
private or preshared key. Without the flag the unit stays exactly as described
below; remove the drop-in and run
`systemctl daemon-reload && systemctl restart orvo-agent` to undo it.

**File permissions are yours to set.** `/etc/wireguard` and its files are
usually `root:root` with mode 0700/0600, so the unprivileged `orvo-agent` user
cannot read or write them. The installer never changes these permissions. To use
the peer actions, give the agent access yourself and as narrowly as possible,
for example a group `orvo-wg` that owns `/etc/wireguard` and the `<iface>.conf`
files with mode 0770 for the directory (needed to create the temporary file and
the backup) and 0660 for the files, and add `orvo-agent` to that group (the
unit needs `SupplementaryGroups=orvo-wg` in the drop-in). Never make the files
world-readable: they contain the server private key. Because the agent
replaces the file by rename, the new `<iface>.conf` is owned by `orvo-agent`
with mode 0600. Without this access the actions fail with `action failed`.

## Hardening of the unit

The unit runs as `orvo-agent` with `NoNewPrivileges`, `ProtectSystem=strict`,
`ProtectHome`, `PrivateTmp`, `PrivateDevices`, `ProtectKernel*`, an empty
`CapabilityBoundingSet`, `SystemCallFilter=@system-service` and write access
only to `/var/lib/orvo-agent`. `RestrictAddressFamilies` includes `AF_UNIX`
because `systemctl show` needs the system D-Bus socket.

The unit has not been tested on a real host yet. If `host.service.status` fails
there, check `journalctl -u orvo-agent` and loosen the filter deliberately.

## Troubleshooting

- Exit code `3`: the executor rejected the certificate (revoked or unknown
  agent). Create a new token and enrol again; the old `agent.crt` has to be
  removed from `/var/lib/orvo-agent` first.
- `SIGNATURE INVALID` or `no release public key is pinned`: do not install;
  see "Release signature" above.
- `CHECKSUM MISMATCH`: re-download; if it persists, do not install.
- Enrolment failed: the token may be expired or used; create a new one.
