# Orvo host agent

Small Go program (standard library only) that runs on a host as a systemd
service. It enrols once with a one-time token, then connects to the executor
itself (agent-initiated, mutual TLS 1.3, long poll) and runs a few fixed actions.
See [ADR 0013](../../docs/decisions/0013-host-agent.md) and the section "The
agent program" in [ARCHITECTURE.md](../../ARCHITECTURE.md).

## Security model

- The only credential on the host is the agent's own client certificate. The
  private key is generated locally (ECDSA P-256) and never leaves the host.
- No generic shell or command action. The registry is a fixed set of actions:
  - `host.system.info` - OS (`/etc/os-release`), kernel (`/proc`), uptime.
  - `host.service.status` - `ActiveState`/`SubState` of an allowlisted systemd
    unit, via a direct call of `/usr/bin/systemctl` with fixed arguments and
    `--` before the unit (no shell).
  - `wireguard.interface.list` / `wireguard.peer.list` - read-only, via
    `/usr/bin/wg show <interface> dump` (no shell). The parser skips private and
    preshared keys by position; only validated public fields are returned.
    The interface name follows the Linux rules and may be restricted with
    `wireguardInterfaces` in the configuration. `wg` needs `CAP_NET_ADMIN`, see
    `--enable-wireguard` in [docs/host-agent.md](../../docs/host-agent.md).
  - `wireguard.peer.add` / `wireguard.peer.remove` - create (fresh X25519 key pair,
    private key and client config returned once) and delete a peer: edit
    `/etc/wireguard/<interface>.conf` atomically (backup `.bak`) and run
    `wg set <interface> peer <pubkey> allowed-ips <cidrs>` or `... remove`. The
    optional `wireguardConfigDir` overrides the directory.
- Unknown actions are rejected without running anything. A unit must match the
  unit name pattern and be listed in `units` of the local configuration; an empty
  list rejects everything. The executor has its own allowlist as well.
- The enrolment token is never accepted as a command line argument and never
  logged.

## Commands

```sh
agent enrol -ca-file ca.crt -token-file token   # once
agent enrol -ca-fingerprint <sha256> -token-file -   # alternative trust anchor
agent run                                       # the service
agent -version
```

| Flag / variable                      | Meaning                                                    |
| ------------------------------------ | ---------------------------------------------------------- |
| `-config`, `ORVO_AGENT_CONFIG`       | configuration file (default `/etc/orvo-agent/config.json`) |
| `-state-dir`, `ORVO_AGENT_STATE_DIR` | state directory (default: `stateDir` of the configuration) |
| `-ca-file`                           | PEM file with the executor CA certificate (recommended)    |
| `-ca-fingerprint`                    | SHA-256 fingerprint of the executor CA (hex, optional `:`) |
| `-token-file` (`-` = stdin)          | enrolment token; alternatively `ORVO_AGENT_TOKEN`          |

Exit codes: `0` ok, `1` error, `2` usage, `3` the executor rejected the
certificate (revoked or unknown agent - enrol again with a new token).

## Configuration

JSON, parsed strictly (unknown fields are errors). The file must not be
writable by group or others.

```json
{
  "executor": "https://executor.example.lan:4101",
  "stateDir": "/var/lib/orvo-agent",
  "units": ["sshd.service", "wg-quick@wg0.service"]
}
```

`executor` must be an `https` URL of the executor's agent listener. Unit names
match `^[A-Za-z0-9:_.@-]{1,200}\.(service|socket|timer|target|mount)$` and must
not start with `-`. The optional `wireguardInterfaces` (list of Linux interface
names, at most 15 characters) restricts the `wireguard.*` actions; empty = any
valid name.

## State directory

Mode `0700`; files `agent.key`, `agent.crt`, `ca.crt`, `agent-id` with mode
`0600`, written atomically. The agent refuses to start if a mode is looser, and
`enrol` refuses to run if `agent.crt` exists.

## Enrolment

1. An admin creates a one-time token in Orvo (valid 15 minutes, usable once).
2. Copy the executor CA certificate to the host (`ca.crt`, public) and write the
   token to a file with mode `0600`, or pipe it to `-token-file -`.
3. Run `agent enrol -ca-file ca.crt -token-file token`. The agent sends a CSR,
   validates the certificate it gets back and stores it.

With `-ca-fingerprint` the CA is taken from the TLS chain of the executor and
pinned by its SHA-256 fingerprint; the server certificate must verify against
that CA and the host name, otherwise nothing is sent. This requires the executor
to send its CA certificate in the chain. The CA file is the recommended way.

## Development

```sh
pnpm check:go      # gofmt, go vet, go test -race for executor and agent
```

Installation (checksum-verified script, hardened systemd unit): see
[docs/host-agent.md](../../docs/host-agent.md).
