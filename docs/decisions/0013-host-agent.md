# 0013 - Host agent: enrolment, agent listener and fixed host actions

## Status

Accepted

## Context

Some things have no API (systemd units, WireGuard, host information). SPEC.md
announced a small "host agent" (Go, standard library only) on the host. The
agent connects to the executor itself (agent-initiated, pull / long poll), so
no inbound port is needed on the host. This record covers the executor side:
registry, enrolment, certificate issuing, revocation and job delivery (part 1
of ticket #21; the agent program, API routes, UI and installer follow).

When approving the plan (2026-12-19) the operator confirmed the action names
`host.system.info` and `host.service.status` (the registry requires
`domain.object.verb`, so ADR 0009 is not changed) and set the following
requirements.

## Decision

1. **Registry.** New package `internal/agentreg`. The registry is
   `<data-dir>/agents.json` (mode 0600, directory 0700), written atomically
   (temporary file + rename). A file that is unreadable, invalid, has unknown
   fields or is accessible by group/others stops the executor (fail closed).
2. **Enrolment tokens.** An admin creates a one-time token
   (`agents.token.create`): 32 random bytes (`crypto/rand`, base64url), valid
   for 15 minutes, usable once. Only the SHA-256 hash, the agent name and the
   expiry are stored; the plaintext token appears only in the response of the
   action and is never logged or audited. At most 10 tokens are open at a time.
   Comparison uses `subtle.ConstantTimeCompare`. A wrong, unknown, expired or
   used token yields the identical error text. The consumption is persisted
   before a certificate is issued; if the write fails, nothing is issued (fail
   closed). A crash in between burns the token without creating an agent; the
   admin creates a new one.
3. **Certificate issuing.** The agent sends a CSR with the token. The executor
   verifies the CSR signature, accepts only ECDSA P-256 keys and takes
   nothing else from the request: subject, SANs and extensions are ignored.
   The executor sets CN `orvo-agent-<id>`, organisation `Orvo-Agent`, the URI
   SAN `urn:orvo:agent:<id>` and the extended key usage `clientAuth` itself;
   there is no DNS SAN `orvo-api`. Validity is 365 days. The CA key is loaded
   only into the signer in `internal/pki`, never passed to handlers and never
   logged; its file permissions (0600) are checked at start-up, fail closed.
4. **Separate identity.** `identity.Identity` has a type (`api` or `agent`).
   The API listener rejects agent certificates (handshake and per request),
   the agent listener accepts only well-formed agent certificates of known,
   not revoked agents (handshake and per request). The two kinds of
   certificate never work on the other listener.
5. **Agent listener.** A separate `http.Server` (TLS 1.3, session tickets off).
   It is disabled unless `ORVO_EXECUTOR_AGENT_ADDR` is set or `-agent-listener`
   is given; the default address is `127.0.0.1:4101`. Binding to anything but
   loopback additionally needs `ORVO_EXECUTOR_AGENT_ALLOW_LAN=true`. An invalid
   address is a start-up error. Endpoints: `POST /agent/v1/enrol` (server TLS +
   token, no client certificate), `GET /agent/v1/jobs` (mTLS, long poll),
   `POST /agent/v1/jobs/{id}/result` (mTLS).
6. **Enrolment limits.** 16 KiB body limit, strict JSON, rate limit per source
   IP (10 per minute) plus a global cap (60 per minute); one error text for all
   token failures. Every attempt is written to the audit log (without the
   token).
7. **Revocation.** `agents.agent.revoke` is destructive (confirmation token). The
   certificate serial goes on a separate deny list `pki/agent-revoked.json`
   (same mechanism as ADR 0008) before the registry is updated. The list is
   checked on every handshake and every request, so revocation also applies to
   kept-alive connections. Waiting long polls and open jobs of the agent are
   ended.
8. **Fixed actions.** `agents.token.create`, `agents.agent.list` and `agents.agent.revoke`
   (admin) and the host actions `host.system.info` (os, kernel,
   uptimeSeconds) and `host.service.status` (unit, activeState, subState),
   both viewer, target = agent ID. Parameters are strict: `unit` only from an
   allowlist in `<data-dir>/agent-services.json` (default empty = everything
   rejected). Results from the agent are validated against a fixed schema
   before they are returned. There is no generic shell or command action; the
   registry keeps rejecting such names. State-changing actions go through the
   audit dispatcher.
9. **Queue limits.** At most 8 queued and 16 open jobs per agent, 30 s wait for
   a result (`upstream_unavailable` if the agent does not answer), 64 KiB per
   result.

## Consequences

- The executor now loads the CA key at run time when the agent listener is
  enabled (previously only `init` and `rotate-client`). It is confined to the
  signer.
- The enrolment endpoint is reachable without a client certificate; its
  protection is the 256-bit one-time token, the rate limits and the identical
  error text.
- Agent certificates are valid for 365 days; renewal is not part of this
  change (re-enrol with a new token).
- Host actions need the agent to be polling; an offline agent shows up as
  `upstream_unavailable`.
- Out of scope here: the agent program, API routes, UI and installer script.

The installer (`scripts/install-agent.sh`) downloads or takes the agent binary
together with `SHA256SUMS` and verifies the checksum before it changes
anything on the host. Documentation never pipes a download into a shell. The
token is read only from a `0600` file or stdin, the service starts only after
a successful enrolment, and the systemd unit is hardened (unprivileged user,
`NoNewPrivileges`, `ProtectSystem=strict`). A checksum from the same source
does not replace a signature; release signing remains open.
