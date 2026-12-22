# Proxmox API token and privileges

The executor reads Proxmox VE through its HTTPS API with an **API token**. This
page describes the least-privilege setup for the read-only actions
(`proxmox.cluster.status`, `proxmox.node.list`, `proxmox.guest.list`,
`proxmox.guest.status`). Architecture: see ARCHITECTURE.md, "Proxmox
integration".

## Privileges needed

| Privilege         | Path | Why                                                              |
| ----------------- | ---- | ---------------------------------------------------------------- |
| `Sys.Audit`       | `/`  | Cluster status, node list and node metrics                       |
| `VM.Audit`        | `/`  | Guest list (`/cluster/resources`) and guest status               |
| `Datastore.Audit` | `/`  | Not needed by the four actions; add only for later storage views |

`Pool.Audit` is only needed if you want guests to be visible through resource
pools instead of an ACL on `/`; it is not required for the ACL below.

`Datastore.Audit` is listed for completeness: none of the four actions reads
storage, so the role below leaves it out (least privilege).

Nothing else is needed for the read-only actions. In particular, **do not** grant `VM.PowerMgmt`,
`VM.Config.*`, `Sys.Modify` or `Sys.PowerMgmt` to this role. Power actions
need `VM.PowerMgmt` and use a separate role (see "Power actions" below).

## Step by step

Run on a Proxmox node as `root` (or an administrator).

1. **Create a role** with the two audit privileges the actions need:

   ```sh
   pveum role add OrvoReadOnly -privs "Sys.Audit,VM.Audit"
   ```

2. **Create a user** in the Proxmox realm that owns the token. The user needs no
   password and cannot log in interactively:

   ```sh
   pveum user add orvo@pve --comment "Orvo executor (read-only)"
   ```

3. **Create the API token with privilege separation** (the default). The token
   then has only the permissions you grant to the token itself, never more than
   the user:

   ```sh
   pveum user token add orvo@pve monitor --privsep 1
   ```

   The secret (a UUID) is shown **once**. Copy it immediately.

4. **Grant the role** on `/` (propagating) to the user and to the token. With
   privilege separation both ACLs are needed; the effective permission is the
   intersection:

   ```sh
   pveum acl modify / --roles OrvoReadOnly --users orvo@pve
   pveum acl modify / --roles OrvoReadOnly --tokens 'orvo@pve!monitor'
   ```

   To restrict visibility, grant the role on narrower paths (for example
   `/vms` or `/nodes/pve1`) instead of `/`. `proxmox.cluster.status` needs
   `Sys.Audit` on `/nodes` or `/`.

5. **Check** that the token cannot do more than intended:

   ```sh
   pveum user permissions 'orvo@pve!monitor'
   ```

## Power actions: additional privilege `VM.PowerMgmt`

The power actions (`proxmox.guest.start`, `proxmox.guest.shutdown`,
`proxmox.guest.reboot`, `proxmox.guest.stop`) call
`POST /nodes/{node}/{qemu|lxc}/{vmid}/status/{start|shutdown|reboot|stop}` and
read the task status. They need `VM.PowerMgmt` in addition to the audit
privileges. The read-only token above is **not** enough: Proxmox answers 401/403
and the action fails with `upstream_error` and a hint to this privilege. The
read-only token stays the recommended default; use a separate role (and ideally
a separate token and vault entry) only if you want Orvo to control guests.

| Privilege      | Path                 | Why                                       |
| -------------- | -------------------- | ----------------------------------------- |
| `Sys.Audit`    | `/`                  | As above                                  |
| `VM.Audit`     | `/`                  | As above (the status check before a call) |
| `VM.PowerMgmt` | `/` or `/vms/<vmid>` | Start, shutdown, reboot, stop of a guest  |

1. **Create a second role:**

   ```sh
   pveum role add OrvoOperator -privs "Sys.Audit,VM.Audit,VM.PowerMgmt"
   ```

2. **Grant it** to the user and the token (privilege separation needs both),
   either on `/` or only on the guests that may be controlled:

   ```sh
   pveum acl modify /vms/100 --roles OrvoOperator --users orvo@pve
   pveum acl modify /vms/100 --roles OrvoOperator --tokens 'orvo@pve!monitor'
   ```

   Use `/` for all guests. With a narrower path, guests outside it stay
   read-only for Orvo (the action fails with `upstream_error`).

Nothing else is needed: no `VM.Config.*`, `VM.Allocate`, `Sys.Modify` or
`Sys.PowerMgmt`.

**Timing.** The executor waits for the Proxmox task for at most 20 s (a whole
power call at most 25 s), which is below the 30 s the API allows for a plugin
invocation. If a task takes longer the action returns `upstream_timeout`; the
task keeps running in Proxmox (its UPID is in the executor audit log) and is not
sent again. Check the task list in Proxmox before you repeat the action.

## Store the secret in the vault

The secret never goes into a configuration file, the API or a plugin. Store it
in the executor credential vault as type `proxmox.token` (Settings >
Credentials, admin only), with exactly this format:

```
user@realm!tokenname=secret-uuid
```

For the example above: `orvo@pve!monitor=<uuid>`. The executor sends it as
`Authorization: PVEAPIToken=user@realm!tokenname=secret-uuid`, reads it from the
vault for every request (a replaced secret takes effect at once) and never logs
it. The executor refuses to start if the entry is missing, has another type or
does not have this format.

Note the vault entry id (`id` in the credentials list); it is the
`credentialId` in `proxmox.json`.

## Configuration

`<data-dir>/proxmox.json` (override: `ORVO_EXECUTOR_PROXMOX_CONFIG`, mode
`0600`):

```json
{
  "clusters": [
    {
      "name": "homelab",
      "host": "pve1.lan:8006",
      "credentialId": "<vault entry id>",
      "caCert": "/etc/orvo/pve-ca.pem",
      "timeoutSeconds": 10
    }
  ]
}
```

## TLS: CA or pinned fingerprint

Exactly one of the following is required. There is no option to switch
certificate verification off.

- **`caCert`** - path to a PEM file with the CA that signed the Proxmox
  certificate (for example your own CA, or the certificate itself if it is
  self-signed). The certificate must be valid for the name or IP in `host`.
  Get a node's certificate with:

  ```sh
  openssl s_client -connect pve1.lan:8006 -showcerts </dev/null
  ```

- **`fingerprintSha256`** - the SHA-256 fingerprint of the server's
  certificate (64 hex digits, colons allowed). The executor then accepts only
  the connection whose leaf certificate has exactly this fingerprint and does
  not check names or validity dates. Use this for Proxmox's default
  self-signed certificate. Get it on the node, or from the web UI (Node >
  System > Certificates):

  ```sh
  openssl x509 -in /etc/pve/local/pve-ssl.pem -noout -fingerprint -sha256
  ```

  Compare it with a trusted source before you pin it. After the certificate is
  renewed, the fingerprint has to be updated.

## Limits for container.exec and container.device.attach

The Proxmox plugin (`plugins/proxmox`) does **not** provide the capabilities
`container.exec` and `container.device.attach`. Actions of other plugins that
require them (for example joining a Tailscale network) are therefore not
offered for Proxmox guests.

- **`container.exec`:** the Proxmox REST API has no equivalent of `pct exec`.
  Running a command inside an LXC container needs shell access on the node,
  which the executor deliberately does not have (no endpoint runs arbitrary
  commands). A host-agent based way may come later.
- **`container.device.attach`:** passing a device such as `/dev/net/tun` to an
  LXC container means setting a `devN` entry in the container configuration.
  Proxmox allows this through the API only for `root@pam`; an API token with
  `VM.Config.Options` is refused. Orvo does not use a root token, so the
  capability is not offered. Workaround: configure the device manually on the
  node (`pct set <vmid> -dev0 /dev/net/tun`) or by hand in
  `/etc/pve/lxc/<vmid>.conf`.

The plugin declares no credential. The token stays in the executor
(`proxmox.json`, `credentialId`).
