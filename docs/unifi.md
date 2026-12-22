# UniFi plugin

The UniFi plugin (`plugins/unifi`, package `@orvo/plugin-unifi`) shows sites,
devices and clients of a local UniFi Network controller or UniFi OS console and
can restart a device. It holds **no credentials** and makes **no network
requests**: every upstream call is a fixed action of the executor
(`unifi.site.list`, `unifi.device.list`, `unifi.client.list`,
`unifi.device.restart`) that the API core brokers (ADR 0002). Details of the
executor side: [ARCHITECTURE.md](../ARCHITECTURE.md), section "UniFi integration".

Out of scope: network, firewall or VLAN configuration. The plugin cannot change
any of it.

## What the plugin offers

| Resource       | View    | Columns                                   |
| -------------- | ------- | ----------------------------------------- |
| `unifi.site`   | Sites   | Name, description                         |
| `unifi.device` | Devices | Name, model, IP, status, uptime, firmware |
| `unifi.client` | Clients | Name, IP, MAC, connection, SSID           |

The only action is `restart` on a device. It is `destructive`: the user must
confirm it, the core fetches the confirmation token and hands it only to the
executor (ADR 0009), and the restart is audited (ADR 0012). The plugin requests
the permissions `resources.read`, `resources.write` and `executor.invoke` and
nothing else. Approve `resources.write` and `executor.invoke` only if you want
the restart; without a restart right in the UniFi account (below) the executor
reports an error.

The views appear in the fixed "Network" area (category `network`, source label
`UniFi`); the manifest declares no navigation entries and no URLs.

## Least-privilege account

Create a dedicated **local** account or API key for Orvo. Do not use a
super-admin, a Ui.com cloud account or an account with two-factor
authentication (the executor cannot answer a second factor).

- **Read only (recommended default):** a local user with a read-only role
  (view only) on the Network application, or a local API key. Sites, devices and
  clients can be listed; a restart is refused by the controller.
- **With restart (only if needed):** a separate local user or API key whose role
  may restart devices but cannot change settings. Store it as its own credential
  entry and point a separate endpoint at it, so the read-only entry stays the
  default.
- Keep one credential entry per purpose; never share the entry with other tools.

The secret lives only in the executor's credential store, type `unifi.login`:
either `{"apiKey": "<key>"}` or `{"username": "<user>", "password": "<password>"}`
(placeholders - never commit real values).

## Executor configuration

`<data-dir>/unifi.json` (override `ORVO_EXECUTOR_UNIFI_CONFIG`, mode 0600) names
the controllers. The file contains no secrets:

```json
{
  "endpoints": [
    {
      "name": "home",
      "url": "https://192.168.1.1",
      "credential": "unifi-home",
      "variant": "unifios",
      "fingerprintSha256": "<64 hex characters>",
      "timeoutSeconds": 10
    }
  ]
}
```

- `name` is the endpoint name (`host` of the executor actions) and the first
  part of a device resource id `<endpoint>:<site>:<mac>`.
- `credential` is the ID of the `unifi.login` entry.
- `variant` is `unifios` (UniFi OS console) or `classic` (standalone controller).
- Exactly one of `caCert` or `fingerprintSha256`.

## TLS pinning

Controllers usually use a self-signed certificate. Do not turn TLS verification
off. Set `fingerprintSha256` to the SHA-256 of the controller's leaf certificate
(DER): the executor then accepts exactly this certificate and fails closed on
any mismatch. Alternatively provide the signing CA as `caCert` for the regular
chain and host name check. Minimum TLS version is 1.2; redirects and
environment proxies are not followed.

Compute the pin, for example, with
`openssl s_client -connect 192.168.1.1:443 </dev/null | openssl x509 -noout -fingerprint -sha256`
and remove the colons.

## Link to the native UI

`buildNativeUrl`/`buildDeviceUrl` (`plugins/unifi/src/native-url.ts`) assemble a
link only from a configured base URL plus fixed path segments. Only `http` and
`https` are accepted; userinfo, query, fragment, traversal (`..`, `%2e%2e`,
backslash) and invalid site or MAC values are rejected.

## Open follow-up work

- **Source of the base URL.** There is no channel yet that gives the plugin a
  configured base URL (ADR 0003: no plugin environment, no handshake config).
  Until the core provides one, the link function is validated but not wired.
- **Data path of the views.** Plugin actions need a target resource in the
  manifest, and the broker scopes UniFi calls to one `unifi.device` resource.
  The list handlers (`site.list`, `device.list`, `client.list`) therefore exist
  and are unit-tested, but the web cannot yet fill the tables through them.
  The generic resource endpoints (#90) or a dedicated core change close this
  gap.
