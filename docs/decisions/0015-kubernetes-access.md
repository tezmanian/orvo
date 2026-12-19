# 0015 - Kubernetes access: standard library client and JSON-only kubeconfig

## Status

Accepted

## Context

Orvo manages existing clusters (for example k3s in a homelab); it does not
provision them. The cluster credential is a kubeconfig stored in the executor's
credential store (type `kubeconfig`, ADR 0002). API, web and plugins never see
it. Actions run through the registry of ADR 0009 and are audited per ADR 0012.
This record covers the executor side of the read-only part (namespaces,
workloads, pods).

## Decision

**Standard library instead of client-go.** The executor talks to the Kubernetes
REST API with `net/http` and `crypto/tls`. `client-go` pulls in a very large
dependency tree, supports exec and auth-provider plugins that run arbitrary
binaries, and the Go executor is standard-library-only unless a decision
allows a module. We only need a handful of GET requests.

**kubeconfig is accepted as JSON only.** YAML needs a module or a hand-written
parser, and both are unwanted in the executor. YAML is a superset of JSON, and
kubectl converts losslessly:

    kubectl config view --raw --flatten --minify -o json

The result is stored as a `kubeconfig` credential. The parser uses
`encoding/json` with `DisallowUnknownFields`: only known fields are accepted,
everything else is rejected (allowlist, not denylist).

**Rejected kubeconfig features.** The following make the kubeconfig invalid:

- `exec` and `auth-provider` entries (they would run binaries or contact
  third parties with the executor's privileges),
- `tokenFile`, `certificate-authority`, `client-certificate`, `client-key`
  (file paths; only embedded `*-data` fields are accepted, so the credential is
  self-contained),
- `username` / `password`, `impersonation` fields, `proxy-url`,
- `insecure-skip-tls-verify: true`,
- a server that is not `https`, or has user info, a query or a path.

Exactly one user authentication is required: a bearer `token`, or
`client-certificate-data` plus `client-key-data`. The context named by
`current-context` selects cluster and user; other entries are validated but
unused. The proxy from the environment is never used, redirects are not
followed. TLS is 1.2 or newer.

**GET only, fixed path allowlist.** The client has no way to send another
method. Paths are matched against a fixed list before any request is made:

- `/api/v1/namespaces`
- `/apis/apps/v1/namespaces/{ns}/{deployments,statefulsets,daemonsets}`
- `/api/v1/namespaces/{ns}/pods`

`{ns}` is a DNS-1123 label. There is no endpoint for arbitrary requests.

**Limits.** Responses are read through `io.LimitReader` (4 MiB; larger is an
error). Each request has a timeout (default 10 s, configurable up to 120 s).
List requests send `limit=500`; DTOs hold at most 500 entries, and a
`truncated` flag is set if the cluster has more. Strings are capped. Responses
are mapped to small DTOs; raw JSON never leaves the executor.

**Cluster configuration.** `<data-dir>/kubernetes.json` maps a cluster name to
a `credentialRef` (credential ID). The file contains no secrets. The target of
every action is the cluster name. The kubeconfig is decrypted per call, so a
replaced credential takes effect immediately.

**Errors.** Error messages and logs never contain token, key, certificate or
response body content. 401/403 become `upstream_error` with a generic message,
404 `not_found`, timeouts `upstream_timeout`, connection failures
`upstream_unavailable`.

## Consequences

- Users convert their kubeconfig to JSON once; the UI/plugin ticket can do this
  conversion hint in the form.
- Clusters that rely on exec plugins (cloud providers) are not supported;
  a static token or client certificate (k3s, kubeadm) is.
- New Kubernetes actions require a deliberate allowlist change, which shows up
  in review and in the pinning test.
