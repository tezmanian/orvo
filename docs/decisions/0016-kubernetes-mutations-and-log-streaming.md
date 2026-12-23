# 0016 - Kubernetes mutations and pod log streaming

## Status

Accepted

## Context

ADR 0015 introduced the Kubernetes client of the executor as read-only: "GET
only, fixed path allowlist". Operating a cluster also needs pod logs, rolling
restarts and scaling. There is still no provisioning, no manifest apply, no
exec into pods and no endpoint for arbitrary requests. Streaming follows
ADR 0011, authorisation ADR 0009, audit ADR 0012.

## Decision

This record extends the "GET only" rule of ADR 0015. ADR 0015 stays unchanged
otherwise.

**Allowlist of (method, path) pairs.** The client checks every request against
a fixed list of full matches. The path alone is not enough; the method must
match the pair. `{ns}` is a DNS-1123 label, `{name}` and `{pod}` are DNS-1123
subdomains.

| Method | Path                                                                         | Used by                |
| ------ | ---------------------------------------------------------------------------- | ---------------------- |
| GET    | `/api/v1/namespaces`                                                         | `k8s.namespace.list`   |
| GET    | `/apis/apps/v1/namespaces/{ns}/{deployments,statefulsets,daemonsets}`        | `k8s.workload.list`    |
| GET    | `/api/v1/namespaces/{ns}/pods`                                               | `k8s.pod.list`         |
| GET    | `/api/v1/namespaces/{ns}/pods/{pod}/log`                                     | `k8s.pod.logs`         |
| PATCH  | `/apis/apps/v1/namespaces/{ns}/{deployments,statefulsets,daemonsets}/{name}` | `k8s.workload.restart` |
| PATCH  | `/apis/apps/v1/namespaces/{ns}/{deployments,statefulsets}/{name}/scale`      | `k8s.workload.scale`   |

PATCH is allowed on these two path shapes only, never on another resource. A
test pins the complete table and fails for every additional method or path.
DaemonSets have no scale subresource, so there is no scale for them. A PATCH is
never retried.

**Restart.** `k8s.workload.restart` sends a strategic merge patch whose body is
built in code: it sets only the annotation `kubectl.kubernetes.io/restartedAt`
(RFC 3339, UTC) in the pod template, exactly what `kubectl rollout restart`
does. The caller supplies neither body nor patch type.

**Scale.** `k8s.workload.scale` sends a merge patch `{"spec":{"replicas":N}}` to
the scale subresource. `replicas` is an integer from 0 to 50 (constant
`maxScaleReplicas`); the schema rejects everything else.

Both actions need the role `operator`, are marked `destructive`, require a
confirmation token bound to the parameters (`namespace`, `kind`, `name` and for
scale `replicas`) and are audited like all state-changing actions. Results are
small DTOs; raw Kubernetes JSON never leaves the executor.

**Pod logs.** `k8s.pod.logs` is a streaming action (`POST /actions/stream`,
ADR 0011). Parameters: `namespace`, `pod`, optional `container`, `follow`,
`tail` (0..5000, default 100) and `since` (seconds, at most 7 days). Executor
side limits, not choosable by the caller: 5 minutes maximum duration, 16 MiB
maximum line bytes, 64 KiB maximum line length (longer lines are split). The
request uses a context timeout, not a client timeout. Frames are written
synchronously, so a slow consumer slows the upstream read (backpressure); a
disconnected client or a write error closes the upstream response. Errors
before the first byte (404, 400, 401/403, transport) are returned as normal
errors; for a pod with several containers Kubernetes answers 400 without
`container`, which is mapped to `invalid_params`. Log lines are never written
to the executor log, and error texts never contain response bodies.

**Role for logs.** `k8s.pod.logs` needs `viewer`, like `docker.container.logs`.
Logs can contain secrets; this is an accepted decision for now. Raising the
role to `operator` is a one-line change if needed.

**Required Kubernetes RBAC.** The kubeconfig user needs, in addition to the read
rights of ADR 0015:

- `get` on `pods/log`,
- `patch` on `deployments`, `statefulsets`, `daemonsets` (restart),
- `patch` on `deployments/scale`, `statefulsets/scale` (scale).

Without these rights Kubernetes answers 403, which surfaces as `upstream_error`.

## Consequences

- The executor can now change cluster state, but only through two fixed bodies
  on fixed paths. The attack surface grows by exactly the table above.
- The log stream is bounded in time and size; a hanging follow stream ends at
  the maximum duration.
- Anything else (generic apply or patch, delete, exec, port-forward, eviction)
  needs a new decision record.
