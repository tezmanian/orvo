import { readFileSync } from 'node:fs';
import type { ClientRequest, IncomingMessage } from 'node:http';
import { Agent, request } from 'node:https';
import { Inject, Injectable, type OnModuleDestroy } from '@nestjs/common';
import { z } from 'zod';
import { APP_CONFIG } from '../config/config.module.js';
import type { AppConfig } from '../config/config.js';
import {
  K8S_KINDS,
  K8S_MAX_NAME_LENGTH,
  K8S_MAX_REPLICAS,
  K8S_MIN_REPLICAS,
  hostPattern,
  isWireGuardEndpoint,
  isWireGuardInterface,
  isWireGuardKey,
  k8sClusterPattern,
  k8sNamePattern,
  k8sNamespacePattern,
  parseWireGuardAllowedIps,
} from '../plugins/rpc/protocol.js';

const REQUEST_TIMEOUT_MS = 5000;
const MAX_RESPONSE_BYTES = 64 * 1024;
/** Container lists (up to 1000 entries) exceed 64 KiB; the Docker methods may read up to this much. */
const DOCKER_MAX_RESPONSE_BYTES = 2 * 1024 * 1024;
/** Largest request body the client sends (the executor accepts 132 KiB). */
export const MAX_REQUEST_BYTES = 128 * 1024;

const healthSchema = z.object({
  status: z.string(),
  service: z.string(),
  version: z.string(),
});

export type ExecutorHealth = z.infer<typeof healthSchema>;

export class ExecutorClientError extends Error {
  constructor(message: string) {
    super(message);
    this.name = 'ExecutorClientError';
  }
}

/** Identity the executor authorises the action for; taken from the session, never from a body. */
export interface ExecutorActor {
  id: string;
  role: string;
}

export const CREDENTIAL_TYPES = [
  'proxmox.token',
  'docker.endpoint',
  'unifi.login',
  'tailscale.apikey',
  'kubeconfig',
  'dococd.apikey',
] as const;

export type CredentialType = (typeof CREDENTIAL_TYPES)[number];

const metadataSchema = z.object({
  id: z.string(),
  type: z.string(),
  name: z.string(),
  created: z.string(),
  updated: z.string(),
});

export type CredentialMetadata = z.infer<typeof metadataSchema>;

const listResultSchema = z.object({ entries: z.array(metadataSchema) });
const deleteResultSchema = z.object({ deleted: z.literal(true) });
const confirmationSchema = z.object({ token: z.string().min(1) });
const agentTokenSchema = z.object({
  name: z.string(),
  token: z.string().min(1),
  expiresAt: z.string().min(1),
});
const agentSchema = z.object({
  id: z.string(),
  name: z.string(),
  status: z.enum(['active', 'revoked']),
  enrolledAt: z.string(),
  revokedAt: z.string().optional(),
});
const agentListSchema = z.object({
  agents: z.array(agentSchema),
  openTokens: z.number().int().nonnegative(),
});
const agentRevokeSchema = z.object({ revoked: z.literal(true) });

/** One-time enrolment token; `token` is plaintext and must never be logged or stored. */
export type AgentToken = z.infer<typeof agentTokenSchema>;
export type AgentSummary = z.infer<typeof agentSchema>;
export type AgentList = z.infer<typeof agentListSchema>;

const errorSchema = z.object({ error: z.object({ code: z.string() }) });

const dockerHostListSchema = z.object({ hosts: z.array(z.object({ name: z.string() })) });

const containerCountsSchema = z.object({
  total: z.number(),
  running: z.number(),
  paused: z.number(),
  stopped: z.number(),
});

const dockerHostInfoSchema = z.object({
  name: z.string(),
  serverVersion: z.string(),
  apiVersion: z.string(),
  os: z.string(),
  osType: z.string(),
  architecture: z.string(),
  kernelVersion: z.string(),
  cpus: z.number(),
  memoryBytes: z.number(),
  containers: containerCountsSchema,
  images: z.number(),
});

const portSchema = z.object({
  ip: z.string().optional(),
  privatePort: z.number(),
  publicPort: z.number().optional(),
  type: z.string(),
});

const containerSummarySchema = z.object({
  id: z.string(),
  name: z.string(),
  image: z.string(),
  state: z.string(),
  status: z.string(),
  created: z.string(),
  ports: z
    .array(portSchema)
    .nullable()
    .transform((v) => v ?? []),
  labels: z
    .record(z.string(), z.string())
    .nullable()
    .transform((v) => v ?? {}),
});

const dockerContainerListSchema = z.object({
  containers: z
    .array(containerSummarySchema)
    .nullable()
    .transform((v) => v ?? []),
  truncated: z.boolean().optional(),
});

const containerDetailSchema = z.object({
  id: z.string(),
  name: z.string(),
  image: z.string(),
  created: z.string(),
  state: z.object({
    status: z.string(),
    running: z.boolean(),
    paused: z.boolean(),
    restarting: z.boolean(),
    exitCode: z.number(),
    health: z.string().optional(),
    startedAt: z.string().optional(),
    finishedAt: z.string().optional(),
  }),
  restartPolicy: z.object({ name: z.string(), maximumRetryCount: z.number() }),
  ports: z
    .array(portSchema)
    .nullable()
    .transform((v) => v ?? []),
  mounts: z
    .array(
      z.object({
        type: z.string(),
        name: z.string().optional(),
        source: z.string(),
        destination: z.string(),
        readWrite: z.boolean(),
      }),
    )
    .nullable()
    .transform((v) => v ?? []),
  networks: z
    .array(
      z.object({
        name: z.string(),
        ipAddress: z.string().optional(),
        gateway: z.string().optional(),
      }),
    )
    .nullable()
    .transform((v) => v ?? []),
  labels: z
    .record(z.string(), z.string())
    .nullable()
    .transform((v) => v ?? {}),
});

const containerActionResultSchema = z.object({
  id: z.string(),
  action: z.string(),
  state: z.string(),
});

const dockerConfirmationSchema = z.object({
  token: z.string().min(1),
  expiresAt: z.string().min(1),
});

export type DockerHost = z.infer<typeof dockerHostListSchema>['hosts'][number];
export type DockerHostInfo = z.infer<typeof dockerHostInfoSchema>;
export type DockerContainerList = z.infer<typeof dockerContainerListSchema>;
export type DockerContainerSummary = DockerContainerList['containers'][number];
export type DockerContainerDetail = z.infer<typeof containerDetailSchema>;
export type DockerContainerActionResult = z.infer<typeof containerActionResultSchema>;
export type DockerConfirmation = z.infer<typeof dockerConfirmationSchema>;
/** Container actions that need a confirmation token (destructive, ADR 0009). */
export type DestructiveContainerAction = 'stop' | 'restart';

const nullableList = <T extends z.ZodType>(item: T) =>
  z
    .array(item)
    .nullable()
    .transform((v) => v ?? []);

const unifiSiteListSchema = z.object({
  sites: nullableList(z.object({ id: z.string(), name: z.string(), description: z.string() })),
  truncated: z.boolean().optional(),
});

const unifiDeviceListSchema = z.object({
  site: z.string(),
  devices: nullableList(
    z.object({
      id: z.string(),
      name: z.string(),
      model: z.string(),
      ip: z.string(),
      mac: z.string(),
      status: z.string(),
      uptimeSeconds: z.number(),
      firmware: z.string(),
    }),
  ),
  truncated: z.boolean().optional(),
});

const unifiClientListSchema = z.object({
  site: z.string(),
  clients: nullableList(
    z.object({
      name: z.string(),
      ip: z.string(),
      mac: z.string(),
      connection: z.enum(['wired', 'wireless']),
      ssid: z.string().optional(),
    }),
  ),
  truncated: z.boolean().optional(),
});

const unifiDeviceRestartResultSchema = z.object({
  site: z.string(),
  mac: z.string(),
  action: z.string(),
  state: z.string(),
});

export type UnifiSiteList = z.infer<typeof unifiSiteListSchema>;
export type UnifiDeviceList = z.infer<typeof unifiDeviceListSchema>;
export type UnifiClientList = z.infer<typeof unifiClientListSchema>;
export type UnifiDeviceRestartResult = z.infer<typeof unifiDeviceRestartResultSchema>;

const UNIFI_MAC_PATTERN = /^[0-9a-f]{2}(:[0-9a-f]{2}){5}$/;
const UNIFI_SITE_PATTERN = /^[A-Za-z0-9][A-Za-z0-9_.-]{0,63}$/;

/**
 * Lower-cases a MAC and checks the canonical form. Token request and action
 * both go through this, so the executor hashes identical params (ADR 0009).
 */
function canonicalMac(mac: string): string {
  const value = mac.toLowerCase();
  if (!UNIFI_MAC_PATTERN.test(value)) throw new ExecutorActionError('invalid_params');
  return value;
}

function checkedSite(site: string): string {
  if (!UNIFI_SITE_PATTERN.test(site)) throw new ExecutorActionError('invalid_params');
  return site;
}

const proxmoxClusterStatusSchema = z
  .object({
    name: z.string(),
    clustered: z.boolean(),
    quorate: z.boolean(),
    nodes: nullableList(
      z.object({ name: z.string(), online: z.boolean(), local: z.boolean() }).strict(),
    ),
  })
  .strict();

const proxmoxNodeListSchema = z
  .object({
    nodes: nullableList(
      z
        .object({
          name: z.string(),
          status: z.enum(['online', 'offline', 'unknown']),
          cpu: z.number(),
          maxcpu: z.number(),
          mem: z.number(),
          maxmem: z.number(),
          uptimeSeconds: z.number(),
        })
        .strict(),
    ),
  })
  .strict();

const proxmoxGuestTypeSchema = z.enum(['qemu', 'lxc']);
const proxmoxGuestStatusValueSchema = z.enum([
  'running',
  'stopped',
  'paused',
  'suspended',
  'unknown',
]);

const proxmoxGuestListSchema = z
  .object({
    guests: nullableList(
      z
        .object({
          vmid: z.number(),
          name: z.string(),
          node: z.string(),
          type: proxmoxGuestTypeSchema,
          status: proxmoxGuestStatusValueSchema,
          cpu: z.number(),
          mem: z.number(),
          maxmem: z.number(),
          uptimeSeconds: z.number(),
          template: z.boolean(),
        })
        .strict(),
    ),
  })
  .strict();

const proxmoxGuestStatusSchema = z
  .object({
    vmid: z.number(),
    name: z.string(),
    node: z.string(),
    type: proxmoxGuestTypeSchema,
    status: proxmoxGuestStatusValueSchema,
    cpu: z.number(),
    cpus: z.number(),
    mem: z.number(),
    maxmem: z.number(),
    uptimeSeconds: z.number(),
  })
  .strict();

const proxmoxGuestPowerResultSchema = z
  .object({
    vmid: z.number(),
    node: z.string(),
    type: proxmoxGuestTypeSchema,
    action: z.string(),
    status: z.enum(['completed', 'already_in_target_state']),
    upid: z.string().optional(),
  })
  .strict();

export type ProxmoxClusterStatus = z.infer<typeof proxmoxClusterStatusSchema>;
export type ProxmoxNodeList = z.infer<typeof proxmoxNodeListSchema>;
export type ProxmoxGuestList = z.infer<typeof proxmoxGuestListSchema>;
export type ProxmoxGuestStatus = z.infer<typeof proxmoxGuestStatusSchema>;
export type ProxmoxGuestPowerResult = z.infer<typeof proxmoxGuestPowerResultSchema>;
/** Power actions of a Proxmox guest; shutdown, reboot and stop need a confirmation token. */
export type ProxmoxPowerAction = 'start' | 'shutdown' | 'reboot' | 'stop';
export type ProxmoxDestructivePowerAction = Exclude<ProxmoxPowerAction, 'start'>;

const PROXMOX_NODE_PATTERN = /^[A-Za-z0-9][A-Za-z0-9-]{0,62}$/;
const PROXMOX_MIN_VMID = 100;
const PROXMOX_MAX_VMID = 999_999_999;

/**
 * Client timeout of a power action. The executor polls the Proxmox task for at
 * most 20 s and ends the call after 25 s; the broker's invoke deadline is 30 s.
 * 27 s lies in between, so the executor's own timeout answer arrives first.
 */
export const PROXMOX_POWER_TIMEOUT_MS = 27_000;

function checkedNode(node: string): string {
  if (!PROXMOX_NODE_PATTERN.test(node)) throw new ExecutorActionError('invalid_params');
  return node;
}

function checkedType(type: string, allowAll = false): string {
  if (type === 'qemu' || type === 'lxc' || (allowAll && type === 'all')) return type;
  throw new ExecutorActionError('invalid_params');
}

function checkedVmid(vmid: number): number {
  if (!Number.isInteger(vmid) || vmid < PROXMOX_MIN_VMID || vmid > PROXMOX_MAX_VMID) {
    throw new ExecutorActionError('invalid_params');
  }
  return vmid;
}

/**
 * The params of a guest action. Token request and action both go through this,
 * so the executor hashes identical params (ADR 0009); `vmid` is a number.
 */
function proxmoxGuestParams(node: string, type: string, vmid: number) {
  return { node: checkedNode(node), type: checkedType(type), vmid: checkedVmid(vmid) };
}

const k8sClusterListSchema = z
  .object({ clusters: nullableList(z.object({ name: z.string() }).strict()) })
  .strict();

const k8sNamespaceListSchema = z
  .object({
    namespaces: nullableList(
      z.object({ name: z.string(), phase: z.string(), createdAt: z.string().optional() }).strict(),
    ),
    truncated: z.boolean(),
  })
  .strict();

const k8sWorkloadListSchema = z
  .object({
    workloads: nullableList(
      z
        .object({
          name: z.string(),
          namespace: z.string(),
          kind: z.enum(K8S_KINDS),
          replicas: z.number(),
          ready: z.number(),
          createdAt: z.string().optional(),
        })
        .strict(),
    ),
    truncated: z.boolean(),
  })
  .strict();

const k8sPodListSchema = z
  .object({
    pods: nullableList(
      z
        .object({
          name: z.string(),
          namespace: z.string(),
          phase: z.string(),
          node: z.string().optional(),
          ready: z.number(),
          containers: z.number(),
          restarts: z.number(),
          createdAt: z.string().optional(),
        })
        .strict(),
    ),
    truncated: z.boolean(),
  })
  .strict();

const k8sRestartResultSchema = z
  .object({
    kind: z.enum(K8S_KINDS),
    namespace: z.string(),
    name: z.string(),
    restartedAt: z.string(),
  })
  .strict();

const k8sScaleResultSchema = z
  .object({
    kind: z.enum(K8S_KINDS),
    namespace: z.string(),
    name: z.string(),
    replicas: z.number(),
  })
  .strict();

export type KubernetesClusterList = z.infer<typeof k8sClusterListSchema>;
export type KubernetesNamespaceList = z.infer<typeof k8sNamespaceListSchema>;
export type KubernetesWorkloadList = z.infer<typeof k8sWorkloadListSchema>;
export type KubernetesPodList = z.infer<typeof k8sPodListSchema>;
export type KubernetesRestartResult = z.infer<typeof k8sRestartResultSchema>;
export type KubernetesScaleResult = z.infer<typeof k8sScaleResultSchema>;

/**
 * Fixed placeholder target of `k8s.cluster.list` (the executor's
 * `ClusterListTarget`); never a valid cluster name.
 */
export const K8S_CLUSTER_LIST_TARGET = '_clusters';

function checkedCluster(cluster: string): string {
  if (!k8sClusterPattern.test(cluster)) throw new ExecutorActionError('invalid_params');
  return cluster;
}

function checkedNamespace(namespace: string): string {
  if (namespace.length > 63 || !k8sNamespacePattern.test(namespace)) {
    throw new ExecutorActionError('invalid_params');
  }
  return namespace;
}

function checkedKind(kind: string): (typeof K8S_KINDS)[number] {
  const known = K8S_KINDS.find((k) => k === kind);
  if (!known) throw new ExecutorActionError('invalid_params');
  return known;
}

function checkedWorkloadName(name: string): string {
  if (name.length > K8S_MAX_NAME_LENGTH || !k8sNamePattern.test(name)) {
    throw new ExecutorActionError('invalid_params');
  }
  return name;
}

function checkedReplicas(replicas: number): number {
  if (!Number.isInteger(replicas) || replicas < K8S_MIN_REPLICAS || replicas > K8S_MAX_REPLICAS) {
    throw new ExecutorActionError('invalid_params');
  }
  return replicas;
}

/**
 * The params of a workload restart or scale. Token request and action both go
 * through this, so the executor hashes identical params (ADR 0009); `replicas`
 * is a number. DaemonSets have no scale subresource.
 */
function k8sWorkloadParams(namespace: string, kind: string, name: string, replicas?: number) {
  const checkedKindValue = checkedKind(kind);
  if (replicas !== undefined && checkedKindValue === 'daemonset') {
    throw new ExecutorActionError('invalid_params');
  }
  return {
    namespace: checkedNamespace(namespace),
    kind: checkedKindValue,
    name: checkedWorkloadName(name),
    ...(replicas !== undefined ? { replicas: checkedReplicas(replicas) } : {}),
  };
}
const wireguardInterfaceListSchema = z
  .object({
    interfaces: nullableList(
      z
        .object({
          name: z.string(),
          publicKey: z.string(),
          listenPort: z.number(),
          fwmark: z.number(),
          peerCount: z.number(),
        })
        .strict(),
    ),
  })
  .strict();

const wireguardPeerListSchema = z
  .object({
    interface: z.string(),
    peers: nullableList(
      z
        .object({
          publicKey: z.string(),
          endpoint: z.string(),
          allowedIps: nullableList(z.string()),
          latestHandshake: z.number(),
          transferRx: z.number(),
          transferTx: z.number(),
          persistentKeepalive: z.number(),
        })
        .strict(),
    ),
  })
  .strict();

/** Result of `wireguard.peer.add`; `privateKey` and `config` are secrets. */
const wireguardPeerAddedSchema = z
  .object({
    interface: z.string(),
    publicKey: z.string(),
    allowedIps: nullableList(z.string()),
    privateKey: z.string().min(1),
    config: z.string().min(1),
  })
  .strict();

const wireguardPeerRemovedSchema = z.object({ removed: z.literal(true) }).strict();

export type WireGuardInterfaceList = z.infer<typeof wireguardInterfaceListSchema>;
export type WireGuardPeerList = z.infer<typeof wireguardPeerListSchema>;
export type WireGuardPeerAdded = z.infer<typeof wireguardPeerAddedSchema>;
export type WireGuardPeerRemoved = z.infer<typeof wireguardPeerRemovedSchema>;

const dococdStr = z.string().optional();

const dococdHealthSchema = z.object({ status: z.string() });
const dococdRunSchema = z.object({
  id: z.string(),
  trigger: dococdStr,
  status: z.string(),
  repository: dococdStr,
  target: dococdStr,
  revision: dococdStr,
  deployments: nullableList(z.object({ stack: dococdStr, context: dococdStr })),
  createdAt: dococdStr,
  startedAt: dococdStr,
  finishedAt: dococdStr,
  updatedAt: dococdStr,
});
const dococdRunListSchema = z.object({ runs: nullableList(dococdRunSchema) });
const dococdProjectListSchema = z.object({
  projects: nullableList(z.object({ name: z.string(), status: dococdStr })),
});
const dococdProjectDetailSchema = z.object({
  name: z.string(),
  containers: nullableList(
    z.object({
      name: z.string(),
      service: dococdStr,
      image: dococdStr,
      state: dococdStr,
      status: dococdStr,
      health: dococdStr,
      exitCode: z.number().int().optional(),
    }),
  ),
});
const dococdJobListSchema = z.object({
  jobs: nullableList(
    z.object({
      name: z.string(),
      context: dococdStr,
      stack: dococdStr,
      schedule: dococdStr,
      status: dococdStr,
      repository: dococdStr,
      enabled: z.boolean().optional(),
      lastRunAt: dococdStr,
      nextRunAt: dococdStr,
    }),
  ),
});
const dococdSyncWindowListSchema = z.object({
  time: dococdStr,
  syncWindows: nullableList(
    z.object({
      name: z.string(),
      kind: dococdStr,
      schedule: dococdStr,
      duration: dococdStr,
      timezone: dococdStr,
      manualSync: z.boolean().optional(),
      active: z.boolean().optional(),
      activeSince: dococdStr,
      activeUntil: dococdStr,
      nextStart: dococdStr,
    }),
  ),
});
const dococdWriteResultSchema = z.object({
  status: z.string(),
  name: dococdStr,
  context: dococdStr,
  service: dococdStr,
  repository: dococdStr,
  jobId: dococdStr,
});

export type DococdHealth = z.infer<typeof dococdHealthSchema>;
export type DococdRunList = z.infer<typeof dococdRunListSchema>;
export type DococdRun = z.infer<typeof dococdRunSchema>;
export type DococdProjectList = z.infer<typeof dococdProjectListSchema>;
export type DococdProjectDetail = z.infer<typeof dococdProjectDetailSchema>;
export type DococdJobList = z.infer<typeof dococdJobListSchema>;
export type DococdSyncWindowList = z.infer<typeof dococdSyncWindowListSchema>;
export type DococdWriteResult = z.infer<typeof dococdWriteResultSchema>;

/** doco-cd actions that need a confirmation token. */
export type DococdDestructiveAction =
  'dococd.project.stop' | 'dococd.project.restart' | 'dococd.project.recreate' | 'dococd.job.run';

/** Optional parameters of the doco-cd actions; unset fields are never sent. */
export interface DococdParams {
  id?: string | undefined;
  name?: string | undefined;
  context?: string | undefined;
  service?: string | undefined;
  stack?: string | undefined;
  wait?: boolean | undefined;
  timeout?: number | undefined;
  limit?: number | undefined;
  status?: string | undefined;
  trigger?: string | undefined;
}

/** doco-cd's default write timeout in seconds (executor: defaultWriteTimeoutSeconds). */
const DOCOCD_DEFAULT_WRITE_TIMEOUT_SECONDS = 30;
/** Reserve on top of the doco-cd timeout so the executor's own timeout answer arrives first. */
const DOCOCD_WRITE_RESERVE_MS = 15_000;

/**
 * The params of a doco-cd action, with unset optional fields left out. Token
 * request and action both go through this, so the executor hashes identical
 * params (ADR 0009).
 */
function dococdActionParams(
  params: DococdParams,
): Record<string, string | number | boolean> | undefined {
  const out: Record<string, string | number | boolean> = {};
  for (const [key, value] of Object.entries(params)) {
    if (value !== undefined) out[key] = value as string | number | boolean;
  }
  return Object.keys(out).length > 0 ? out : undefined;
}

function checkedDococdEndpoint(endpoint: string): string {
  if (!hostPattern.test(endpoint)) throw new ExecutorActionError('invalid_params');
  return endpoint;
}

function checkedAgentId(agentId: string): string {
  if (!hostPattern.test(agentId)) throw new ExecutorActionError('invalid_params');
  return agentId;
}

function checkedInterface(iface: string): string {
  if (!isWireGuardInterface(iface)) throw new ExecutorActionError('invalid_params');
  return iface;
}

/**
 * The params of a peer removal. Token request and action both go through this,
 * so the executor hashes identical params (ADR 0009).
 */
function wireguardRemoveParams(iface: string, publicKey: string) {
  if (!isWireGuardKey(publicKey)) throw new ExecutorActionError('invalid_params');
  return { interface: checkedInterface(iface), publicKey };
}

/**
 * Keeps a secret-bearing result out of accidental string formatting and
 * `util.inspect` / `console.log` output. The properties are not enumerable, so
 * the data itself (JSON, equality) is unchanged and still reaches the caller.
 */
function protectSecretResult<T extends object>(value: T): T {
  const redact = { value: () => '[redacted secret result]', enumerable: false };
  Object.defineProperty(value, 'toString', redact);
  Object.defineProperty(value, Symbol.for('nodejs.util.inspect.custom'), redact);
  return value;
}

/** Time to connect and receive the response headers of a stream; there is no overall timeout (the executor ends streams after 5 minutes). */
const STREAM_CONNECT_TIMEOUT_MS = 10_000;
/** Longest NDJSON line the client buffers (the executor splits log lines at 64 KiB). */
const MAX_STREAM_LINE_BYTES = 128 * 1024;

export interface LogStreamOptions {
  id: string;
  follow: boolean;
  tail: number;
  /** Unix seconds. */
  since?: number;
}

const logFrameSchema = z.union([
  z.object({
    stream: z.enum(['stdout', 'stderr']),
    ts: z.string().max(64).optional(),
    line: z.string(),
  }),
  z.object({ end: z.object({ reason: z.string().max(64) }) }),
  z.object({ error: z.object({ code: z.string().max(64) }) }),
]);

/**
 * A validated frame of a log stream. `end` is the last frame. An executor
 * `error` frame is thrown as `ExecutorActionError`, never yielded.
 */
export type LogFrame =
  | { type: 'log'; stream: 'stdout' | 'stderr'; ts?: string; line: string }
  | { type: 'end'; reason: string };

/** Fixed placeholder target of `docker.host.list`; never a valid endpoint name. */
const DOCKER_HOST_LIST_TARGET = '_hosts';

/** Fixed text and HTTP status per executor error code. The executor's own message is never used. */
const ACTION_ERRORS: Record<string, { status: number; message: string }> = {
  invalid_request: { status: 400, message: 'The executor rejected the request' },
  invalid_params: { status: 400, message: 'Invalid parameters' },
  unknown_action: { status: 502, message: 'The executor does not support this action' },
  not_found: { status: 404, message: 'Credential not found' },
  forbidden: { status: 403, message: 'The executor denied the action' },
  confirmation_required: { status: 409, message: 'Confirmation required' },
  confirmation_invalid: { status: 409, message: 'Confirmation invalid or expired' },
  upstream_unavailable: { status: 502, message: 'The executor is unavailable' },
  upstream_error: { status: 502, message: 'The executor failed to complete the action' },
  upstream_timeout: { status: 504, message: 'The executor timed out' },
  internal_error: { status: 502, message: 'The executor failed to complete the action' },
};

/**
 * A failed executor action. `message` is fixed text per `code`: neither the
 * executor's message nor any part of the request (which may hold a secret) is
 * ever copied into it.
 */
export class ExecutorActionError extends Error {
  readonly status: number;
  readonly code: string;

  constructor(code: string) {
    const known = ACTION_ERRORS[code] ?? ACTION_ERRORS.upstream_error!;
    super(known.message);
    this.name = 'ExecutorActionError';
    this.code = ACTION_ERRORS[code] ? code : 'upstream_error';
    this.status = known.status;
  }
}

/**
 * Talks to the executor over mutual TLS (ADR 0002): the API authenticates with
 * a client certificate issued by the executor's local CA and trusts only that
 * CA. There is deliberately no generic request method - every executor action
 * gets its own narrow, typed method (AGENTS.md: no arbitrary HTTP requests).
 *
 * The certificates are read once at startup; after `executor rotate-client`
 * the API has to be restarted to pick up the new certificate.
 */
@Injectable()
export class ExecutorClient implements OnModuleDestroy {
  /** Overridable in tests only; see {@link PROXMOX_POWER_TIMEOUT_MS}. */
  private readonly powerTimeoutMs: number = PROXMOX_POWER_TIMEOUT_MS;
  private readonly agent: Agent;
  private readonly origin: URL;

  constructor(@Inject(APP_CONFIG) config: AppConfig) {
    this.origin = new URL(config.executorUrl);
    if (this.origin.protocol !== 'https:') {
      throw new ExecutorClientError('ORVO_EXECUTOR_URL must use https://');
    }
    // Only paths and error codes end up in messages, never file contents.
    const cert = readPem('ORVO_EXECUTOR_CLIENT_CERT', config.executorClientCert);
    const key = readPem('ORVO_EXECUTOR_CLIENT_KEY', config.executorClientKey);
    const ca = readPem('ORVO_EXECUTOR_CA_CERT', config.executorCaCert);
    this.agent = new Agent({
      cert,
      key,
      ca,
      minVersion: 'TLSv1.3',
      rejectUnauthorized: true,
      keepAlive: true,
    });
  }

  onModuleDestroy(): void {
    this.agent.destroy();
  }

  /** `GET /health` on the executor. */
  async health(): Promise<ExecutorHealth> {
    return healthSchema.parse(await this.getJson('/health'));
  }

  /** Creates a credential entry; the secret is only sent, never returned. */
  async createCredential(
    actor: ExecutorActor,
    input: { type: CredentialType; name: string; secret: string },
  ): Promise<CredentialMetadata> {
    const result = await this.runAction(actor, 'credentials.entry.create', input.type, {
      name: input.name,
      secret: input.secret,
    });
    return parseResult(metadataSchema, result);
  }

  /** Replaces the secret of an entry. */
  async replaceCredential(
    actor: ExecutorActor,
    id: string,
    secret: string,
  ): Promise<CredentialMetadata> {
    const result = await this.runAction(actor, 'credentials.entry.replace', id, { secret });
    return parseResult(metadataSchema, result);
  }

  /**
   * Deletes an entry. The executor requires a confirmation token (destructive
   * action), so one is requested first; the caller must already have the
   * user's explicit confirmation.
   */
  async deleteCredential(actor: ExecutorActor, id: string): Promise<void> {
    const action = 'credentials.entry.delete';
    const confirmation = parseResult(
      confirmationSchema,
      await this.postJson('/confirmations', {
        user: actor.id,
        role: actor.role,
        action,
        target: id,
      }),
    );
    const result = await this.runAction(actor, action, id, undefined, confirmation.token);
    parseResult(deleteResultSchema, result);
  }

  /** Creates a one-time enrolment token (15 minutes). The plaintext token is returned once. */
  async createAgentToken(actor: ExecutorActor, name: string): Promise<AgentToken> {
    const result = await this.runAction(actor, 'agents.token.create', 'all', { name });
    return parseResult(agentTokenSchema, result);
  }

  /** Registered agents and the number of open enrolment tokens. */
  async listAgents(actor: ExecutorActor): Promise<AgentList> {
    const result = await this.runAction(actor, 'agents.agent.list', 'all');
    return parseResult(agentListSchema, result);
  }

  /**
   * Revokes an agent. Destructive: a confirmation token is requested first;
   * the caller must already have the user's explicit confirmation.
   */
  async revokeAgent(actor: ExecutorActor, id: string): Promise<void> {
    const action = 'agents.agent.revoke';
    const confirmation = parseResult(
      confirmationSchema,
      await this.postJson('/confirmations', {
        user: actor.id,
        role: actor.role,
        action,
        target: id,
      }),
    );
    const result = await this.runAction(actor, action, id, undefined, confirmation.token);
    parseResult(agentRevokeSchema, result);
  }

  /** Names of the Docker endpoints configured in the executor (no connection details). */
  async listHosts(actor: ExecutorActor): Promise<DockerHost[]> {
    const result = await this.runAction(
      actor,
      'docker.host.list',
      DOCKER_HOST_LIST_TARGET,
      undefined,
      undefined,
      DOCKER_MAX_RESPONSE_BYTES,
    );
    return parseResult(dockerHostListSchema, result).hosts;
  }

  async hostInfo(actor: ExecutorActor, host: string): Promise<DockerHostInfo> {
    const result = await this.runAction(actor, 'docker.host.info', host);
    return parseResult(dockerHostInfoSchema, result);
  }

  async listContainers(
    actor: ExecutorActor,
    host: string,
    all: boolean,
  ): Promise<DockerContainerList> {
    const result = await this.runAction(
      actor,
      'docker.container.list',
      host,
      { all },
      undefined,
      DOCKER_MAX_RESPONSE_BYTES,
    );
    return parseResult(dockerContainerListSchema, result);
  }

  async inspectContainer(
    actor: ExecutorActor,
    host: string,
    id: string,
  ): Promise<DockerContainerDetail> {
    const result = await this.runAction(actor, 'docker.container.inspect', host, { id });
    return parseResult(containerDetailSchema, result);
  }

  /**
   * Requests a one-time confirmation token for a destructive container action.
   * The executor binds it to user, action, target (the endpoint name, ADR 0011)
   * and the action params, so it is only valid for exactly this container.
   */
  async requestConfirmation(
    actor: ExecutorActor,
    action: DestructiveContainerAction,
    host: string,
    id: string,
  ): Promise<DockerConfirmation> {
    const reply = await this.postJson('/confirmations', {
      user: actor.id,
      role: actor.role,
      action: `docker.container.${action}`,
      target: host,
      params: { id },
    });
    return parseResult(dockerConfirmationSchema, reply);
  }

  async startContainer(
    actor: ExecutorActor,
    host: string,
    id: string,
  ): Promise<DockerContainerActionResult> {
    const result = await this.runAction(actor, 'docker.container.start', host, { id });
    return parseResult(containerActionResultSchema, result);
  }

  async stopContainer(
    actor: ExecutorActor,
    host: string,
    id: string,
    confirmationToken: string,
  ): Promise<DockerContainerActionResult> {
    const result = await this.runAction(
      actor,
      'docker.container.stop',
      host,
      { id },
      confirmationToken,
    );
    return parseResult(containerActionResultSchema, result);
  }

  async restartContainer(
    actor: ExecutorActor,
    host: string,
    id: string,
    confirmationToken: string,
  ): Promise<DockerContainerActionResult> {
    const result = await this.runAction(
      actor,
      'docker.container.restart',
      host,
      { id },
      confirmationToken,
    );
    return parseResult(containerActionResultSchema, result);
  }

  /**
   * Opens the log stream of a container (`docker.container.logs`, ADR 0011).
   * Resolves once the executor answered 200, so errors before the first byte
   * (`not_found`, `forbidden`, ...) reject here as `ExecutorActionError`. The
   * returned generator yields validated frames and finishes after the `end`
   * frame; an `error` frame, an invalid or oversized line or a connection that
   * drops without `end` throw `ExecutorActionError` with fixed text (log lines
   * and executor messages are never copied). Aborting `signal` or calling
   * `return()` destroys the upstream request. Reading pauses the upstream
   * (backpressure) while the consumer is busy.
   */
  async streamContainerLogs(
    actor: ExecutorActor,
    host: string,
    options: LogStreamOptions,
    signal: AbortSignal,
  ): Promise<AsyncGenerator<LogFrame, void>> {
    const params: Record<string, number | boolean | string> = {
      id: options.id,
      follow: options.follow,
      tail: options.tail,
      ...(options.since !== undefined ? { since: options.since } : {}),
    };
    const { req, res } = await this.postStream(
      '/actions/stream',
      {
        user: actor.id,
        role: actor.role,
        action: 'docker.container.logs',
        target: host,
        params,
      },
      signal,
    );
    return readLogFrames(req, res, signal);
  }

  /** `unifi.site.list`; the target is the UniFi endpoint name. */
  async listUnifiSites(actor: ExecutorActor, endpoint: string): Promise<UnifiSiteList> {
    const result = await this.runAction(
      actor,
      'unifi.site.list',
      endpoint,
      undefined,
      undefined,
      DOCKER_MAX_RESPONSE_BYTES,
    );
    return parseResult(unifiSiteListSchema, result);
  }

  /** `unifi.device.list`; `site` is always sent explicitly (the executor would default it). */
  async listUnifiDevices(
    actor: ExecutorActor,
    endpoint: string,
    site: string,
  ): Promise<UnifiDeviceList> {
    const result = await this.runAction(
      actor,
      'unifi.device.list',
      endpoint,
      { site: checkedSite(site) },
      undefined,
      DOCKER_MAX_RESPONSE_BYTES,
    );
    return parseResult(unifiDeviceListSchema, result);
  }

  async listUnifiClients(
    actor: ExecutorActor,
    endpoint: string,
    site: string,
  ): Promise<UnifiClientList> {
    const result = await this.runAction(
      actor,
      'unifi.client.list',
      endpoint,
      { site: checkedSite(site) },
      undefined,
      DOCKER_MAX_RESPONSE_BYTES,
    );
    return parseResult(unifiClientListSchema, result);
  }

  /**
   * Requests a one-time confirmation token for `unifi.device.restart`. The
   * params are exactly those of the action, so the executor's params digest
   * matches.
   */
  async requestUnifiRestartConfirmation(
    actor: ExecutorActor,
    endpoint: string,
    site: string,
    mac: string,
  ): Promise<DockerConfirmation> {
    const reply = await this.postJson('/confirmations', {
      user: actor.id,
      role: actor.role,
      action: 'unifi.device.restart',
      target: endpoint,
      params: { site: checkedSite(site), mac: canonicalMac(mac) },
    });
    return parseResult(dockerConfirmationSchema, reply);
  }

  async restartUnifiDevice(
    actor: ExecutorActor,
    endpoint: string,
    site: string,
    mac: string,
    confirmationToken: string,
  ): Promise<UnifiDeviceRestartResult> {
    const result = await this.runAction(
      actor,
      'unifi.device.restart',
      endpoint,
      { site: checkedSite(site), mac: canonicalMac(mac) },
      confirmationToken,
    );
    return parseResult(unifiDeviceRestartResultSchema, result);
  }

  /** `proxmox.cluster.status`; the target is the cluster name. */
  async getProxmoxClusterStatus(
    actor: ExecutorActor,
    cluster: string,
  ): Promise<ProxmoxClusterStatus> {
    const result = await this.runAction(actor, 'proxmox.cluster.status', cluster);
    return parseResult(proxmoxClusterStatusSchema, result);
  }

  async listProxmoxNodes(actor: ExecutorActor, cluster: string): Promise<ProxmoxNodeList> {
    const result = await this.runAction(actor, 'proxmox.node.list', cluster);
    return parseResult(proxmoxNodeListSchema, result);
  }

  async listProxmoxGuests(
    actor: ExecutorActor,
    cluster: string,
    filter: { type?: string; node?: string } = {},
  ): Promise<ProxmoxGuestList> {
    const params = {
      ...(filter.type !== undefined ? { type: checkedType(filter.type, true) } : {}),
      ...(filter.node !== undefined ? { node: checkedNode(filter.node) } : {}),
    };
    const result = await this.runAction(
      actor,
      'proxmox.guest.list',
      cluster,
      Object.keys(params).length > 0 ? params : undefined,
      undefined,
      DOCKER_MAX_RESPONSE_BYTES,
    );
    return parseResult(proxmoxGuestListSchema, result);
  }

  async getProxmoxGuestStatus(
    actor: ExecutorActor,
    cluster: string,
    node: string,
    type: string,
    vmid: number,
  ): Promise<ProxmoxGuestStatus> {
    const result = await this.runAction(
      actor,
      'proxmox.guest.status',
      cluster,
      proxmoxGuestParams(node, type, vmid),
    );
    return parseResult(proxmoxGuestStatusSchema, result);
  }

  /**
   * Requests a one-time confirmation token for a destructive power action. The
   * params are exactly those of the action, so the executor's params digest
   * matches.
   */
  async requestProxmoxPowerConfirmation(
    actor: ExecutorActor,
    cluster: string,
    action: ProxmoxDestructivePowerAction,
    node: string,
    type: string,
    vmid: number,
  ): Promise<DockerConfirmation> {
    const reply = await this.postJson('/confirmations', {
      user: actor.id,
      role: actor.role,
      action: `proxmox.guest.${action}`,
      target: cluster,
      params: proxmoxGuestParams(node, type, vmid),
    });
    return parseResult(dockerConfirmationSchema, reply);
  }

  async startProxmoxGuest(
    actor: ExecutorActor,
    cluster: string,
    node: string,
    type: string,
    vmid: number,
  ): Promise<ProxmoxGuestPowerResult> {
    return await this.proxmoxPower(actor, cluster, 'start', node, type, vmid);
  }

  async shutdownProxmoxGuest(
    actor: ExecutorActor,
    cluster: string,
    node: string,
    type: string,
    vmid: number,
    confirmationToken: string,
  ): Promise<ProxmoxGuestPowerResult> {
    return await this.proxmoxPower(actor, cluster, 'shutdown', node, type, vmid, confirmationToken);
  }

  async rebootProxmoxGuest(
    actor: ExecutorActor,
    cluster: string,
    node: string,
    type: string,
    vmid: number,
    confirmationToken: string,
  ): Promise<ProxmoxGuestPowerResult> {
    return await this.proxmoxPower(actor, cluster, 'reboot', node, type, vmid, confirmationToken);
  }

  async stopProxmoxGuest(
    actor: ExecutorActor,
    cluster: string,
    node: string,
    type: string,
    vmid: number,
    confirmationToken: string,
  ): Promise<ProxmoxGuestPowerResult> {
    return await this.proxmoxPower(actor, cluster, 'stop', node, type, vmid, confirmationToken);
  }

  private async proxmoxPower(
    actor: ExecutorActor,
    cluster: string,
    verb: ProxmoxPowerAction,
    node: string,
    type: string,
    vmid: number,
    confirmationToken?: string,
  ): Promise<ProxmoxGuestPowerResult> {
    if (verb !== 'start' && !confirmationToken) throw new ExecutorActionError('invalid_params');
    const result = await this.runAction(
      actor,
      `proxmox.guest.${verb}`,
      cluster,
      proxmoxGuestParams(node, type, vmid),
      confirmationToken,
      undefined,
      this.powerTimeoutMs,
    );
    return parseResult(proxmoxGuestPowerResultSchema, result);
  }

  /** `k8s.cluster.list`; names only. The target is the fixed placeholder, not a cluster. */
  async listKubernetesClusters(actor: ExecutorActor): Promise<KubernetesClusterList> {
    const result = await this.runAction(actor, 'k8s.cluster.list', K8S_CLUSTER_LIST_TARGET);
    return parseResult(k8sClusterListSchema, result);
  }

  /** `k8s.namespace.list`; the target is the cluster name. */
  async listKubernetesNamespaces(
    actor: ExecutorActor,
    cluster: string,
  ): Promise<KubernetesNamespaceList> {
    const result = await this.runAction(
      actor,
      'k8s.namespace.list',
      checkedCluster(cluster),
      undefined,
      undefined,
      DOCKER_MAX_RESPONSE_BYTES,
    );
    return parseResult(k8sNamespaceListSchema, result);
  }

  async listKubernetesWorkloads(
    actor: ExecutorActor,
    cluster: string,
    namespace: string,
    kind: string,
  ): Promise<KubernetesWorkloadList> {
    const result = await this.runAction(
      actor,
      'k8s.workload.list',
      checkedCluster(cluster),
      { namespace: checkedNamespace(namespace), kind: checkedKind(kind) },
      undefined,
      DOCKER_MAX_RESPONSE_BYTES,
    );
    return parseResult(k8sWorkloadListSchema, result);
  }

  async listKubernetesPods(
    actor: ExecutorActor,
    cluster: string,
    namespace: string,
  ): Promise<KubernetesPodList> {
    const result = await this.runAction(
      actor,
      'k8s.pod.list',
      checkedCluster(cluster),
      { namespace: checkedNamespace(namespace) },
      undefined,
      DOCKER_MAX_RESPONSE_BYTES,
    );
    return parseResult(k8sPodListSchema, result);
  }

  /**
   * Requests a one-time confirmation token for `k8s.workload.restart`. The
   * params are exactly those of the action, so the executor's params digest
   * matches.
   */
  async requestKubernetesRestartConfirmation(
    actor: ExecutorActor,
    cluster: string,
    namespace: string,
    kind: string,
    name: string,
  ): Promise<DockerConfirmation> {
    const reply = await this.postJson('/confirmations', {
      user: actor.id,
      role: actor.role,
      action: 'k8s.workload.restart',
      target: checkedCluster(cluster),
      params: k8sWorkloadParams(namespace, kind, name),
    });
    return parseResult(dockerConfirmationSchema, reply);
  }

  async restartKubernetesWorkload(
    actor: ExecutorActor,
    cluster: string,
    namespace: string,
    kind: string,
    name: string,
    confirmationToken: string,
  ): Promise<KubernetesRestartResult> {
    if (!confirmationToken) throw new ExecutorActionError('invalid_params');
    const result = await this.runAction(
      actor,
      'k8s.workload.restart',
      checkedCluster(cluster),
      k8sWorkloadParams(namespace, kind, name),
      confirmationToken,
    );
    return parseResult(k8sRestartResultSchema, result);
  }

  /** Token request for `k8s.workload.scale`; the params include `replicas` as a number. */
  async requestKubernetesScaleConfirmation(
    actor: ExecutorActor,
    cluster: string,
    namespace: string,
    kind: string,
    name: string,
    replicas: number,
  ): Promise<DockerConfirmation> {
    const reply = await this.postJson('/confirmations', {
      user: actor.id,
      role: actor.role,
      action: 'k8s.workload.scale',
      target: checkedCluster(cluster),
      params: k8sWorkloadParams(namespace, kind, name, replicas),
    });
    return parseResult(dockerConfirmationSchema, reply);
  }

  async scaleKubernetesWorkload(
    actor: ExecutorActor,
    cluster: string,
    namespace: string,
    kind: string,
    name: string,
    replicas: number,
    confirmationToken: string,
  ): Promise<KubernetesScaleResult> {
    if (!confirmationToken) throw new ExecutorActionError('invalid_params');
    const result = await this.runAction(
      actor,
      'k8s.workload.scale',
      checkedCluster(cluster),
      k8sWorkloadParams(namespace, kind, name, replicas),
      confirmationToken,
    );
    return parseResult(k8sScaleResultSchema, result);
  }

  /** `wireguard.interface.list`; the target is the agent id, `iface` narrows the query. */
  async listWireGuardInterfaces(
    actor: ExecutorActor,
    agentId: string,
    iface?: string,
  ): Promise<WireGuardInterfaceList> {
    const result = await this.runAction(
      actor,
      'wireguard.interface.list',
      checkedAgentId(agentId),
      iface === undefined ? undefined : { interface: checkedInterface(iface) },
    );
    return parseResult(wireguardInterfaceListSchema, result);
  }

  /** `wireguard.peer.list`; public keys and counters only, never a private or preshared key. */
  async listWireGuardPeers(
    actor: ExecutorActor,
    agentId: string,
    iface: string,
  ): Promise<WireGuardPeerList> {
    const result = await this.runAction(
      actor,
      'wireguard.peer.list',
      checkedAgentId(agentId),
      { interface: checkedInterface(iface) },
      undefined,
      DOCKER_MAX_RESPONSE_BYTES,
    );
    return parseResult(wireguardPeerListSchema, result);
  }

  /**
   * `wireguard.peer.add`. The result holds the one-time private key and client
   * config: the client neither logs nor keeps it, and the returned object
   * redacts itself in `toString` and `util.inspect` (see {@link protectSecretResult}).
   */
  async addWireGuardPeer(
    actor: ExecutorActor,
    agentId: string,
    input: { interface: string; allowedIps: string; endpoint?: string },
  ): Promise<WireGuardPeerAdded> {
    const iface = checkedInterface(input.interface);
    const allowed = parseWireGuardAllowedIps(input.allowedIps);
    if (!allowed) throw new ExecutorActionError('invalid_params');
    if (input.endpoint !== undefined && !isWireGuardEndpoint(input.endpoint)) {
      throw new ExecutorActionError('invalid_params');
    }
    const result = await this.runAction(actor, 'wireguard.peer.add', checkedAgentId(agentId), {
      interface: iface,
      allowedIps: allowed.join(','),
      ...(input.endpoint !== undefined ? { endpoint: input.endpoint } : {}),
    });
    return protectSecretResult(parseResult(wireguardPeerAddedSchema, result));
  }

  /**
   * Token request for `wireguard.peer.remove`. The params come from the same
   * function as the action's, so the executor's params digest matches (ADR 0009).
   */
  async requestWireGuardPeerRemoveConfirmation(
    actor: ExecutorActor,
    agentId: string,
    iface: string,
    publicKey: string,
  ): Promise<DockerConfirmation> {
    const reply = await this.postJson('/confirmations', {
      user: actor.id,
      role: actor.role,
      action: 'wireguard.peer.remove',
      target: checkedAgentId(agentId),
      params: wireguardRemoveParams(iface, publicKey),
    });
    return parseResult(dockerConfirmationSchema, reply);
  }

  async removeWireGuardPeer(
    actor: ExecutorActor,
    agentId: string,
    iface: string,
    publicKey: string,
    confirmationToken: string,
  ): Promise<WireGuardPeerRemoved> {
    if (!confirmationToken) throw new ExecutorActionError('invalid_params');
    const result = await this.runAction(
      actor,
      'wireguard.peer.remove',
      checkedAgentId(agentId),
      wireguardRemoveParams(iface, publicKey),
      confirmationToken,
    );
    return parseResult(wireguardPeerRemovedSchema, result);
  }

  /** doco-cd read actions. The target is the endpoint name from the executor's dococd.json. */
  async getDococdHealth(actor: ExecutorActor, endpoint: string): Promise<DococdHealth> {
    return parseResult(
      dococdHealthSchema,
      await this.dococdRead(actor, 'dococd.api.health', endpoint),
    );
  }

  async listDococdRuns(
    actor: ExecutorActor,
    endpoint: string,
    query: Pick<DococdParams, 'limit' | 'status' | 'trigger'> = {},
  ): Promise<DococdRunList> {
    const result = await this.dococdRead(actor, 'dococd.run.list', endpoint, query);
    return parseResult(dococdRunListSchema, result);
  }

  async getDococdRun(actor: ExecutorActor, endpoint: string, id: string): Promise<DococdRun> {
    return parseResult(
      dococdRunSchema,
      await this.dococdRead(actor, 'dococd.run.get', endpoint, { id }),
    );
  }

  async listDococdProjects(
    actor: ExecutorActor,
    endpoint: string,
    context?: string,
  ): Promise<DococdProjectList> {
    const result = await this.dococdRead(actor, 'dococd.project.list', endpoint, { context });
    return parseResult(dococdProjectListSchema, result);
  }

  async getDococdProject(
    actor: ExecutorActor,
    endpoint: string,
    name: string,
    context?: string,
  ): Promise<DococdProjectDetail> {
    const result = await this.dococdRead(actor, 'dococd.project.get', endpoint, { name, context });
    return parseResult(dococdProjectDetailSchema, result);
  }

  async listDococdJobs(actor: ExecutorActor, endpoint: string): Promise<DococdJobList> {
    return parseResult(
      dococdJobListSchema,
      await this.dococdRead(actor, 'dococd.job.list', endpoint),
    );
  }

  async listDococdSyncWindows(
    actor: ExecutorActor,
    endpoint: string,
  ): Promise<DococdSyncWindowList> {
    const result = await this.dococdRead(actor, 'dococd.syncwindow.list', endpoint);
    return parseResult(dococdSyncWindowListSchema, result);
  }

  /** `dococd.project.start`: a write, but not destructive (no token). */
  async startDococdProject(
    actor: ExecutorActor,
    endpoint: string,
    params: Pick<DococdParams, 'name' | 'context' | 'timeout'>,
  ): Promise<DococdWriteResult> {
    return await this.dococdWrite(actor, 'dococd.project.start', endpoint, params);
  }

  /** `dococd.poll.trigger`: a write, but not destructive (no token). */
  async triggerDococdPoll(
    actor: ExecutorActor,
    endpoint: string,
    name: string,
  ): Promise<DococdWriteResult> {
    return await this.dococdWrite(actor, 'dococd.poll.trigger', endpoint, { name });
  }

  /**
   * Requests a one-time confirmation token for a destructive doco-cd action.
   * The params are exactly those of the action, so the executor's params digest
   * matches.
   */
  async requestDococdConfirmation(
    actor: ExecutorActor,
    action: DococdDestructiveAction,
    endpoint: string,
    params: DococdParams,
  ): Promise<DockerConfirmation> {
    const body = dococdActionParams(params);
    const reply = await this.postJson('/confirmations', {
      user: actor.id,
      role: actor.role,
      action,
      target: checkedDococdEndpoint(endpoint),
      ...(body ? { params: body } : {}),
    });
    return parseResult(dockerConfirmationSchema, reply);
  }

  /** Runs a destructive doco-cd action with the token the core fetched itself. */
  async runDococdDestructive(
    actor: ExecutorActor,
    action: DococdDestructiveAction,
    endpoint: string,
    params: DococdParams,
    confirmationToken: string,
  ): Promise<DococdWriteResult> {
    if (!confirmationToken) throw new ExecutorActionError('invalid_params');
    return await this.dococdWrite(actor, action, endpoint, params, confirmationToken);
  }

  private async dococdRead(
    actor: ExecutorActor,
    action: string,
    endpoint: string,
    params: DococdParams = {},
  ): Promise<unknown> {
    return await this.runAction(
      actor,
      action,
      checkedDococdEndpoint(endpoint),
      dococdActionParams(params),
    );
  }

  private async dococdWrite(
    actor: ExecutorActor,
    action: string,
    endpoint: string,
    params: DococdParams,
    confirmationToken?: string,
  ): Promise<DococdWriteResult> {
    const seconds = params.timeout ?? DOCOCD_DEFAULT_WRITE_TIMEOUT_SECONDS;
    const result = await this.runAction(
      actor,
      action,
      checkedDococdEndpoint(endpoint),
      dococdActionParams(params),
      confirmationToken,
      undefined,
      seconds * 1000 + DOCOCD_WRITE_RESERVE_MS,
    );
    return parseResult(dococdWriteResultSchema, result);
  }

  /** Lists entry metadata (never secrets). */
  async listCredentials(actor: ExecutorActor): Promise<CredentialMetadata[]> {
    const result = await this.runAction(actor, 'credentials.entry.list', 'all');
    return parseResult(listResultSchema, result).entries;
  }

  private async runAction(
    actor: ExecutorActor,
    action: string,
    target: string,
    params?: Record<string, string | number | boolean>,
    confirmationToken?: string,
    maxResponseBytes?: number,
    timeoutMs?: number,
  ): Promise<unknown> {
    const reply = await this.postJson(
      '/actions',
      {
        user: actor.id,
        role: actor.role,
        action,
        target,
        ...(params ? { params } : {}),
        ...(confirmationToken ? { confirmationToken } : {}),
      },
      maxResponseBytes,
      timeoutMs,
    );
    if (typeof reply !== 'object' || reply === null || !('result' in reply)) {
      throw new ExecutorActionError('upstream_error');
    }
    return reply.result;
  }

  /**
   * POST with a JSON body. Private on purpose: only the typed methods above use
   * it. Every failure becomes an `ExecutorActionError` with fixed text.
   */
  private postJson(
    path: string,
    body: unknown,
    maxResponseBytes = MAX_RESPONSE_BYTES,
    timeoutMs = REQUEST_TIMEOUT_MS,
  ): Promise<unknown> {
    const payload = Buffer.from(JSON.stringify(body), 'utf8');
    if (payload.length > MAX_REQUEST_BYTES) {
      return Promise.reject(new ExecutorActionError('invalid_params'));
    }
    return new Promise((resolve, reject) => {
      const req = request(
        new URL(path, this.origin),
        {
          method: 'POST',
          agent: this.agent,
          timeout: timeoutMs,
          headers: { 'Content-Type': 'application/json', 'Content-Length': payload.length },
        },
        (res) => {
          const chunks: Buffer[] = [];
          let size = 0;
          res.on('data', (chunk: Buffer) => {
            size += chunk.length;
            if (size > maxResponseBytes) {
              req.destroy(new ExecutorActionError('upstream_error'));
              return;
            }
            chunks.push(chunk);
          });
          res.on('end', () => {
            let parsed: unknown;
            try {
              parsed = JSON.parse(Buffer.concat(chunks).toString('utf8'));
            } catch {
              reject(new ExecutorActionError('upstream_error'));
              return;
            }
            if (res.statusCode === 200) {
              resolve(parsed);
              return;
            }
            const failure = errorSchema.safeParse(parsed);
            reject(new ExecutorActionError(failure.success ? failure.data.error.code : ''));
          });
          res.on('error', () => reject(new ExecutorActionError('upstream_unavailable')));
        },
      );
      req.on('timeout', () => req.destroy(new ExecutorActionError('upstream_timeout')));
      req.on('error', (error) =>
        reject(
          error instanceof ExecutorActionError
            ? error
            : new ExecutorActionError('upstream_unavailable'),
        ),
      );
      req.end(payload);
    });
  }

  /**
   * POST with a JSON body whose answer is an NDJSON stream. Private on
   * purpose, like `postJson`. Resolves with the response once the status is
   * 200; any other status or failure rejects with a fixed-text
   * `ExecutorActionError`. Only the connect/header phase has a timeout.
   */
  private postStream(
    path: string,
    body: unknown,
    signal: AbortSignal,
  ): Promise<{ req: ClientRequest; res: IncomingMessage }> {
    const payload = Buffer.from(JSON.stringify(body), 'utf8');
    if (payload.length > MAX_REQUEST_BYTES) {
      return Promise.reject(new ExecutorActionError('invalid_params'));
    }
    if (signal.aborted) return Promise.reject(new ExecutorActionError('upstream_unavailable'));
    return new Promise((resolve, reject) => {
      const req = request(
        new URL(path, this.origin),
        {
          method: 'POST',
          agent: this.agent,
          headers: { 'Content-Type': 'application/json', 'Content-Length': payload.length },
        },
        (res) => {
          clearTimeout(timer);
          if (res.statusCode === 200) {
            resolve({ req, res });
            return;
          }
          const chunks: Buffer[] = [];
          let size = 0;
          res.on('data', (chunk: Buffer) => {
            size += chunk.length;
            if (size > MAX_RESPONSE_BYTES) {
              req.destroy(new ExecutorActionError('upstream_error'));
              return;
            }
            chunks.push(chunk);
          });
          res.on('end', () => {
            let code = '';
            try {
              const failure = errorSchema.safeParse(
                JSON.parse(Buffer.concat(chunks).toString('utf8')),
              );
              if (failure.success) code = failure.data.error.code;
            } catch {
              // Fixed text for the unknown code below.
            }
            reject(new ExecutorActionError(code));
          });
          res.on('error', () => reject(new ExecutorActionError('upstream_unavailable')));
        },
      );
      const onAbort = () => req.destroy();
      const timer = setTimeout(
        () => req.destroy(new ExecutorActionError('upstream_timeout')),
        STREAM_CONNECT_TIMEOUT_MS,
      );
      signal.addEventListener('abort', onAbort, { once: true });
      req.on('close', () => {
        clearTimeout(timer);
        signal.removeEventListener('abort', onAbort);
      });
      req.on('error', (error) =>
        reject(
          error instanceof ExecutorActionError
            ? error
            : new ExecutorActionError('upstream_unavailable'),
        ),
      );
      req.end(payload);
    });
  }

  private getJson(path: string): Promise<unknown> {
    return new Promise((resolve, reject) => {
      const req = request(
        new URL(path, this.origin),
        { method: 'GET', agent: this.agent, timeout: REQUEST_TIMEOUT_MS },
        (res) => {
          const chunks: Buffer[] = [];
          let size = 0;
          res.on('data', (chunk: Buffer) => {
            size += chunk.length;
            if (size > MAX_RESPONSE_BYTES) {
              req.destroy(new ExecutorClientError('executor response too large'));
              return;
            }
            chunks.push(chunk);
          });
          res.on('end', () => {
            if (res.statusCode !== 200) {
              reject(new ExecutorClientError(`executor answered with HTTP ${res.statusCode}`));
              return;
            }
            try {
              resolve(JSON.parse(Buffer.concat(chunks).toString('utf8')));
            } catch {
              reject(new ExecutorClientError('executor sent invalid JSON'));
            }
          });
        },
      );
      req.on('timeout', () => req.destroy(new ExecutorClientError('executor request timed out')));
      req.on('error', (error) => reject(error));
      req.end();
    });
  }
}

/**
 * Reads NDJSON frames from `res`. Destroying the request in `finally` covers
 * every exit: end frame, error, abort and `return()` by the consumer.
 */
async function* readLogFrames(
  req: ClientRequest,
  res: IncomingMessage,
  signal: AbortSignal,
): AsyncGenerator<LogFrame, void> {
  let pending: Buffer = Buffer.alloc(0);
  try {
    // Iterating `res` pauses it while the consumer processes a frame.
    for await (const chunk of res as AsyncIterable<Buffer>) {
      pending = pending.length === 0 ? chunk : Buffer.concat([pending, chunk]);
      let newline: number;
      while ((newline = pending.indexOf(0x0a)) !== -1) {
        const line = pending.subarray(0, newline);
        pending = pending.subarray(newline + 1);
        if (line.length === 0) continue;
        const frame = parseFrame(line);
        yield frame;
        if (frame.type === 'end') return;
      }
      if (pending.length > MAX_STREAM_LINE_BYTES) throw new ExecutorActionError('upstream_error');
    }
    if (signal.aborted) return;
    // The stream closed without an `end` frame (or with an unterminated line).
    throw new ExecutorActionError('upstream_unavailable');
  } catch (error) {
    if (signal.aborted) return;
    throw error instanceof ExecutorActionError
      ? error
      : new ExecutorActionError('upstream_unavailable');
  } finally {
    req.destroy();
  }
}

/** Throws a fixed-text error for invalid lines and error frames; the line is never copied. */
function parseFrame(line: Buffer): LogFrame {
  let json: unknown;
  try {
    json = JSON.parse(line.toString('utf8'));
  } catch {
    throw new ExecutorActionError('upstream_error');
  }
  const parsed = logFrameSchema.safeParse(json);
  if (!parsed.success) throw new ExecutorActionError('upstream_error');
  const frame = parsed.data;
  if ('error' in frame) throw new ExecutorActionError('upstream_error');
  if ('end' in frame) return { type: 'end', reason: frame.end.reason };
  return {
    type: 'log',
    stream: frame.stream,
    ...(frame.ts ? { ts: frame.ts } : {}),
    line: frame.line,
  };
}

function parseResult<T extends z.ZodType>(schema: T, value: unknown): z.infer<T> {
  const parsed = schema.safeParse(value);
  if (!parsed.success) throw new ExecutorActionError('upstream_error');
  return parsed.data;
}

function readPem(variable: string, path: string): Buffer {
  try {
    return readFileSync(path);
  } catch (error) {
    const code = (error as NodeJS.ErrnoException).code ?? 'unknown error';
    throw new ExecutorClientError(
      `Cannot read ${path} (${variable}): ${code}. Create the executor PKI first: executor init -export-dir <dir>`,
    );
  }
}
