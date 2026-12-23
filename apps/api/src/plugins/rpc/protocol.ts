import { CURRENT_MANIFEST_VERSION } from '@orvo/plugin-sdk';
import { z } from 'zod';

/**
 * Core <-> plugin protocol version (ADR 0003). Bumped on incompatible changes.
 * Version 2 adds `plugin.invoke` (core -> plugin) and `core.executor.invoke`
 * (plugin -> core); the handshake rejects every other version.
 */
export const PROTOCOL_VERSION = 2;

/** Upper bound for one JSON-RPC message (one line), in bytes. */
export const MAX_MESSAGE_BYTES = 64 * 1024;

/** Manifest versions the core talks to: the current one and its predecessor (N and N-1). */
export const SUPPORTED_MANIFEST_VERSIONS: readonly number[] = [
  CURRENT_MANIFEST_VERSION,
  CURRENT_MANIFEST_VERSION - 1,
].filter((v) => v >= 1);

/**
 * The complete list of methods the core calls on a plugin. There is no method
 * that runs arbitrary commands or HTTP requests; anything else is answered
 * with `METHOD_NOT_FOUND`.
 */
export const CORE_METHODS = [
  'core.handshake',
  'core.health',
  'core.shutdown',
  'plugin.invoke',
] as const;
export type CoreMethod = (typeof CORE_METHODS)[number];

/**
 * The complete list of methods a plugin may call on the core. Only valid while
 * a user-triggered `plugin.invoke` of that plugin is in flight (see
 * executor-broker.ts); everything else is answered with `METHOD_NOT_FOUND`.
 */
export const PLUGIN_METHODS = ['core.executor.invoke'] as const;
export type PluginMethod = (typeof PLUGIN_METHODS)[number];

export function isPluginMethod(method: string): method is PluginMethod {
  return (PLUGIN_METHODS as readonly string[]).includes(method);
}

export const ERROR_CODES = {
  PARSE_ERROR: -32700,
  INVALID_REQUEST: -32600,
  METHOD_NOT_FOUND: -32601,
  INVALID_PARAMS: -32602,
  INTERNAL_ERROR: -32603,
} as const;

const idSchema = z.union([z.string().max(100), z.number().int()]);
export type RpcId = z.infer<typeof idSchema>;

export const requestSchema = z
  .object({
    jsonrpc: z.literal('2.0'),
    id: idSchema,
    method: z.string().min(1).max(100),
    params: z.unknown().optional(),
  })
  .strict();

export const notificationSchema = z
  .object({
    jsonrpc: z.literal('2.0'),
    method: z.string().min(1).max(100),
    params: z.unknown().optional(),
  })
  .strict();

export const successResponseSchema = z
  .object({ jsonrpc: z.literal('2.0'), id: idSchema, result: z.unknown() })
  .strict();

export const errorResponseSchema = z
  .object({
    jsonrpc: z.literal('2.0'),
    id: idSchema.nullable(),
    error: z
      .object({
        code: z.number().int(),
        message: z.string().max(1000),
        data: z.unknown().optional(),
      })
      .strict(),
  })
  .strict();

export type RpcRequest = z.infer<typeof requestSchema>;
export type RpcNotification = z.infer<typeof notificationSchema>;
export type RpcSuccess = z.infer<typeof successResponseSchema>;
export type RpcErrorResponse = z.infer<typeof errorResponseSchema>;

/** Any message a plugin may send. A response has `result` or `error`, a request has `method`. */
export type RpcMessage = RpcRequest | RpcNotification | RpcSuccess | RpcErrorResponse;

/** Validates one decoded JSON value; returns undefined if it is no valid JSON-RPC 2.0 message. */
export function parseMessage(value: unknown): RpcMessage | undefined {
  for (const schema of [
    successResponseSchema,
    errorResponseSchema,
    requestSchema,
    notificationSchema,
  ]) {
    const result = schema.safeParse(value);
    if (result.success) return result.data;
  }
  return undefined;
}

export function isCoreMethod(method: string): method is CoreMethod {
  return (CORE_METHODS as readonly string[]).includes(method);
}

/** `core.handshake` params the core sends. */
export const handshakeParamsSchema = z.object({
  protocolVersion: z.number().int(),
  manifestVersion: z.number().int(),
  pluginId: z.string(),
});

/** `core.handshake` result the plugin must answer with. */
export const handshakeResultSchema = z
  .object({
    protocolVersion: z.number().int(),
    manifestVersion: z.number().int(),
    pluginId: z.string().min(1).max(100),
  })
  .strict();
export type HandshakeResult = z.infer<typeof handshakeResultSchema>;

/** `core.health` result. */
export const healthResultSchema = z.object({ status: z.literal('ok') }).strict();

/** Upper bounds that keep one invoke message well below `MAX_MESSAGE_BYTES`. */
export const MAX_INVOKE_INPUT_BYTES = 16 * 1024;
export const MAX_INVOKE_RESULT_BYTES = 32 * 1024;

const invokeIdSchema = z
  .string()
  .min(1)
  .max(64)
  .regex(/^[A-Za-z0-9-]+$/);
const identifierPattern = /^[a-z][a-z0-9-]*(\.[a-z][a-z0-9-]*)*$/;
/**
 * Longest resource id. Kubernetes ids (`<cluster>:<namespace>/<kind>/<name>`)
 * can exceed the old limit of 100 characters; ids without `/` keep it.
 */
export const MAX_RESOURCE_ID_LENGTH = 300;

/**
 * Opaque, validated resource id (for Docker: `<host>:<container>`). `/` is
 * allowed only as a separator of Kubernetes ids: at most three segments, none
 * empty, none `.` or containing `..`. Ids without `/` are validated exactly as
 * before (including the limit of 100 characters).
 */
export const resourceIdSchema = z
  .string()
  .min(1)
  .max(MAX_RESOURCE_ID_LENGTH)
  .regex(/^[A-Za-z0-9][A-Za-z0-9._:/-]*$/, 'invalid resource id')
  .refine((id) => id.includes('/') || id.length <= 100, 'invalid resource id')
  .refine((id) => {
    if (!id.includes('/')) return true;
    const segments = id.split('/');
    return (
      segments.length <= 3 && segments.every((s) => s !== '' && s !== '.' && !s.includes('..'))
    );
  }, 'invalid resource id');

/** `plugin.invoke` params the core sends; `invokeId` is the correlation id of this call. */
export const invokeParamsSchema = z
  .object({
    invokeId: invokeIdSchema,
    action: z.string().min(1).max(64).regex(identifierPattern),
    resourceKind: z.string().min(1).max(64).regex(identifierPattern),
    resourceId: resourceIdSchema,
    input: z.record(z.string().max(64), z.unknown()),
  })
  .strict();
export type InvokeParams = z.infer<typeof invokeParamsSchema>;

/** `plugin.invoke` result: free-form data for the UI, size-limited. */
export const invokeResultSchema = z
  .object({ data: z.record(z.string().max(64), z.unknown()).optional() })
  .strict()
  .refine((value) => JSON.stringify(value).length <= MAX_INVOKE_RESULT_BYTES, 'result too large');
export type InvokeResult = z.infer<typeof invokeResultSchema>;

/** The fixed executor actions a plugin may ask for. No generic action, no arbitrary request. */
export const EXECUTOR_ACTIONS = [
  'docker.container.list',
  'docker.container.inspect',
  'docker.container.start',
  'docker.container.stop',
  'docker.container.restart',
  'unifi.site.list',
  'unifi.device.list',
  'unifi.client.list',
  'unifi.device.restart',
  'proxmox.cluster.status',
  'proxmox.node.list',
  'proxmox.guest.list',
  'proxmox.guest.status',
  'proxmox.guest.start',
  'proxmox.guest.shutdown',
  'proxmox.guest.reboot',
  'proxmox.guest.stop',
  // k8s.pod.logs is a stream action (ADR 0011/0016) and deliberately not listed.
  'k8s.cluster.list',
  'k8s.namespace.list',
  'k8s.workload.list',
  'k8s.pod.list',
  'k8s.workload.restart',
  'k8s.workload.scale',
] as const;
export type ExecutorAction = (typeof EXECUTOR_ACTIONS)[number];

const hostPattern = /^[A-Za-z0-9][A-Za-z0-9_.-]{0,63}$/;
const containerPattern = /^[A-Za-z0-9][A-Za-z0-9_.-]{0,127}$/;
/** UniFi site name; same pattern as the executor. */
export const sitePattern = /^[A-Za-z0-9][A-Za-z0-9_.-]{0,63}$/;
/** Six hex pairs separated by `:`; upper case is accepted and lower-cased once, here. */
export const macPattern = /^[0-9A-Fa-f]{2}(:[0-9A-Fa-f]{2}){5}$/;

/** Proxmox node name; same pattern as the executor (nodeNameRE). */
export const proxmoxNodePattern = /^[A-Za-z0-9][A-Za-z0-9-]{0,62}$/;
/** Proxmox vmid bounds; same as the executor. */
export const PROXMOX_MIN_VMID = 100;
export const PROXMOX_MAX_VMID = 999_999_999;

/** Kubernetes namespace (DNS-1123 label) and object name (DNS-1123 subdomain); same patterns as the executor. */
export const k8sNamespacePattern = /^[a-z0-9](?:[-a-z0-9]{0,61}[a-z0-9])?$/;
export const k8sNamePattern =
  /^[a-z0-9](?:[-a-z0-9]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[-a-z0-9]{0,61}[a-z0-9])?)*$/;
export const K8S_MAX_NAME_LENGTH = 253;
/** Cluster name; same pattern as the executor. */
export const k8sClusterPattern = /^[a-z0-9][a-z0-9_.-]{0,62}$/;
export const K8S_KINDS = ['deployment', 'statefulset', 'daemonset'] as const;
/**
 * Replica bounds of `k8s.workload.scale`, same as the executor. The broker
 * checks them (not the schema), so a violation is an audited permission_denied.
 */
export const K8S_MIN_REPLICAS = 0;
export const K8S_MAX_REPLICAS = 50;

const ARG_FIELDS = [
  'id',
  'all',
  'site',
  'mac',
  'node',
  'type',
  'vmid',
  'namespace',
  'kind',
  'name',
  'replicas',
] as const;
const ALLOWED_ARGS: Record<string, readonly (typeof ARG_FIELDS)[number][]> = {
  docker: ['id', 'all'],
  unifi: ['site', 'mac'],
  proxmox: ['node', 'type', 'vmid'],
  k8s: ['namespace', 'kind', 'name', 'replicas'],
};

/**
 * `core.executor.invoke` params. The plugin never names a user or a plugin:
 * the actor comes from the invoke context, the plugin from the connection.
 * Which `args` fields are allowed depends on the action family: Docker actions
 * take `id`/`all` only, UniFi actions `site`/`mac` only, Proxmox actions
 * `node`/`type`/`vmid` only, Kubernetes actions `namespace`/`kind`/`name`/`replicas` only.
 */
export const executorInvokeParamsSchema = z
  .object({
    invokeId: invokeIdSchema,
    action: z.enum(EXECUTOR_ACTIONS),
    host: z.string().regex(hostPattern),
    args: z
      .object({
        id: z.string().regex(containerPattern).optional(),
        all: z.boolean().optional(),
        site: z.string().regex(sitePattern).optional(),
        mac: z
          .string()
          .regex(macPattern)
          .transform((v) => v.toLowerCase())
          .optional(),
        node: z.string().regex(proxmoxNodePattern).optional(),
        type: z.enum(['qemu', 'lxc', 'all']).optional(),
        vmid: z.number().int().min(PROXMOX_MIN_VMID).max(PROXMOX_MAX_VMID).optional(),
        namespace: z.string().max(63).regex(k8sNamespacePattern).optional(),
        kind: z.enum(K8S_KINDS).optional(),
        name: z.string().max(K8S_MAX_NAME_LENGTH).regex(k8sNamePattern).optional(),
        replicas: z.number().int().optional(),
      })
      .strict()
      .default({}),
  })
  .strict()
  .superRefine((value, ctx) => {
    const allowed = ALLOWED_ARGS[value.action.slice(0, value.action.indexOf('.'))] ?? [];
    for (const field of ARG_FIELDS) {
      if (!allowed.includes(field) && value.args[field] !== undefined) {
        ctx.addIssue({ code: 'custom', path: ['args', field], message: 'not allowed here' });
      }
    }
    // `all` is only a filter value of proxmox.guest.list.
    if (value.args.type === 'all' && value.action !== 'proxmox.guest.list') {
      ctx.addIssue({ code: 'custom', path: ['args', 'type'], message: 'not allowed here' });
    }
  });
export type ExecutorInvokeParams = z.infer<typeof executorInvokeParamsSchema>;
