import { CURRENT_MANIFEST_VERSION } from '@orvo/plugin-sdk';
import { isIPv4, isIPv6 } from 'node:net';
import { z } from 'zod';

/**
 * Core <-> plugin protocol version (ADR 0003). Bumped on incompatible changes.
 * Version 2 adds `plugin.invoke` (core -> plugin) and `core.executor.invoke`
 * (plugin -> core); version 3 adds `plugin.resources.list` (core -> plugin).
 * The handshake rejects every other version.
 */
export const PROTOCOL_VERSION = 3;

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
  'plugin.resources.list',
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

/** Upper bound of one `plugin.resources.list` result (serialised). */
export const MAX_RESOURCE_LIST_BYTES = 32 * 1024;
/** Longest scalar string value of a listed field; longer values are rejected. */
export const MAX_RESOURCE_FIELD_LENGTH = 500;
/** Most items one list may contain. */
export const MAX_RESOURCE_LIST_ITEMS = 500;

/**
 * Filter of a resource list: a closed set of keys with bounded values. The
 * plugin decides what a key means; the core never forwards anything else.
 */
export const resourceFilterSchema = z
  .object({
    host: z
      .string()
      .regex(/^[A-Za-z0-9][A-Za-z0-9_.-]{0,63}$/)
      .optional(),
    all: z.boolean().optional(),
  })
  .strict();
export type ResourceFilter = z.infer<typeof resourceFilterSchema>;

/** `plugin.resources.list` params the core sends; `invokeId` correlates executor calls. */
export const listParamsSchema = z
  .object({
    invokeId: invokeIdSchema,
    kind: z.string().min(1).max(64).regex(identifierPattern),
    filter: resourceFilterSchema.optional(),
  })
  .strict();
export type ListParams = z.infer<typeof listParamsSchema>;

/**
 * `plugin.resources.list` result shape: items with an `id` and free-named
 * scalar fields, at most {@link MAX_RESOURCE_LIST_BYTES}. The core narrows the
 * fields to the manifest's table columns afterwards (resource-list.service.ts).
 */
export const listResultSchema = z
  .object({
    items: z
      .array(
        z
          .object({ id: resourceIdSchema })
          .catchall(z.union([z.string(), z.number(), z.boolean(), z.null()])),
      )
      .max(MAX_RESOURCE_LIST_ITEMS),
  })
  .strict()
  .refine((value) => JSON.stringify(value).length <= MAX_RESOURCE_LIST_BYTES, 'result too large');
export type ListResult = z.infer<typeof listResultSchema>;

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
  'wireguard.interface.list',
  'wireguard.peer.list',
  'wireguard.peer.add',
  'wireguard.peer.remove',
  // doco-cd (ADR 0002/0009). No project delete, no storage compaction, no Swarm
  // stack actions, no MCP, no profiling: they are deliberately not listed.
  'dococd.api.health',
  'dococd.run.list',
  'dococd.run.get',
  'dococd.project.list',
  'dococd.project.get',
  'dococd.job.list',
  'dococd.syncwindow.list',
  'dococd.project.start',
  'dococd.project.stop',
  'dococd.project.restart',
  'dococd.project.recreate',
  'dococd.poll.trigger',
  'dococd.job.run',
] as const;
export type ExecutorAction = (typeof EXECUTOR_ACTIONS)[number];

/**
 * Actions that never change anything: the only ones `core.executor.invoke`
 * accepts inside a read-only context (`plugin.resources.list`). An explicit
 * list, not a name pattern: a new action is refused there until added here.
 */
export const READ_ONLY_EXECUTOR_ACTIONS: ReadonlySet<ExecutorAction> = new Set<ExecutorAction>([
  'docker.container.list',
  'unifi.site.list',
  'unifi.device.list',
  'unifi.client.list',
  'proxmox.cluster.status',
  'proxmox.node.list',
  'proxmox.guest.list',
  'k8s.cluster.list',
  'k8s.namespace.list',
  'k8s.workload.list',
  'k8s.pod.list',
  'wireguard.interface.list',
  'wireguard.peer.list',
  'dococd.api.health',
  'dococd.run.list',
  'dococd.run.get',
  'dococd.project.list',
  'dococd.project.get',
  'dococd.job.list',
  'dococd.syncwindow.list',
]);

export const hostPattern = /^[A-Za-z0-9][A-Za-z0-9_.-]{0,63}$/;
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

/**
 * WireGuard interface name. Narrower than the agent's pattern on purpose: `=`
 * and `+` cannot appear in resource ids. `.`, `..`, `all` and `interfaces` are
 * rejected like the executor does.
 */
export const wireguardInterfacePattern = /^[A-Za-z0-9_.][A-Za-z0-9_.-]{0,14}$/;
const WIREGUARD_RESERVED_INTERFACES = new Set(['.', '..', 'all', 'interfaces']);
export function isWireGuardInterface(name: string): boolean {
  return wireguardInterfacePattern.test(name) && !WIREGUARD_RESERVED_INTERFACES.has(name);
}

/** Standard base64 of a 32 byte key (44 characters, one `=`). */
export const wireguardPublicKeyPattern = /^[A-Za-z0-9+/]{43}=$/;
/** Strict check: pattern, 32 bytes after decoding and no non-canonical trailing bits. */
export function isWireGuardKey(key: string): boolean {
  if (!wireguardPublicKeyPattern.test(key)) return false;
  const raw = Buffer.from(key, 'base64');
  return raw.length === 32 && raw.toString('base64') === key;
}

/** Coarse shape of the allowed-ips list; exact checks are {@link parseWireGuardAllowedIps}. */
const wireguardAllowedIpsPattern = /^[0-9A-Fa-f:.]+\/[0-9]{1,3}(,[0-9A-Fa-f:.]+\/[0-9]{1,3}){0,7}$/;
/** Coarse shape of an endpoint; exact checks are {@link isWireGuardEndpoint}. */
const wireguardEndpointPattern = /^[A-Za-z0-9.:[\]-]{3,261}$/;
export const WIREGUARD_MAX_ALLOWED_IPS = 8;

function ipv4ToBigInt(addr: string): bigint | undefined {
  const parts = addr.split('.');
  if (parts.length !== 4) return undefined;
  let value = 0n;
  for (const part of parts) {
    if (!/^(0|[1-9][0-9]{0,2})$/.test(part) || Number(part) > 255) return undefined;
    value = (value << 8n) | BigInt(part);
  }
  return value;
}

function ipv6ToBigInt(addr: string): { value: bigint; canonical: string } | undefined {
  // IPv4-mapped notation is refused: the executor would print it differently.
  if (!isIPv6(addr) || addr.includes('.') || addr.includes('%')) return undefined;
  let canonical: string;
  try {
    canonical = new URL(`http://[${addr}]/`).hostname.slice(1, -1);
  } catch {
    return undefined;
  }
  const compressed = canonical.includes('::');
  const [head = '', tail = ''] = canonical.split('::');
  const split = (part: string) => (part === '' ? [] : part.split(':'));
  const headGroups = split(head);
  const tailGroups = compressed ? split(tail) : [];
  const fill = compressed ? 8 - headGroups.length - tailGroups.length : 0;
  const groups = [...headGroups, ...Array<string>(fill).fill('0'), ...tailGroups];
  if (groups.length !== 8) return undefined;
  let value = 0n;
  for (const g of groups) value = (value << 16n) | BigInt(`0x${g}`);
  return { value, canonical };
}

/**
 * Parses the comma separated allowed-ips list like the executor
 * (`parsePeerAllowedIPs`): 1..8 canonical prefixes (host bits zero, written the
 * way Go prints them), no default route, no duplicates. Returns the list or
 * undefined.
 */
export function parseWireGuardAllowedIps(value: string): string[] | undefined {
  if (!wireguardAllowedIpsPattern.test(value)) return undefined;
  const parts = value.split(',');
  if (parts.length > WIREGUARD_MAX_ALLOWED_IPS) return undefined;
  const seen = new Set<string>();
  for (const cidr of parts) {
    const slash = cidr.indexOf('/');
    const addr = cidr.slice(0, slash);
    const rawBits = cidr.slice(slash + 1);
    if (!/^(0|[1-9][0-9]{0,2})$/.test(rawBits)) return undefined;
    const bits = Number(rawBits);
    let width: number;
    let numeric: bigint | undefined;
    let text: string | undefined;
    if (addr.includes(':')) {
      width = 128;
      const v6 = ipv6ToBigInt(addr);
      numeric = v6?.value;
      text = v6?.canonical;
    } else {
      width = 32;
      numeric = ipv4ToBigInt(addr);
      text = addr;
    }
    if (numeric === undefined || text !== addr) return undefined;
    if (bits < 1 || bits > width) return undefined;
    if ((numeric & ((1n << BigInt(width - bits)) - 1n)) !== 0n) return undefined;
    if (seen.has(cidr)) return undefined;
    seen.add(cidr);
  }
  return parts;
}

const hostnameRe = /^[A-Za-z0-9]([A-Za-z0-9.-]{0,251}[A-Za-z0-9])?$/;
/** `host:port`; IPv6 in brackets, DNS names allowed, port 1-65535 without leading zeros. */
export function isWireGuardEndpoint(value: string): boolean {
  if (!wireguardEndpointPattern.test(value)) return false;
  const bracket = /^\[([0-9A-Fa-f:.]+)\]:([0-9]{1,5})$/.exec(value);
  const plain = /^([^:[\]]+):([0-9]{1,5})$/.exec(value);
  const match = bracket ?? plain;
  if (!match) return false;
  const [, host = '', port = ''] = match;
  if (!/^[1-9][0-9]*$/.test(port) || Number(port) > 65535) return false;
  if (bracket) return isIPv6(host);
  if (isIPv4(host)) return true;
  return hostnameRe.test(host) && !host.includes('..');
}

/** doco-cd patterns and bounds; same as the executor (internal/dococd). */
export const dococdContextPattern = /^[A-Za-z0-9][A-Za-z0-9_.-]{0,62}$/;
export const dococdProjectPattern = /^[a-z0-9][a-z0-9_.-]{0,99}$/;
export const dococdServicePattern = /^[A-Za-z0-9][A-Za-z0-9_.-]{0,62}$/;
export const dococdJobPattern = /^[A-Za-z0-9][A-Za-z0-9_.-]{0,99}$/;
export const dococdRepositoryPattern = /^[A-Za-z0-9][A-Za-z0-9_./-]{0,199}$/;
export const dococdRunIdPattern = /^[A-Za-z0-9][A-Za-z0-9_-]{0,63}$/;
export const DOCOCD_MAX_RUN_LIMIT = 200;
export const DOCOCD_MAX_TIMEOUT_SECONDS = 120;
export const DOCOCD_RUN_STATUSES = [
  'accepted',
  'running',
  'succeeded',
  'failed',
  'skipped',
] as const;
export const DOCOCD_RUN_TRIGGERS = [
  'webhook',
  'poll',
  'scheduled_job',
  'mirror_compaction',
] as const;

/** Pattern of `args.name` per doco-cd action (it names a project, a job or a repository). */
function dococdNamePattern(action: string): RegExp {
  if (action === 'dococd.job.run') return dococdJobPattern;
  if (action === 'dococd.poll.trigger') return dococdRepositoryPattern;
  return dococdProjectPattern;
}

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
  'interface',
  'allowedIps',
  'endpoint',
  'publicKey',
  'context',
  'service',
  'stack',
  'wait',
  'timeout',
  'limit',
  'status',
  'trigger',
] as const;
const ALLOWED_ARGS: Record<string, readonly (typeof ARG_FIELDS)[number][]> = {
  docker: ['id', 'all'],
  unifi: ['site', 'mac'],
  proxmox: ['node', 'type', 'vmid'],
  k8s: ['namespace', 'kind', 'name', 'replicas'],
  wireguard: ['interface', 'allowedIps', 'endpoint', 'publicKey'],
  dococd: [
    'id',
    'name',
    'context',
    'service',
    'stack',
    'wait',
    'timeout',
    'limit',
    'status',
    'trigger',
  ],
};

/**
 * `core.executor.invoke` params. The plugin never names a user or a plugin:
 * the actor comes from the invoke context, the plugin from the connection.
 * Which `args` fields are allowed depends on the action family: Docker actions
 * take `id`/`all` only, UniFi actions `site`/`mac` only, Proxmox actions
 * `node`/`type`/`vmid` only, Kubernetes actions `namespace`/`kind`/`name`/`replicas` only,
 * WireGuard actions `interface`/`allowedIps`/`endpoint`/`publicKey` only,
 * doco-cd actions `id`/`name`/`context`/`service`/`stack`/`wait`/`timeout`/
 * `limit`/`status`/`trigger` only. `id` and `name` are shared by several
 * families, so their patterns are checked per family (doco-cd: per action) in
 * the refinement below.
 */
export const executorInvokeParamsSchema = z
  .object({
    invokeId: invokeIdSchema,
    action: z.enum(EXECUTOR_ACTIONS),
    host: z.string().regex(hostPattern),
    args: z
      .object({
        id: z.string().max(200).optional(),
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
        name: z.string().max(K8S_MAX_NAME_LENGTH).optional(),
        replicas: z.number().int().optional(),
        interface: z
          .string()
          .regex(wireguardInterfacePattern)
          .refine(isWireGuardInterface)
          .optional(),
        allowedIps: z.string().max(400).regex(wireguardAllowedIpsPattern).optional(),
        endpoint: z.string().regex(wireguardEndpointPattern).optional(),
        publicKey: z.string().refine(isWireGuardKey).optional(),
        context: z.string().regex(dococdContextPattern).optional(),
        service: z.string().regex(dococdServicePattern).optional(),
        stack: z.string().regex(dococdProjectPattern).optional(),
        wait: z.boolean().optional(),
        timeout: z.number().int().min(1).max(DOCOCD_MAX_TIMEOUT_SECONDS).optional(),
        limit: z.number().int().min(1).max(DOCOCD_MAX_RUN_LIMIT).optional(),
        status: z.enum(DOCOCD_RUN_STATUSES).optional(),
        trigger: z.enum(DOCOCD_RUN_TRIGGERS).optional(),
      })
      .strict()
      .default({}),
  })
  .strict()
  .superRefine((value, ctx) => {
    const family = value.action.slice(0, value.action.indexOf('.'));
    const allowed = ALLOWED_ARGS[family] ?? [];
    const { id, name } = value.args;
    const invalid = (field: string) =>
      ctx.addIssue({ code: 'custom', path: ['args', field], message: 'invalid value' });
    if (
      id !== undefined &&
      !(family === 'dococd' ? dococdRunIdPattern : containerPattern).test(id)
    ) {
      invalid('id');
    }
    if (name !== undefined) {
      const pattern = family === 'dococd' ? dococdNamePattern(value.action) : k8sNamePattern;
      if (!pattern.test(name)) invalid('name');
    }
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
