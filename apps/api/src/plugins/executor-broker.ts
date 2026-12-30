import { randomUUID } from 'node:crypto';
import { Inject, Injectable, Logger } from '@nestjs/common';
import { AuditService } from '../audit/audit.service.js';
import { CLOCK, type Clock } from '../auth/clock.js';
import {
  ExecutorActionError,
  ExecutorClient,
  type ExecutorActor,
  type ProxmoxDestructivePowerAction,
} from '../executor/executor.client.js';
import { PluginCatalogService } from './plugin-catalog.service.js';
import { PluginSupervisorService } from './plugin-supervisor.service.js';
import {
  ERROR_CODES,
  dococdContextPattern,
  dococdProjectPattern,
  type ExecutorInvokeParams,
  executorInvokeParamsSchema,
  hostPattern,
  isPluginMethod,
  isWireGuardEndpoint,
  isWireGuardInterface,
  isWireGuardKey,
  parseWireGuardAllowedIps,
  macPattern,
  K8S_KINDS,
  K8S_MAX_NAME_LENGTH,
  K8S_MAX_REPLICAS,
  K8S_MIN_REPLICAS,
  k8sClusterPattern,
  k8sNamePattern,
  k8sNamespacePattern,
  PROXMOX_MAX_VMID,
  PROXMOX_MIN_VMID,
  proxmoxNodePattern,
  READ_ONLY_EXECUTOR_ACTIONS,
} from './rpc/protocol.js';
import { RpcHandlerError } from './rpc/transport.js';

/** Most executor calls one user invoke may cause. */
export const MAX_EXECUTOR_CALLS_PER_INVOKE = 10;

/** Application error codes of `core.executor.invoke` (the message is a fixed token). */
export const BROKER_ERROR = {
  permission_denied: -32001,
  rate_limited: -32002,
  invoke_expired: -32003,
  executor_error: -32010,
} as const;

/** What the core knows about one running user invoke; the plugin only ever sees `invokeId`. */
export interface InvokeContext {
  pluginId: string;
  /** The user who triggered the invoke; never taken from the plugin. */
  actor: ExecutorActor;
  resourceKind: string;
  resourceId: string;
  /** The action is declared `destructive` in the manifest. */
  destructive: boolean;
  /** The user sent `confirm: true`. */
  confirmed: boolean;
  /** Absolute end of the invoke (ms since epoch); executor calls end with it. */
  deadline: number;
  /**
   * `read-only` is the context of `plugin.resources.list`: no resource, only
   * the actions in READ_ONLY_EXECUTOR_ACTIONS, never a write or a token.
   */
  mode?: 'read-only';
}

interface ActiveInvoke extends InvokeContext {
  calls: number;
}

/** Resource kind whose ids carry a Docker host. Other kinds get no executor access. */
export const DOCKER_CONTAINER_KIND = 'docker.container';

/** `<host>:<container>`; the host pattern has no colon, so the split is unambiguous. */
export function parseDockerResource(id: string): { host: string; container: string } | undefined {
  const at = id.indexOf(':');
  if (at <= 0 || at === id.length - 1) return undefined;
  return { host: id.slice(0, at), container: id.slice(at + 1) };
}

/** Resource kind of one UniFi device; ids carry endpoint, site and MAC. */
export const UNIFI_DEVICE_KIND = 'unifi.device';

/**
 * `<endpoint>:<site>:<mac>`; endpoint and site have no colon, so the split is
 * unambiguous. The MAC (six hex pairs) is lower-cased.
 */
export function parseUnifiResource(
  id: string,
): { endpoint: string; site: string; mac: string } | undefined {
  const first = id.indexOf(':');
  const second = first < 0 ? -1 : id.indexOf(':', first + 1);
  if (first <= 0 || second <= first + 1) return undefined;
  const mac = id.slice(second + 1);
  if (!macPattern.test(mac)) return undefined;
  return {
    endpoint: id.slice(0, first),
    site: id.slice(first + 1, second),
    mac: mac.toLowerCase(),
  };
}

/** Resource kind of one Proxmox VM or container; ids carry cluster, node, type and vmid. */
export const PROXMOX_GUEST_KIND = 'proxmox.guest';

/** Cluster name; same pattern as the executor. */
const proxmoxClusterPattern = /^[a-z0-9][a-z0-9_.-]{0,62}$/;

/**
 * `<cluster>:<node>:<type>:<vmid>`; cluster and node have no colon, so the
 * split is unambiguous. Anything that does not match the executor's patterns
 * is rejected, so the broker never forwards a value the executor would refuse.
 */
export function parseProxmoxResource(
  id: string,
): { cluster: string; node: string; type: 'qemu' | 'lxc'; vmid: number } | undefined {
  const parts = id.split(':');
  if (parts.length !== 4) return undefined;
  const [cluster, node, type, rawVmid] = parts as [string, string, string, string];
  if (!proxmoxClusterPattern.test(cluster) || !proxmoxNodePattern.test(node)) return undefined;
  if (type !== 'qemu' && type !== 'lxc') return undefined;
  if (!/^[1-9][0-9]{0,8}$/.test(rawVmid)) return undefined;
  const vmid = Number(rawVmid);
  if (vmid < PROXMOX_MIN_VMID || vmid > PROXMOX_MAX_VMID) return undefined;
  return { cluster, node, type, vmid };
}

/** Resource kinds of Kubernetes workloads and pods. */
export const KUBERNETES_WORKLOAD_KIND = 'kubernetes.workload';
export const KUBERNETES_POD_KIND = 'kubernetes.pod';

type WorkloadKind = (typeof K8S_KINDS)[number];

/**
 * Splits `<cluster>:<namespace>/<middle>/<name>` and validates every part with
 * the executor's patterns. The cluster has no colon, so the split is unambiguous.
 */
function parseKubernetesId(
  id: string,
): { cluster: string; namespace: string; middle: string; name: string } | undefined {
  const colon = id.indexOf(':');
  if (colon <= 0) return undefined;
  const cluster = id.slice(0, colon);
  const parts = id.slice(colon + 1).split('/');
  if (parts.length !== 3) return undefined;
  const [namespace, middle, name] = parts as [string, string, string];
  if (!k8sClusterPattern.test(cluster)) return undefined;
  if (namespace.length > 63 || !k8sNamespacePattern.test(namespace)) return undefined;
  if (name.length > K8S_MAX_NAME_LENGTH || !k8sNamePattern.test(name)) return undefined;
  return { cluster, namespace, middle, name };
}

/** `<cluster>:<namespace>/<kind>/<name>` with kind `deployment|statefulset|daemonset`. */
export function parseKubernetesWorkloadResource(
  id: string,
): { cluster: string; namespace: string; kind: WorkloadKind; name: string } | undefined {
  const parsed = parseKubernetesId(id);
  const kind = K8S_KINDS.find((k) => k === parsed?.middle);
  if (!parsed || !kind) return undefined;
  return { cluster: parsed.cluster, namespace: parsed.namespace, kind, name: parsed.name };
}

/** `<cluster>:<namespace>/pod/<name>`. */
export function parseKubernetesPodResource(
  id: string,
): { cluster: string; namespace: string; name: string } | undefined {
  const parsed = parseKubernetesId(id);
  if (!parsed || parsed.middle !== 'pod') return undefined;
  return { cluster: parsed.cluster, namespace: parsed.namespace, name: parsed.name };
}

/** Resource kinds of WireGuard: an interface (ids `<host>:<iface>`) and one of its peers. */
export const WIREGUARD_INTERFACE_KIND = 'wireguard.interface';
export const WIREGUARD_PEER_KIND = 'wireguard.peer';

/**
 * `<host>:<iface>`. Host is an agent id and has no colon, so the split is
 * unambiguous. The interface must match the API's (narrower than the agent's) pattern.
 */
export function parseWireGuardInterfaceResource(
  id: string,
): { host: string; interface: string } | undefined {
  const parts = id.split(':');
  if (parts.length !== 2) return undefined;
  const [host, iface] = parts as [string, string];
  if (!hostPattern.test(host) || !isWireGuardInterface(iface)) return undefined;
  return { host, interface: iface };
}

const base64UrlKeyPattern = /^[A-Za-z0-9_-]{43}$/;

/** Public key (standard base64, 44 characters) -> 43 characters base64url without padding. */
export function wireGuardKeyToResourceKey(key: string): string | undefined {
  if (!isWireGuardKey(key)) return undefined;
  return key.slice(0, 43).replace(/\+/g, '-').replace(/\//g, '_');
}

/** Inverse of {@link wireGuardKeyToResourceKey}; only keys of exactly 32 bytes are accepted. */
export function wireGuardKeyFromResourceKey(resourceKey: string): string | undefined {
  if (!base64UrlKeyPattern.test(resourceKey)) return undefined;
  const key = `${resourceKey.replace(/-/g, '+').replace(/_/g, '/')}=`;
  return isWireGuardKey(key) ? key : undefined;
}

/**
 * `<host>:<iface>:<key>` where the key is base64url without padding (the
 * standard alphabet has `/`, which ids use as a segment separator). The
 * returned `publicKey` is standard base64, as the executor expects it.
 */
export function parseWireGuardPeerResource(
  id: string,
): { host: string; interface: string; publicKey: string } | undefined {
  const at = id.lastIndexOf(':');
  if (at <= 0) return undefined;
  const base = parseWireGuardInterfaceResource(id.slice(0, at));
  const publicKey = wireGuardKeyFromResourceKey(id.slice(at + 1));
  if (!base || !publicKey) return undefined;
  return { ...base, publicKey };
}

/** Resource kind of one doco-cd Compose project; ids carry endpoint, Docker context and project. */
export const DOCOCD_PROJECT_KIND = 'dococd.project';

/**
 * `<endpoint>:<context>:<project>`; none of the three parts has a colon, so the
 * split is unambiguous. Anything that does not match the executor's patterns
 * is rejected, so the broker never forwards a value the executor would refuse.
 */
export function parseDococdProjectResource(
  id: string,
): { endpoint: string; context: string; project: string } | undefined {
  const parts = id.split(':');
  if (parts.length !== 3) return undefined;
  const [endpoint, context, project] = parts as [string, string, string];
  if (!hostPattern.test(endpoint) || !dococdContextPattern.test(context)) return undefined;
  if (!dococdProjectPattern.test(project)) return undefined;
  return { endpoint, context, project };
}

/** Argument shape of one doco-cd action: which fields must and which may be present. */
const DOCOCD_ARGS: Record<string, { required: readonly string[]; optional: readonly string[] }> = {
  'dococd.api.health': { required: [], optional: [] },
  'dococd.run.list': { required: [], optional: ['limit', 'status', 'trigger'] },
  'dococd.run.get': { required: ['id'], optional: [] },
  'dococd.project.list': { required: ['context'], optional: [] },
  'dococd.project.get': { required: ['name', 'context'], optional: [] },
  'dococd.job.list': { required: [], optional: [] },
  'dococd.syncwindow.list': { required: [], optional: [] },
  'dococd.project.start': { required: ['name', 'context'], optional: ['timeout'] },
  'dococd.project.stop': { required: ['name', 'context'], optional: ['timeout'] },
  'dococd.project.restart': { required: ['name', 'context'], optional: ['timeout'] },
  'dococd.project.recreate': { required: ['name', 'context'], optional: ['service', 'timeout'] },
  'dococd.poll.trigger': { required: ['name'], optional: [] },
  'dococd.job.run': {
    required: ['name', 'context', 'stack'],
    optional: ['wait', 'timeout'],
  },
};

/** doco-cd actions that need a confirmation token. */
const DOCOCD_DESTRUCTIVE_ACTIONS: ReadonlySet<string> = new Set([
  'dococd.project.stop',
  'dococd.project.restart',
  'dococd.project.recreate',
  'dococd.job.run',
]);

const WRITE_ACTIONS = new Set([
  'docker.container.start',
  'docker.container.stop',
  'docker.container.restart',
  'unifi.device.restart',
  'proxmox.guest.start',
  'proxmox.guest.shutdown',
  'proxmox.guest.reboot',
  'proxmox.guest.stop',
  'k8s.workload.restart',
  'k8s.workload.scale',
  'wireguard.peer.add',
  'wireguard.peer.remove',
  'dococd.project.start',
  'dococd.project.stop',
  'dococd.project.restart',
  'dococd.project.recreate',
  'dococd.poll.trigger',
  'dococd.job.run',
]);

function denied(message: keyof typeof BROKER_ERROR): RpcHandlerError {
  return new RpcHandlerError(BROKER_ERROR[message], message);
}

/**
 * Lets a plugin ask the core for fixed executor actions while a user invoke is
 * in flight (`core.executor.invoke`, ADR 0002/0009). The core, not the plugin,
 * decides everything that matters:
 *
 * - the call must carry the correlation id of a running invoke of THIS plugin;
 * - the plugin needs the approved permission `executor.invoke`;
 * - the action comes from a fixed allowlist (no generic request exists);
 * - writes may only target the invoked resource itself, reads only its host
 *   (UniFi: its endpoint and site; Proxmox: its cluster; Kubernetes: its cluster
 *   for namespace lists, its namespace for workload and pod lists);
 * - stop/restart (Proxmox: shutdown/reboot/stop; Kubernetes: restart/scale) only if the invoked action is `destructive` and the user sent
 *   `confirm: true`; the core fetches the confirmation token itself and it
 *   never reaches the plugin;
 * - WireGuard: reads only the resource's agent and interface; `peer.add` on a
 *   `wireguard.interface` resource, `peer.remove` only on the `wireguard.peer`
 *   itself (resource id `<agent>:<iface>:<base64url key>`) and only confirmed; the
 *   add result (private key, config) goes to the caller unchanged and is never
 *   audited, logged or kept;
 * - doco-cd: a `dococd.project` resource (`<endpoint>:<context>:<project>`) allows reads
 *   only in its endpoint (`project.list` only for its context, `project.get`
 *   only for the project itself) and project writes only on the project itself;
 *   stop/restart/recreate and `job.run` (own context and stack) only if
 *   confirmed, with the token fetched by the core like above;
 * - at most {@link MAX_EXECUTOR_CALLS_PER_INVOKE} calls, none after the deadline.
 *
 * The actor is always the user of the invoke. Denials and every write are
 * audited (`plugin.executor_invoke`) with field names only.
 */
@Injectable()
export class ExecutorBroker {
  private readonly logger = new Logger(ExecutorBroker.name);
  private readonly active = new Map<string, ActiveInvoke>();

  constructor(
    private readonly catalog: PluginCatalogService,
    private readonly executor: ExecutorClient,
    private readonly audit: AuditService,
    @Inject(CLOCK) private readonly clock: Clock,
    supervisor: PluginSupervisorService,
  ) {
    supervisor.setPluginRequestHandler((pluginId, method, params) =>
      this.handle(pluginId, method, params),
    );
  }

  /** Opens the context of one user invoke; `end` must be called when it is over. */
  begin(context: InvokeContext): { invokeId: string; end: () => void } {
    const invokeId = randomUUID();
    this.active.set(invokeId, { ...context, calls: 0 });
    return { invokeId, end: () => void this.active.delete(invokeId) };
  }

  async handle(pluginId: string, method: string, params: unknown): Promise<unknown> {
    if (!isPluginMethod(method)) throw new RpcHandlerError(ERROR_CODES.METHOD_NOT_FOUND);
    const parsed = executorInvokeParamsSchema.safeParse(params);
    if (!parsed.success) throw new RpcHandlerError(ERROR_CODES.INVALID_PARAMS, 'Invalid params');
    const call = parsed.data;

    const context = this.active.get(call.invokeId);
    if (!context || context.pluginId !== pluginId) {
      await this.deny(pluginId, undefined, call, 'no_invoke_context');
      throw denied('permission_denied');
    }
    if (this.clock.now().getTime() >= context.deadline) {
      await this.deny(pluginId, context, call, 'invoke_expired');
      throw denied('invoke_expired');
    }
    if (++context.calls > MAX_EXECUTOR_CALLS_PER_INVOKE) {
      await this.deny(pluginId, context, call, 'rate_limited');
      throw denied('rate_limited');
    }
    const reason = await this.refusal(pluginId, context, call);
    if (reason) {
      await this.deny(pluginId, context, call, reason);
      throw denied('permission_denied');
    }

    const write = WRITE_ACTIONS.has(call.action);
    let outcome: 'success' | 'failure' = 'success';
    let code: string | undefined;
    try {
      return await this.execute(context, call);
    } catch (error) {
      outcome = 'failure';
      code = error instanceof ExecutorActionError ? error.code : 'executor_unavailable';
      this.logger.warn(`Executor call of plugin ${pluginId} failed: ${code}`);
      throw new RpcHandlerError(BROKER_ERROR.executor_error, `executor_error:${code}`);
    } finally {
      if (write) {
        await this.record(pluginId, context, call, outcome, code ? { error: code } : {});
      }
    }
  }

  /** Returns why the call is not allowed, or undefined. */
  private async refusal(
    pluginId: string,
    context: InvokeContext,
    call: ExecutorInvokeParams,
  ): Promise<string | undefined> {
    try {
      const record = await this.catalog.get(pluginId);
      const approved = record.approvedPermissions ?? [];
      if (record.state !== 'enabled' || !approved.includes('executor.invoke')) {
        return 'permission_not_approved';
      }
    } catch {
      return 'permission_not_approved';
    }
    if (context.mode === 'read-only') {
      return READ_ONLY_EXECUTOR_ACTIONS.has(call.action) ? undefined : 'read_only_context';
    }
    if (
      context.resourceKind === WIREGUARD_INTERFACE_KIND ||
      context.resourceKind === WIREGUARD_PEER_KIND
    ) {
      return this.wireguardRefusal(context, call);
    }
    if (context.resourceKind === DOCOCD_PROJECT_KIND) return this.dococdRefusal(context, call);
    if (context.resourceKind === UNIFI_DEVICE_KIND) return this.unifiRefusal(context, call);
    if (context.resourceKind === PROXMOX_GUEST_KIND) return this.proxmoxRefusal(context, call);
    if (
      context.resourceKind === KUBERNETES_WORKLOAD_KIND ||
      context.resourceKind === KUBERNETES_POD_KIND
    ) {
      return this.kubernetesRefusal(context, call);
    }
    if (context.resourceKind !== DOCKER_CONTAINER_KIND) return 'resource_without_host';
    const resource = parseDockerResource(context.resourceId);
    if (!resource) return 'resource_without_host';
    if (!call.action.startsWith('docker.')) return 'out_of_scope';
    if (call.host !== resource.host) return 'out_of_scope';
    if (WRITE_ACTIONS.has(call.action)) {
      if (call.args.id !== resource.container) return 'out_of_scope';
      if (call.action !== 'docker.container.start' && !(context.destructive && context.confirmed)) {
        return 'confirmation_missing';
      }
    } else if (call.action === 'docker.container.inspect' && call.args.id === undefined) {
      return 'invalid_args';
    }
    return undefined;
  }

  /** Scope of a `unifi.device` resource: its endpoint, its site, its own device. */
  private unifiRefusal(context: InvokeContext, call: ExecutorInvokeParams): string | undefined {
    const resource = parseUnifiResource(context.resourceId);
    if (!resource) return 'resource_without_host';
    if (!call.action.startsWith('unifi.')) return 'out_of_scope';
    if (call.host !== resource.endpoint) return 'out_of_scope';
    const { site, mac } = call.args;
    switch (call.action) {
      case 'unifi.site.list':
        return site !== undefined || mac !== undefined ? 'invalid_args' : undefined;
      case 'unifi.device.list':
      case 'unifi.client.list':
        // A missing site is never "default": the executor would pick it silently.
        if (site === undefined || mac !== undefined) return 'invalid_args';
        return site === resource.site ? undefined : 'out_of_scope';
      case 'unifi.device.restart':
        if (site === undefined || mac === undefined) return 'invalid_args';
        if (site !== resource.site || mac !== resource.mac) return 'out_of_scope';
        return context.destructive && context.confirmed ? undefined : 'confirmation_missing';
      default:
        return 'out_of_scope';
    }
  }

  /** The parsed WireGuard resource of the invoke; the peer key is only set for `wireguard.peer`. */
  private wireguardResource(
    context: InvokeContext,
  ): { host: string; interface: string; publicKey?: string } | undefined {
    return context.resourceKind === WIREGUARD_PEER_KIND
      ? parseWireGuardPeerResource(context.resourceId)
      : parseWireGuardInterfaceResource(context.resourceId);
  }

  /**
   * Scope of a `wireguard.interface` or `wireguard.peer` resource: its agent
   * and its interface. `peer.add` targets the interface (the new peer does not
   * exist yet), `peer.remove` only the invoked peer itself.
   */
  private wireguardRefusal(context: InvokeContext, call: ExecutorInvokeParams): string | undefined {
    const resource = this.wireguardResource(context);
    if (!resource) return 'resource_without_host';
    if (!call.action.startsWith('wireguard.')) return 'out_of_scope';
    if (call.host !== resource.host) return 'out_of_scope';
    const { interface: iface, allowedIps, endpoint, publicKey } = call.args;
    switch (call.action) {
      case 'wireguard.interface.list':
        // A missing interface is not "all": execute() sends the resource's interface.
        if (allowedIps !== undefined || endpoint !== undefined || publicKey !== undefined) {
          return 'invalid_args';
        }
        return iface === undefined || iface === resource.interface ? undefined : 'out_of_scope';
      case 'wireguard.peer.list':
        if (iface === undefined) return 'invalid_args';
        if (allowedIps !== undefined || endpoint !== undefined || publicKey !== undefined) {
          return 'invalid_args';
        }
        return iface === resource.interface ? undefined : 'out_of_scope';
      case 'wireguard.peer.add':
        if (iface === undefined || allowedIps === undefined || publicKey !== undefined) {
          return 'invalid_args';
        }
        if (context.resourceKind !== WIREGUARD_INTERFACE_KIND) return 'out_of_scope';
        if (iface !== resource.interface) return 'out_of_scope';
        if (!parseWireGuardAllowedIps(allowedIps)) return 'invalid_args';
        if (endpoint !== undefined && !isWireGuardEndpoint(endpoint)) return 'invalid_args';
        return undefined;
      case 'wireguard.peer.remove':
        if (iface === undefined || publicKey === undefined) return 'invalid_args';
        if (allowedIps !== undefined || endpoint !== undefined) return 'invalid_args';
        if (context.resourceKind !== WIREGUARD_PEER_KIND) return 'out_of_scope';
        if (iface !== resource.interface || publicKey !== resource.publicKey) {
          return 'out_of_scope';
        }
        return context.destructive && context.confirmed ? undefined : 'confirmation_missing';
      default:
        return 'out_of_scope';
    }
  }

  /**
   * Scope of a `dococd.project` resource: reads only within its endpoint
   * (`project.list` only for its Docker context, `project.get` only for the
   * project itself), project writes only on the invoked project, `job.run` only
   * for its context and stack. `poll.trigger` names a repository, not a
   * project, so it is limited to the endpoint.
   */
  private dococdRefusal(context: InvokeContext, call: ExecutorInvokeParams): string | undefined {
    const resource = parseDococdProjectResource(context.resourceId);
    if (!resource) return 'resource_without_host';
    if (!call.action.startsWith('dococd.')) return 'out_of_scope';
    if (call.host !== resource.endpoint) return 'out_of_scope';
    const shape = DOCOCD_ARGS[call.action];
    if (!shape) return 'out_of_scope';
    const args = call.args as Record<string, unknown>;
    const present = Object.keys(args).filter((k) => args[k] !== undefined);
    if (
      shape.required.some((k) => !present.includes(k)) ||
      present.some((k) => !shape.required.includes(k) && !shape.optional.includes(k))
    ) {
      return 'invalid_args';
    }
    const { name, context: dockerContext, stack, wait, timeout } = call.args;
    switch (call.action) {
      case 'dococd.project.list':
        if (dockerContext !== resource.context) return 'out_of_scope';
        break;
      case 'dococd.project.get':
      case 'dococd.project.start':
      case 'dococd.project.stop':
      case 'dococd.project.restart':
      case 'dococd.project.recreate':
        if (name !== resource.project || dockerContext !== resource.context) return 'out_of_scope';
        break;
      case 'dococd.job.run':
        // timeout only has a meaning together with wait=true (the executor refuses it otherwise).
        if (timeout !== undefined && wait !== true) return 'invalid_args';
        if (dockerContext !== resource.context || stack !== resource.project) return 'out_of_scope';
        break;
      default:
        break;
    }
    if (DOCOCD_DESTRUCTIVE_ACTIONS.has(call.action)) {
      return context.destructive && context.confirmed ? undefined : 'confirmation_missing';
    }
    return undefined;
  }

  /** Scope of a `proxmox.guest` resource: its cluster, its own guest for writes. */
  private proxmoxRefusal(context: InvokeContext, call: ExecutorInvokeParams): string | undefined {
    const resource = parseProxmoxResource(context.resourceId);
    if (!resource) return 'resource_without_host';
    if (!call.action.startsWith('proxmox.')) return 'out_of_scope';
    if (call.host !== resource.cluster) return 'out_of_scope';
    const { node, type, vmid, id, all, site, mac } = call.args;
    if (id !== undefined || all !== undefined || site !== undefined || mac !== undefined) {
      return 'invalid_args';
    }
    switch (call.action) {
      case 'proxmox.cluster.status':
      case 'proxmox.node.list':
        return node !== undefined || type !== undefined || vmid !== undefined
          ? 'invalid_args'
          : undefined;
      case 'proxmox.guest.list':
        return vmid !== undefined ? 'invalid_args' : undefined;
      case 'proxmox.guest.status':
      case 'proxmox.guest.start':
      case 'proxmox.guest.shutdown':
      case 'proxmox.guest.reboot':
      case 'proxmox.guest.stop': {
        if (node === undefined || type === undefined || vmid === undefined) return 'invalid_args';
        if (node !== resource.node || type !== resource.type || vmid !== resource.vmid) {
          return 'out_of_scope';
        }
        if (call.action === 'proxmox.guest.status' || call.action === 'proxmox.guest.start') {
          return undefined;
        }
        return context.destructive && context.confirmed ? undefined : 'confirmation_missing';
      }
      default:
        return 'out_of_scope';
    }
  }

  /**
   * Scope of a `kubernetes.workload` or `kubernetes.pod` resource: its cluster
   * (cluster and namespace lists), its namespace (workload and pod lists) and,
   * for writes, only the invoked workload itself.
   */
  private kubernetesRefusal(
    context: InvokeContext,
    call: ExecutorInvokeParams,
  ): string | undefined {
    const resource =
      context.resourceKind === KUBERNETES_WORKLOAD_KIND
        ? parseKubernetesWorkloadResource(context.resourceId)
        : parseKubernetesPodResource(context.resourceId);
    if (!resource) return 'resource_without_host';
    // `k8s.pod.logs` is not in the allowlist at all (stream action, ADR 0011/0016).
    if (!call.action.startsWith('k8s.')) return 'out_of_scope';
    if (call.host !== resource.cluster) return 'out_of_scope';
    const { namespace, kind, name, replicas } = call.args;
    switch (call.action) {
      case 'k8s.cluster.list':
      case 'k8s.namespace.list':
        return namespace !== undefined ||
          kind !== undefined ||
          name !== undefined ||
          replicas !== undefined
          ? 'invalid_args'
          : undefined;
      case 'k8s.workload.list':
        // A missing namespace or kind is never guessed.
        if (namespace === undefined || kind === undefined) return 'invalid_args';
        if (name !== undefined || replicas !== undefined) return 'invalid_args';
        return namespace === resource.namespace ? undefined : 'out_of_scope';
      case 'k8s.pod.list':
        if (namespace === undefined) return 'invalid_args';
        if (kind !== undefined || name !== undefined || replicas !== undefined) {
          return 'invalid_args';
        }
        return namespace === resource.namespace ? undefined : 'out_of_scope';
      case 'k8s.workload.restart':
      case 'k8s.workload.scale': {
        // Writes only on the invoked workload; a pod resource has none.
        if (context.resourceKind !== KUBERNETES_WORKLOAD_KIND) return 'out_of_scope';
        const own = resource as { namespace: string; kind?: string; name: string };
        if (namespace === undefined || kind === undefined || name === undefined) {
          return 'invalid_args';
        }
        if (namespace !== own.namespace || kind !== own.kind || name !== own.name) {
          return 'out_of_scope';
        }
        if (call.action === 'k8s.workload.restart') {
          if (replicas !== undefined) return 'invalid_args';
        } else if (
          replicas === undefined ||
          replicas < K8S_MIN_REPLICAS ||
          replicas > K8S_MAX_REPLICAS ||
          kind === 'daemonset'
        ) {
          return 'invalid_args';
        }
        return context.destructive && context.confirmed ? undefined : 'confirmation_missing';
      }
      default:
        return 'out_of_scope';
    }
  }

  private async execute(context: InvokeContext, call: ExecutorInvokeParams): Promise<unknown> {
    const actor = context.actor;
    const id = call.args.id ?? '';
    const site = call.args.site ?? '';
    const mac = call.args.mac ?? '';
    const { node = '', type = '', vmid = 0 } = call.args;
    switch (call.action) {
      case 'docker.container.list':
        return await this.executor.listContainers(actor, call.host, call.args.all ?? false);
      case 'docker.container.inspect':
        return await this.executor.inspectContainer(actor, call.host, id);
      case 'docker.container.start':
        return await this.executor.startContainer(actor, call.host, id);
      case 'docker.container.stop': {
        // The token is fetched here and goes straight to the executor, never to the plugin.
        const { token } = await this.executor.requestConfirmation(actor, 'stop', call.host, id);
        return await this.executor.stopContainer(actor, call.host, id, token);
      }
      case 'docker.container.restart': {
        const { token } = await this.executor.requestConfirmation(actor, 'restart', call.host, id);
        return await this.executor.restartContainer(actor, call.host, id, token);
      }
      case 'unifi.site.list':
        return await this.executor.listUnifiSites(actor, call.host);
      case 'unifi.device.list':
        return await this.executor.listUnifiDevices(actor, call.host, site);
      case 'unifi.client.list':
        return await this.executor.listUnifiClients(actor, call.host, site);
      case 'unifi.device.restart': {
        // Same as Docker: the token goes straight to the executor, never to the plugin.
        const { token } = await this.executor.requestUnifiRestartConfirmation(
          actor,
          call.host,
          site,
          mac,
        );
        return await this.executor.restartUnifiDevice(actor, call.host, site, mac, token);
      }
      case 'proxmox.cluster.status':
        return await this.executor.getProxmoxClusterStatus(actor, call.host);
      case 'proxmox.node.list':
        return await this.executor.listProxmoxNodes(actor, call.host);
      case 'proxmox.guest.list':
        return await this.executor.listProxmoxGuests(actor, call.host, {
          ...(call.args.type !== undefined ? { type: call.args.type } : {}),
          ...(call.args.node !== undefined ? { node: call.args.node } : {}),
        });
      case 'proxmox.guest.status':
        return await this.executor.getProxmoxGuestStatus(actor, call.host, node, type, vmid);
      case 'proxmox.guest.start':
        return await this.executor.startProxmoxGuest(actor, call.host, node, type, vmid);
      case 'k8s.cluster.list':
        return await this.executor.listKubernetesClusters(actor);
      case 'k8s.namespace.list':
        return await this.executor.listKubernetesNamespaces(actor, call.host);
      case 'k8s.workload.list':
        return await this.executor.listKubernetesWorkloads(
          actor,
          call.host,
          call.args.namespace ?? '',
          call.args.kind ?? '',
        );
      case 'k8s.pod.list':
        return await this.executor.listKubernetesPods(actor, call.host, call.args.namespace ?? '');
      case 'k8s.workload.restart': {
        // The token goes straight to the executor, never to the plugin.
        const { namespace = '', kind = '', name = '' } = call.args;
        const { token } = await this.executor.requestKubernetesRestartConfirmation(
          actor,
          call.host,
          namespace,
          kind,
          name,
        );
        return await this.executor.restartKubernetesWorkload(
          actor,
          call.host,
          namespace,
          kind,
          name,
          token,
        );
      }
      case 'k8s.workload.scale': {
        const { namespace = '', kind = '', name = '', replicas = -1 } = call.args;
        const { token } = await this.executor.requestKubernetesScaleConfirmation(
          actor,
          call.host,
          namespace,
          kind,
          name,
          replicas,
        );
        return await this.executor.scaleKubernetesWorkload(
          actor,
          call.host,
          namespace,
          kind,
          name,
          replicas,
          token,
        );
      }
      case 'wireguard.interface.list':
        // Always sent with an interface, so the executor never answers for all of them.
        return await this.executor.listWireGuardInterfaces(
          actor,
          call.host,
          call.args.interface ?? this.wireguardResource(context)?.interface,
        );
      case 'wireguard.peer.list':
        return await this.executor.listWireGuardPeers(actor, call.host, call.args.interface ?? '');
      case 'wireguard.peer.add':
        // The result (private key, config) goes to the caller unchanged and nowhere else.
        return await this.executor.addWireGuardPeer(actor, call.host, {
          interface: call.args.interface ?? '',
          allowedIps: call.args.allowedIps ?? '',
          ...(call.args.endpoint !== undefined ? { endpoint: call.args.endpoint } : {}),
        });
      case 'wireguard.peer.remove': {
        // The token goes straight to the executor, never to the plugin.
        const iface = call.args.interface ?? '';
        const key = call.args.publicKey ?? '';
        const { token } = await this.executor.requestWireGuardPeerRemoveConfirmation(
          actor,
          call.host,
          iface,
          key,
        );
        return await this.executor.removeWireGuardPeer(actor, call.host, iface, key, token);
      }
      case 'dococd.api.health':
        return await this.executor.getDococdHealth(actor, call.host);
      case 'dococd.run.list': {
        const { limit, status, trigger } = call.args;
        return await this.executor.listDococdRuns(actor, call.host, { limit, status, trigger });
      }
      case 'dococd.run.get':
        return await this.executor.getDococdRun(actor, call.host, id);
      case 'dococd.project.list':
        return await this.executor.listDococdProjects(actor, call.host, call.args.context);
      case 'dococd.project.get':
        return await this.executor.getDococdProject(
          actor,
          call.host,
          call.args.name ?? '',
          call.args.context,
        );
      case 'dococd.job.list':
        return await this.executor.listDococdJobs(actor, call.host);
      case 'dococd.syncwindow.list':
        return await this.executor.listDococdSyncWindows(actor, call.host);
      case 'dococd.project.start': {
        const { name, context: dockerContext, timeout } = call.args;
        return await this.executor.startDococdProject(actor, call.host, {
          name,
          context: dockerContext,
          timeout,
        });
      }
      case 'dococd.poll.trigger':
        return await this.executor.triggerDococdPoll(actor, call.host, call.args.name ?? '');
      case 'dococd.project.stop':
      case 'dococd.project.restart':
      case 'dococd.project.recreate':
      case 'dococd.job.run': {
        // The token is fetched here and goes straight to the executor, never to the plugin.
        // Token request and action get the same params (the executor hashes them).
        const { name, context: dockerContext, service, stack, wait, timeout } = call.args;
        const params =
          call.action === 'dococd.job.run'
            ? { name, context: dockerContext, stack, wait, timeout }
            : call.action === 'dococd.project.recreate'
              ? { name, context: dockerContext, service, timeout }
              : { name, context: dockerContext, timeout };
        const { token } = await this.executor.requestDococdConfirmation(
          actor,
          call.action,
          call.host,
          params,
        );
        return await this.executor.runDococdDestructive(
          actor,
          call.action,
          call.host,
          params,
          token,
        );
      }
      case 'proxmox.guest.shutdown':
      case 'proxmox.guest.reboot':
      case 'proxmox.guest.stop': {
        // The token is fetched here and goes straight to the executor, never to the plugin.
        const verb = call.action.slice('proxmox.guest.'.length) as ProxmoxDestructivePowerAction;
        const { token } = await this.executor.requestProxmoxPowerConfirmation(
          actor,
          call.host,
          verb,
          node,
          type,
          vmid,
        );
        switch (verb) {
          case 'shutdown':
            return await this.executor.shutdownProxmoxGuest(
              actor,
              call.host,
              node,
              type,
              vmid,
              token,
            );
          case 'reboot':
            return await this.executor.rebootProxmoxGuest(
              actor,
              call.host,
              node,
              type,
              vmid,
              token,
            );
          case 'stop':
            return await this.executor.stopProxmoxGuest(actor, call.host, node, type, vmid, token);
        }
      }
    }
  }

  private deny(
    pluginId: string,
    context: InvokeContext | undefined,
    call: ExecutorInvokeParams,
    reason: string,
  ): Promise<void> {
    return this.record(pluginId, context, call, 'failure', { reason, denied: true });
  }

  /** Audit write that never fails the call (fail open, like the supervisor). Field names only. */
  private async record(
    pluginId: string,
    context: InvokeContext | undefined,
    call: ExecutorInvokeParams,
    result: 'success' | 'failure',
    extra: Record<string, unknown>,
  ): Promise<void> {
    try {
      await this.audit.record({
        actor: context?.actor.id ?? null,
        action: 'plugin.executor_invoke',
        target: { type: 'plugin', id: pluginId },
        result,
        details: {
          executorAction: call.action,
          host: call.host,
          ...(call.args.id !== undefined && !call.action.startsWith('dococd.')
            ? { containerId: call.args.id }
            : {}),
          ...(call.args.site !== undefined ? { site: call.args.site } : {}),
          ...(call.args.mac !== undefined ? { mac: call.args.mac } : {}),
          ...(call.action.startsWith('proxmox.')
            ? {
                cluster: call.host,
                ...(call.args.node !== undefined ? { node: call.args.node } : {}),
                ...(call.args.type !== undefined ? { type: call.args.type } : {}),
                ...(call.args.vmid !== undefined ? { vmid: call.args.vmid } : {}),
              }
            : {}),
          ...(call.action.startsWith('k8s.')
            ? {
                cluster: call.host,
                ...(call.args.namespace !== undefined ? { namespace: call.args.namespace } : {}),
                ...(call.args.kind !== undefined ? { kind: call.args.kind } : {}),
                ...(call.args.name !== undefined ? { name: call.args.name } : {}),
                ...(call.args.replicas !== undefined ? { replicas: call.args.replicas } : {}),
              }
            : {}),
          ...(call.action.startsWith('wireguard.')
            ? {
                ...(call.args.interface !== undefined ? { interface: call.args.interface } : {}),
                ...(call.args.publicKey !== undefined ? { publicKey: call.args.publicKey } : {}),
                ...(call.args.allowedIps !== undefined ? { allowedIps: call.args.allowedIps } : {}),
              }
            : {}),
          ...(call.action.startsWith('dococd.')
            ? {
                endpoint: call.host,
                ...(call.args.id !== undefined ? { runId: call.args.id } : {}),
                ...(call.args.name !== undefined ? { name: call.args.name } : {}),
                ...(call.args.context !== undefined ? { context: call.args.context } : {}),
                ...(call.args.service !== undefined ? { service: call.args.service } : {}),
                ...(call.args.stack !== undefined ? { stack: call.args.stack } : {}),
              }
            : {}),
          ...(context
            ? { resourceKind: context.resourceKind, resourceId: context.resourceId }
            : {}),
          ...extra,
        },
      });
    } catch (error) {
      this.logger.error(
        `AUDIT WRITE FAILED action=plugin.executor_invoke error=${error instanceof Error ? error.name : '?'}`,
      );
    }
  }
}
