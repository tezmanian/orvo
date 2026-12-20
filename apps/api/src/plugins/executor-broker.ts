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
  type ExecutorInvokeParams,
  executorInvokeParamsSchema,
  isPluginMethod,
  macPattern,
  PROXMOX_MAX_VMID,
  PROXMOX_MIN_VMID,
  proxmoxNodePattern,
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

const WRITE_ACTIONS = new Set([
  'docker.container.start',
  'docker.container.stop',
  'docker.container.restart',
  'unifi.device.restart',
  'proxmox.guest.start',
  'proxmox.guest.shutdown',
  'proxmox.guest.reboot',
  'proxmox.guest.stop',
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
 *   (UniFi: its endpoint and site; Proxmox: its cluster);
 * - stop/restart (Proxmox: shutdown/reboot/stop) only if the invoked action is `destructive` and the user sent
 *   `confirm: true`; the core fetches the confirmation token itself and it
 *   never reaches the plugin;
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
    if (context.resourceKind === UNIFI_DEVICE_KIND) return this.unifiRefusal(context, call);
    if (context.resourceKind === PROXMOX_GUEST_KIND) return this.proxmoxRefusal(context, call);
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
          ...(call.args.id !== undefined ? { containerId: call.args.id } : {}),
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
