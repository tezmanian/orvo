import { z } from 'zod';
import { APP_ERROR } from './protocol.js';

/**
 * The only executor actions this plugin ever asks for. There is no generic
 * pass-through.
 */
export const PROXMOX_EXECUTOR_ACTIONS = [
  'proxmox.guest.start',
  'proxmox.guest.shutdown',
  'proxmox.guest.reboot',
  'proxmox.guest.stop',
] as const;
export type ProxmoxExecutorAction = (typeof PROXMOX_EXECUTOR_ACTIONS)[number];

export interface ExecutorCall {
  invokeId: string;
  action: ProxmoxExecutorAction;
  /** Cluster name (the executor's `proxmox.json` entry). */
  host: string;
  args: { node: string; type: 'qemu' | 'lxc'; vmid: number };
}

/** Sends one `core.executor.invoke` to the core and resolves with its raw result. */
export type ExecutorCaller = (call: ExecutorCall) => Promise<unknown>;

/** Error that maps to a JSON-RPC error with a stable code and a fixed message. */
export class PluginError extends Error {
  constructor(
    readonly code: number,
    message: string,
  ) {
    super(message);
    this.name = 'PluginError';
  }
}

/** Error answer of the core to `core.executor.invoke`. */
export class CoreRpcError extends Error {
  constructor(
    readonly code: number,
    message: string,
  ) {
    super(message);
    this.name = 'CoreRpcError';
  }
}

/** The core did not answer in time. */
export class CoreTimeoutError extends Error {
  constructor() {
    super('timeout');
    this.name = 'CoreTimeoutError';
  }
}

const clusterPattern = /^[a-z0-9][a-z0-9_.-]{0,62}$/;
const nodePattern = /^[A-Za-z0-9][A-Za-z0-9-]{0,62}$/;
const MIN_VMID = 100;
const MAX_VMID = 999_999_999;

export interface GuestRef {
  cluster: string;
  node: string;
  type: 'qemu' | 'lxc';
  vmid: number;
}

/**
 * `<cluster>:<node>:<type>:<vmid>`; same split and patterns as the core. This
 * is the only source of node, type and vmid: nothing comes from free input.
 */
export function parseGuestResource(id: string): GuestRef {
  const parts = id.split(':');
  const [cluster, node, type, rawVmid] = parts;
  if (
    parts.length !== 4 ||
    cluster === undefined ||
    node === undefined ||
    type === undefined ||
    rawVmid === undefined ||
    !clusterPattern.test(cluster) ||
    !nodePattern.test(node) ||
    (type !== 'qemu' && type !== 'lxc') ||
    !/^[1-9][0-9]{0,8}$/.test(rawVmid)
  ) {
    throw new PluginError(-32602, 'Invalid resource id');
  }
  const vmid = Number(rawVmid);
  if (vmid < MIN_VMID || vmid > MAX_VMID) throw new PluginError(-32602, 'Invalid resource id');
  return { cluster, node, type, vmid };
}

export const guestPowerResultSchema = z
  .object({
    vmid: z.number(),
    node: z.string(),
    type: z.enum(['qemu', 'lxc']),
    action: z.string(),
    status: z.enum(['completed', 'already_in_target_state']),
    upid: z.string().optional(),
  })
  .strict();
export type GuestPowerResult = z.infer<typeof guestPowerResultSchema>;

/** Maps a failure of the core call to a stable plugin error; never forwards raw text. */
export function mapCoreError(error: unknown): PluginError {
  if (error instanceof PluginError) return error;
  if (error instanceof CoreTimeoutError) {
    return new PluginError(APP_ERROR.upstream_timeout, 'upstream_timeout');
  }
  if (error instanceof CoreRpcError) {
    switch (error.code) {
      case APP_ERROR.permission_denied:
        return new PluginError(error.code, 'permission_denied');
      case APP_ERROR.rate_limited:
        return new PluginError(error.code, 'rate_limited');
      case APP_ERROR.invoke_expired:
        return new PluginError(error.code, 'invoke_expired');
      case APP_ERROR.executor_error: {
        const match = /^executor_error:([a-z][a-z0-9_]{0,39})$/.exec(error.message);
        return new PluginError(error.code, match ? `executor_error:${match[1]}` : 'executor_error');
      }
    }
  }
  return new PluginError(-32603, 'Internal error');
}

function parseUpstream<T>(schema: z.ZodType<T>, value: unknown): T {
  const parsed = schema.safeParse(value);
  if (!parsed.success) {
    throw new PluginError(APP_ERROR.invalid_upstream_response, 'invalid_upstream_response');
  }
  return parsed.data;
}

async function call(caller: ExecutorCaller, request: ExecutorCall): Promise<unknown> {
  try {
    return await caller(request);
  } catch (error) {
    throw mapCoreError(error);
  }
}

/** Thin, validated client for the fixed Proxmox broker actions. */
export class ProxmoxExecutorClient {
  constructor(private readonly caller: ExecutorCaller) {}

  async power(
    verb: 'start' | 'shutdown' | 'reboot' | 'stop',
    invokeId: string,
    guest: GuestRef,
  ): Promise<GuestPowerResult> {
    const result = await call(this.caller, {
      invokeId,
      action: `proxmox.guest.${verb}`,
      host: guest.cluster,
      args: { node: guest.node, type: guest.type, vmid: guest.vmid },
    });
    return parseUpstream(guestPowerResultSchema, result);
  }
}
