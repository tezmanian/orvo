import { z } from 'zod';
import { mapClients, mapDevices, mapSites } from './mapping.js';
import { ERROR, RpcError, type CoreChannel } from './rpc.js';

/** Application error codes of `core.executor.invoke` (permission_denied, rate_limited, invoke_expired, executor_error). */
const BROKER_CODES = new Set([-32001, -32002, -32003, -32010]);

const invokeParams = z
  .object({
    invokeId: z.string().min(1).max(64),
    action: z.string().min(1).max(64),
    resourceKind: z.string().min(1).max(64),
    resourceId: z.string().min(1).max(100),
    input: z.record(z.string(), z.unknown()),
  })
  .strict();

const NAME = /^[A-Za-z0-9][A-Za-z0-9_.-]{0,63}$/;
const MAC = /^[0-9A-Fa-f]{2}(:[0-9A-Fa-f]{2}){5}$/;

/** `<endpoint>:<site>:<mac>` of a `unifi.device` resource. */
export function parseDeviceId(
  id: string,
): { endpoint: string; site: string; mac: string } | undefined {
  const parts = id.split(':');
  if (parts.length !== 8) return undefined;
  const [endpoint, site, ...mac] = parts as [string, string, ...string[]];
  const joined = mac.join(':');
  if (!NAME.test(endpoint) || !NAME.test(site) || !MAC.test(joined)) return undefined;
  return { endpoint, site, mac: joined.toLowerCase() };
}

const invalid = () => new RpcError(ERROR.INVALID_PARAMS, 'Invalid params');

/** Calls the core, passing executor failures on with a fixed message (no upstream text). */
async function executor(
  core: CoreChannel,
  invokeId: string,
  action: string,
  host: string,
  args: Record<string, string>,
): Promise<unknown> {
  try {
    return await core.request('core.executor.invoke', { invokeId, action, host, args });
  } catch (error) {
    // Only the numeric code is forwarded; the message text of the core is dropped.
    const code = error instanceof RpcError ? error.code : ERROR.INTERNAL_ERROR;
    throw new RpcError(
      BROKER_CODES.has(code) ? code : ERROR.INTERNAL_ERROR,
      'Executor call failed',
    );
  }
}

/**
 * `plugin.invoke` dispatcher. All data comes from the executor via the core
 * (`core.executor.invoke`); the plugin holds no credentials and obtains no
 * confirmation token: for `restart` the core checks `destructive` and
 * `confirm` and passes the token to the executor itself (ADR 0009).
 */
export async function handleInvoke(params: unknown, core: CoreChannel): Promise<unknown> {
  const p = invokeParams.safeParse(params);
  if (!p.success) throw invalid();
  const { invokeId, action, resourceKind, resourceId } = p.data;
  if (resourceKind !== 'unifi.device') throw invalid();
  const device = parseDeviceId(resourceId);
  if (!device) throw invalid();
  const { endpoint, site, mac } = device;

  switch (action) {
    case 'site.list': {
      const result = await executor(core, invokeId, 'unifi.site.list', endpoint, {});
      return { data: { rows: mapSites(result) } };
    }
    case 'device.list': {
      const result = await executor(core, invokeId, 'unifi.device.list', endpoint, { site });
      return { data: { rows: mapDevices(result, endpoint, site) } };
    }
    case 'client.list': {
      const result = await executor(core, invokeId, 'unifi.client.list', endpoint, { site });
      return { data: { rows: mapClients(result) } };
    }
    case 'restart':
      await executor(core, invokeId, 'unifi.device.restart', endpoint, { site, mac });
      return { data: { restarted: true } };
    default:
      throw new RpcError(ERROR.METHOD_NOT_FOUND, 'Unknown action');
  }
}
