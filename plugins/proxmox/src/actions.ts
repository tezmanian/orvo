import { z } from 'zod';
import { PluginError, type ProxmoxExecutorClient, parseGuestResource } from './executor.js';
import { ERROR_CODES, type InvokeParams } from './protocol.js';

export const PROXMOX_GUEST_KIND = 'proxmox.guest';

const emptyInput = z.object({}).strict();
const POWER_ACTIONS = new Set(['start', 'shutdown', 'reboot', 'stop']);

/** Result of `plugin.invoke`: `{ data: { vmid, action, status } }`. */
export interface ActionResult {
  data: { vmid: number; action: string; status: string };
}

/**
 * Handles `plugin.invoke` for the power actions. Node, type and vmid come only
 * from the resource id; anything else is rejected before any executor call.
 * The broker re-checks scope and confirmation; the plugin never sees a token.
 */
export async function handleInvoke(
  client: ProxmoxExecutorClient,
  params: InvokeParams,
): Promise<ActionResult> {
  if (params.resourceKind !== PROXMOX_GUEST_KIND) {
    throw new PluginError(ERROR_CODES.INVALID_PARAMS, 'Unsupported resource kind');
  }
  if (!emptyInput.safeParse(params.input).success) {
    throw new PluginError(ERROR_CODES.INVALID_PARAMS, 'Invalid input');
  }
  if (!POWER_ACTIONS.has(params.action)) {
    throw new PluginError(ERROR_CODES.METHOD_NOT_FOUND, 'Unknown action');
  }
  const guest = parseGuestResource(params.resourceId);
  const verb = params.action as 'start' | 'shutdown' | 'reboot' | 'stop';
  const result = await client.power(verb, params.invokeId, guest);
  return { data: { vmid: result.vmid, action: result.action, status: result.status } };
}
