import { describe, expect, it, vi } from 'vitest';
import { handleInvoke } from './actions.js';
import { type ExecutorCall, ProxmoxExecutorClient } from './executor.js';
import type { InvokeParams } from './protocol.js';

function setup() {
  const caller = vi.fn(async (call: ExecutorCall) => ({
    ...call.args,
    action: call.action.split('.').pop() ?? '',
    status: 'completed',
  }));
  return { caller, client: new ProxmoxExecutorClient(caller) };
}

const params = (over: Partial<InvokeParams> = {}): InvokeParams => ({
  invokeId: 'inv-1',
  action: 'start',
  resourceKind: 'proxmox.guest',
  resourceId: 'pve:node1:lxc:101',
  input: {},
  ...over,
});

describe('handleInvoke', () => {
  it.each(['start', 'shutdown', 'reboot', 'stop'])('runs %s on the guest of the id', async (a) => {
    const { caller, client } = setup();
    await expect(handleInvoke(client, params({ action: a }))).resolves.toEqual({
      data: { vmid: 101, action: a, status: 'completed' },
    });
    expect(caller).toHaveBeenCalledWith({
      invokeId: 'inv-1',
      action: `proxmox.guest.${a}`,
      host: 'pve',
      args: { node: 'node1', type: 'lxc', vmid: 101 },
    });
  });

  it('takes type qemu from the resource id', async () => {
    const { caller, client } = setup();
    await handleInvoke(client, params({ resourceId: 'pve:n2:qemu:200' }));
    expect(caller.mock.calls[0]?.[0].args).toEqual({ node: 'n2', type: 'qemu', vmid: 200 });
  });

  it.each([
    ['wrong resource kind', { resourceKind: 'proxmox.node' }],
    ['input with node override', { input: { node: 'other' } }],
    ['unknown action', { action: 'exec' }],
    ['too few id parts', { resourceId: 'pve:node1:101' }],
    ['too many id parts', { resourceId: 'pve:node1:lxc:101:x' }],
    ['bad type', { resourceId: 'pve:node1:ct:101' }],
    ['vmid below minimum', { resourceId: 'pve:node1:lxc:99' }],
    ['vmid not numeric', { resourceId: 'pve:node1:lxc:1a' }],
    ['leading zero vmid', { resourceId: 'pve:node1:lxc:0101' }],
    ['upper-case cluster', { resourceId: 'PVE:node1:lxc:101' }],
  ])('rejects %s without an executor call', async (_name, over) => {
    const { caller, client } = setup();
    await expect(handleInvoke(client, params(over))).rejects.toMatchObject({ name: 'PluginError' });
    expect(caller).not.toHaveBeenCalled();
  });

  it('hides raw executor errors behind a stable code', async () => {
    const caller = vi.fn(async () => {
      throw new Error('https://pve.local:8006 refused');
    });
    await expect(handleInvoke(new ProxmoxExecutorClient(caller), params())).rejects.toMatchObject({
      code: -32603,
      message: 'Internal error',
    });
  });

  it('rejects an invalid upstream result', async () => {
    const client = new ProxmoxExecutorClient(async () => ({ nope: true }));
    await expect(handleInvoke(client, params())).rejects.toMatchObject({
      code: -32021,
      message: 'invalid_upstream_response',
    });
  });
});
