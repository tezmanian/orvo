import 'reflect-metadata';
import { Logger } from '@nestjs/common';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { ExecutorActionError } from '../executor/executor.client.js';
import {
  MAX_EXECUTOR_CALLS_PER_INVOKE,
  parseProxmoxResource,
  type InvokeContext,
} from './executor-broker.js';
import { dockerManifest, PluginStack, proxmoxManifest, unifiManifest } from './test-support.js';

let s: PluginStack;
const actor = { id: 'u-op', role: 'operator' };
const RES = 'lab:pve1:qemu:101';
const GUEST = { node: 'pve1', type: 'qemu', vmid: 101 };

beforeEach(async () => {
  s = await new PluginStack().start({
    proxmox: proxmoxManifest(),
    docker: dockerManifest(),
    unifi: unifiManifest(),
  });
  await s.enable('proxmox');
  await s.enable('docker');
  await s.enable('unifi');
});
afterEach(() => {
  vi.restoreAllMocks();
  return s.stop();
});

const context = (over: Partial<InvokeContext> = {}): InvokeContext => ({
  pluginId: 'proxmox',
  actor,
  resourceKind: 'proxmox.guest',
  resourceId: RES,
  destructive: false,
  confirmed: false,
  deadline: s.time.now().getTime() + 30_000,
  ...over,
});
const confirmedCtx = () => context({ destructive: true, confirmed: true });

const call = (invokeId: string, action: string, args: object = {}, host = 'lab') => ({
  invokeId,
  action,
  host,
  args,
});

async function code(promise: Promise<unknown>): Promise<{ code: number; message: string }> {
  try {
    await promise;
  } catch (error) {
    return error as { code: number; message: string };
  }
  throw new Error('expected a rejection');
}

const handle = (params: unknown, plugin = 'proxmox') =>
  s.broker.handle(plugin, 'core.executor.invoke', params);
const executorCalls = (): number =>
  Object.values(s.executor).reduce((n, fn) => n + fn.mock.calls.length, 0);

describe('parseProxmoxResource', () => {
  it('splits cluster, node, type and vmid', () => {
    expect(parseProxmoxResource(RES)).toEqual({
      cluster: 'lab',
      node: 'pve1',
      type: 'qemu',
      vmid: 101,
    });
    expect(parseProxmoxResource('c-1:n-2:lxc:999999999')).toMatchObject({ type: 'lxc' });
  });

  it('rejects malformed ids', () => {
    for (const bad of [
      'lab',
      'lab:pve1:qemu',
      'lab:pve1:qemu:101:x',
      ':pve1:qemu:101',
      'lab::qemu:101',
      'lab:pve1:vm:101',
      'lab:pve1:qemu:99',
      'lab:pve1:qemu:1000000000',
      'lab:pve1:qemu:0101',
      'lab:pve1:qemu:1e3',
      'lab:pve1:qemu:101.5',
      'lab:pve1:qemu:99999999999999999999',
      'Lab:pve1:qemu:101',
      'lab:pve_1:qemu:101',
    ]) {
      expect(parseProxmoxResource(bad), bad).toBeUndefined();
    }
  });
});

describe('allowed Proxmox calls', () => {
  it('maps reads to the executor client with the cluster as target; reads are not audited', async () => {
    const { invokeId } = s.broker.begin(context());
    await handle(call(invokeId, 'proxmox.cluster.status'));
    await handle(call(invokeId, 'proxmox.node.list'));
    await handle(call(invokeId, 'proxmox.guest.list'));
    await handle(call(invokeId, 'proxmox.guest.list', { type: 'lxc', node: 'pve2' }));
    await handle(call(invokeId, 'proxmox.guest.status', GUEST));
    expect(s.executor.getProxmoxClusterStatus).toHaveBeenCalledWith(actor, 'lab');
    expect(s.executor.listProxmoxNodes).toHaveBeenCalledWith(actor, 'lab');
    expect(s.executor.listProxmoxGuests).toHaveBeenNthCalledWith(1, actor, 'lab', {});
    expect(s.executor.listProxmoxGuests).toHaveBeenNthCalledWith(2, actor, 'lab', {
      type: 'lxc',
      node: 'pve2',
    });
    expect(s.executor.getProxmoxGuestStatus).toHaveBeenCalledWith(
      actor,
      'lab',
      'pve1',
      'qemu',
      101,
    );
    expect(await s.auditLog('plugin.executor_invoke')).toEqual([]);
  });

  it('starts the own guest without confirmation or token', async () => {
    const { invokeId } = s.broker.begin(context());
    await handle(call(invokeId, 'proxmox.guest.start', GUEST));
    expect(s.executor.startProxmoxGuest).toHaveBeenCalledWith(actor, 'lab', 'pve1', 'qemu', 101);
    expect(s.executor.requestProxmoxPowerConfirmation).not.toHaveBeenCalled();
    expect(await s.auditLog('plugin.executor_invoke')).toMatchObject([
      {
        actor: 'u-op',
        outcome: 'success',
        details: {
          executorAction: 'proxmox.guest.start',
          host: 'lab',
          cluster: 'lab',
          node: 'pve1',
          type: 'qemu',
          vmid: 101,
          resourceKind: 'proxmox.guest',
          resourceId: RES,
        },
      },
    ]);
  });

  it.each([
    ['shutdown', 'shutdownProxmoxGuest'],
    ['reboot', 'rebootProxmoxGuest'],
    ['stop', 'stopProxmoxGuest'],
  ] as const)(
    '%s: token and action carry identical params; token stays in the core',
    async (verb, method) => {
      const warn = vi.spyOn(Logger.prototype, 'warn');
      const { invokeId } = s.broker.begin(confirmedCtx());
      const result = await handle(call(invokeId, `proxmox.guest.${verb}`, GUEST));
      expect(s.executor.requestProxmoxPowerConfirmation).toHaveBeenCalledWith(
        actor,
        'lab',
        verb,
        'pve1',
        'qemu',
        101,
      );
      expect(s.executor[method]).toHaveBeenCalledWith(
        actor,
        'lab',
        'pve1',
        'qemu',
        101,
        'tok-secret',
      );
      // vmid is a number in both calls, so the executor hashes identical params.
      const tokenArgs = s.executor.requestProxmoxPowerConfirmation.mock.calls[0]!;
      const actionArgs = s.executor[method].mock.calls[0]!;
      expect(tokenArgs.slice(3, 6)).toEqual(actionArgs.slice(2, 5));
      expect(typeof tokenArgs[5]).toBe('number');
      expect(JSON.stringify(result)).not.toContain('tok-secret');
      expect(JSON.stringify(warn.mock.calls)).not.toContain('tok-secret');
      expect(await s.auditLog('plugin.executor_invoke')).toMatchObject([
        {
          outcome: 'success',
          details: {
            executorAction: `proxmox.guest.${verb}`,
            cluster: 'lab',
            node: 'pve1',
            type: 'qemu',
            vmid: 101,
          },
        },
      ]);
      expect(JSON.stringify(await s.auditLog('plugin.'))).not.toContain('tok-secret');
    },
  );
});

describe('Proxmox refusals (permission_denied, audited, executor untouched)', () => {
  async function expectDenied(params: unknown, reason: string, ctx = context()): Promise<void> {
    const { invokeId } = s.broker.begin(ctx);
    (params as { invokeId: string }).invokeId = invokeId;
    const before = executorCalls();
    const count = async () =>
      (await s.auditLog('plugin.executor_invoke')).filter(
        (e) =>
          e.outcome === 'failure' &&
          (e.details as { reason?: string }).reason === reason &&
          (e.details as { denied?: boolean }).denied === true,
      ).length;
    const entries = await count();
    expect(await code(handle(params))).toMatchObject({
      code: -32001,
      message: 'permission_denied',
    });
    expect(executorCalls()).toBe(before);
    expect(await count()).toBe(entries + 1);
  }

  it('another cluster', async () => {
    await expectDenied(call('x', 'proxmox.cluster.status', {}, 'other'), 'out_of_scope');
    await expectDenied(call('x', 'proxmox.guest.list', {}, 'other'), 'out_of_scope');
    await expectDenied(call('x', 'proxmox.guest.start', GUEST, 'other'), 'out_of_scope');
    await expectDenied(
      call('x', 'proxmox.guest.stop', GUEST, 'other'),
      'out_of_scope',
      confirmedCtx(),
    );
  });

  it('a foreign node, type or vmid', async () => {
    for (const args of [
      { ...GUEST, node: 'pve2' },
      { ...GUEST, type: 'lxc' },
      { ...GUEST, vmid: 102 },
    ]) {
      await expectDenied(call('x', 'proxmox.guest.status', args), 'out_of_scope');
      await expectDenied(call('x', 'proxmox.guest.start', args), 'out_of_scope');
      await expectDenied(call('x', 'proxmox.guest.reboot', args), 'out_of_scope', confirmedCtx());
    }
  });

  it('missing or surplus fields are invalid_args', async () => {
    await expectDenied(
      call('x', 'proxmox.guest.start', { node: 'pve1', type: 'qemu' }),
      'invalid_args',
    );
    await expectDenied(call('x', 'proxmox.guest.status', {}), 'invalid_args');
    await expectDenied(call('x', 'proxmox.cluster.status', { node: 'pve1' }), 'invalid_args');
    await expectDenied(call('x', 'proxmox.node.list', { vmid: 101 }), 'invalid_args');
    await expectDenied(call('x', 'proxmox.guest.list', { vmid: 101 }), 'invalid_args');
  });

  it('power actions without destructive and confirmed; no token is requested', async () => {
    for (const ctx of [context(), context({ destructive: true }), context({ confirmed: true })]) {
      for (const verb of ['shutdown', 'reboot', 'stop']) {
        await expectDenied(call('x', `proxmox.guest.${verb}`, GUEST), 'confirmation_missing', ctx);
      }
    }
    expect(s.executor.requestProxmoxPowerConfirmation).not.toHaveBeenCalled();
    expect(s.executor.shutdownProxmoxGuest).not.toHaveBeenCalled();
    expect(s.executor.rebootProxmoxGuest).not.toHaveBeenCalled();
    expect(s.executor.stopProxmoxGuest).not.toHaveBeenCalled();
  });

  it('Docker and UniFi actions on a proxmox.guest, and Proxmox actions on their resources', async () => {
    await expectDenied(call('x', 'docker.container.list'), 'out_of_scope');
    await expectDenied(call('x', 'docker.container.start', { id: 'c1' }), 'out_of_scope');
    await expectDenied(call('x', 'unifi.site.list'), 'out_of_scope');
    await expectDenied(
      call('x', 'proxmox.node.list'),
      'out_of_scope',
      context({ resourceKind: 'docker.container', resourceId: 'lab:c1' }),
    );
    await expectDenied(
      call('x', 'proxmox.node.list'),
      'out_of_scope',
      context({ resourceKind: 'unifi.device', resourceId: 'lab:default:aa:bb:cc:dd:ee:01' }),
    );
  });

  it('a malformed resource id or kind', async () => {
    await expectDenied(
      call('x', 'proxmox.node.list'),
      'resource_without_host',
      context({ resourceId: 'lab:pve1:qemu:nope' }),
    );
    await expectDenied(
      call('x', 'proxmox.node.list'),
      'resource_without_host',
      context({ resourceKind: 'fake.box' }),
    );
  });

  it('foreign argument families and bad values are invalid params', async () => {
    const { invokeId } = s.broker.begin(context());
    for (const params of [
      call(invokeId, 'proxmox.guest.status', { ...GUEST, id: 'c1' }),
      call(invokeId, 'proxmox.guest.status', { ...GUEST, site: 'default' }),
      call(invokeId, 'docker.container.list', { node: 'pve1' }),
      call(invokeId, 'unifi.site.list', { vmid: 101 }),
      call(invokeId, 'proxmox.guest.status', { ...GUEST, type: 'all' }),
      call(invokeId, 'proxmox.guest.status', { ...GUEST, vmid: '101' }),
      call(invokeId, 'proxmox.guest.status', { ...GUEST, vmid: 99 }),
      call(invokeId, 'proxmox.guest.status', { ...GUEST, node: 'pve/1' }),
    ]) {
      expect(await code(handle(params))).toMatchObject({ code: -32602 });
    }
    expect(executorCalls()).toBe(0);
  });

  it('call limit and deadline also apply', async () => {
    const { invokeId } = s.broker.begin(context());
    for (let i = 0; i < MAX_EXECUTOR_CALLS_PER_INVOKE; i++) {
      await handle(call(invokeId, 'proxmox.node.list'));
    }
    expect(await code(handle(call(invokeId, 'proxmox.node.list')))).toMatchObject({ code: -32002 });
    const late = s.broker.begin(context({ deadline: s.time.now().getTime() - 1 }));
    expect(await code(handle(call(late.invokeId, 'proxmox.node.list')))).toMatchObject({
      code: -32003,
    });
  });
});

describe('Proxmox executor errors', () => {
  it('maps failures to executor_error:<code>, audits power failures with the guest, hides the token', async () => {
    const warn = vi.spyOn(Logger.prototype, 'warn');
    const { invokeId } = s.broker.begin(confirmedCtx());
    s.executor.stopProxmoxGuest.mockRejectedValueOnce(new ExecutorActionError('upstream_timeout'));
    const failed = await code(handle(call(invokeId, 'proxmox.guest.stop', GUEST)));
    expect(failed).toMatchObject({ code: -32010, message: 'executor_error:upstream_timeout' });
    s.executor.listProxmoxNodes.mockRejectedValueOnce(new Error('dial tcp 10.0.0.5:8006 refused'));
    const second = await code(handle(call(invokeId, 'proxmox.node.list')));
    expect(second.message).toBe('executor_error:executor_unavailable');
    expect(JSON.stringify([failed, second, warn.mock.calls])).not.toMatch(/tok-secret|10\.0\.0\.5/);
    expect(await s.auditLog('plugin.executor_invoke')).toMatchObject([
      {
        outcome: 'failure',
        details: {
          error: 'upstream_timeout',
          cluster: 'lab',
          node: 'pve1',
          type: 'qemu',
          vmid: 101,
        },
      },
    ]);
    expect(JSON.stringify(await s.auditLog('plugin.'))).not.toContain('tok-secret');
  });
});

describe('Docker and UniFi stay byte-identical', () => {
  it('audit details of a Docker start carry no Proxmox fields', async () => {
    const { invokeId } = s.broker.begin({
      ...context(),
      pluginId: 'docker',
      resourceKind: 'docker.container',
      resourceId: 'lab:c1',
    });
    await handle(call(invokeId, 'docker.container.start', { id: 'c1' }), 'docker');
    const [entry] = await s.auditLog('plugin.executor_invoke');
    expect(entry!.details).toEqual({
      executorAction: 'docker.container.start',
      host: 'lab',
      containerId: 'c1',
      resourceKind: 'docker.container',
      resourceId: 'lab:c1',
    });
  });

  it('audit details of a UniFi restart carry no Proxmox fields', async () => {
    const mac = 'aa:bb:cc:dd:ee:01';
    const { invokeId } = s.broker.begin({
      ...confirmedCtx(),
      pluginId: 'unifi',
      resourceKind: 'unifi.device',
      resourceId: `lab:default:${mac}`,
    });
    await handle(call(invokeId, 'unifi.device.restart', { site: 'default', mac }), 'unifi');
    const [entry] = await s.auditLog('plugin.executor_invoke');
    expect(entry!.details).toEqual({
      executorAction: 'unifi.device.restart',
      host: 'lab',
      site: 'default',
      mac,
      resourceKind: 'unifi.device',
      resourceId: `lab:default:${mac}`,
    });
    expect(s.executor.restartUnifiDevice).toHaveBeenCalledWith(
      actor,
      'lab',
      'default',
      mac,
      'tok-secret',
    );
  });
});

describe('through the plugin process', () => {
  it('never shows the plugin the token', async () => {
    const replies: unknown[] = [];
    s.spawner.last('proxmox').behavior.invoke = async (params, core) => {
      replies.push(
        await core('core.executor.invoke', {
          invokeId: params.invokeId,
          action: 'proxmox.guest.reboot',
          host: 'lab',
          args: GUEST,
        }),
      );
      return { data: {} };
    };
    await s.actions.invoke(actor as never, 'proxmox.guest', RES, 'reboot', { confirm: true });
    expect(replies).toMatchObject([{ result: { action: 'reboot' } }]);
    expect(JSON.stringify(replies)).not.toContain('tok-secret');
    expect(s.executor.rebootProxmoxGuest).toHaveBeenCalledTimes(1);
  });
});
