import 'reflect-metadata';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { ExecutorActionError } from '../executor/executor.client.js';
import { MAX_EXECUTOR_CALLS_PER_INVOKE, type InvokeContext } from './executor-broker.js';
import {
  dockerManifest,
  dococdManifest,
  PluginStack,
  proxmoxManifest,
  unifiManifest,
} from './test-support.js';

let s: PluginStack;
const actor = { id: 'u-op', role: 'operator' };

beforeEach(async () => {
  s = await new PluginStack().start({ docker: dockerManifest() });
  await s.enable('docker');
});
afterEach(() => s.stop());

const context = (over: Partial<InvokeContext> = {}): InvokeContext => ({
  pluginId: 'docker',
  actor,
  resourceKind: 'docker.container',
  resourceId: 'local:c1',
  destructive: false,
  confirmed: false,
  deadline: s.time.now().getTime() + 30_000,
  ...over,
});

const call = (invokeId: string, action: string, args: object = {}, host = 'local') => ({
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

const handle = (params: unknown, pluginId = 'docker') =>
  s.broker.handle(pluginId, 'core.executor.invoke', params);
const executorCalls = (): number =>
  Object.values(s.executor).reduce((n, fn) => n + fn.mock.calls.length, 0);

describe('allowed calls', () => {
  it('maps the fixed read actions to the executor client with the invoking user', async () => {
    const { invokeId } = s.broker.begin(context());
    await expect(handle(call(invokeId, 'docker.container.list', { all: true }))).resolves.toEqual({
      containers: expect.any(Array),
    });
    await handle(call(invokeId, 'docker.container.inspect', { id: 'other' }));
    expect(s.executor.listContainers).toHaveBeenCalledWith(actor, 'local', true);
    expect(s.executor.inspectContainer).toHaveBeenCalledWith(actor, 'local', 'other');
    expect(await s.auditLog('plugin.executor_invoke')).toEqual([]); // reads are not state changes
  });

  it('starts the invoked container and audits the write', async () => {
    const { invokeId } = s.broker.begin(context());
    await handle(call(invokeId, 'docker.container.start', { id: 'c1' }));
    expect(s.executor.startContainer).toHaveBeenCalledWith(actor, 'local', 'c1');
    expect(await s.auditLog('plugin.executor_invoke')).toMatchObject([
      {
        actor: 'u-op',
        outcome: 'success',
        details: { executorAction: 'docker.container.start', host: 'local', containerId: 'c1' },
      },
    ]);
  });

  it('fetches the confirmation token itself for stop and restart after confirm: true', async () => {
    const { invokeId } = s.broker.begin(context({ destructive: true, confirmed: true }));
    const stopped = await handle(call(invokeId, 'docker.container.stop', { id: 'c1' }));
    await handle(call(invokeId, 'docker.container.restart', { id: 'c1' }));
    expect(s.executor.requestConfirmation).toHaveBeenNthCalledWith(1, actor, 'stop', 'local', 'c1');
    expect(s.executor.requestConfirmation).toHaveBeenNthCalledWith(
      2,
      actor,
      'restart',
      'local',
      'c1',
    );
    expect(s.executor.stopContainer).toHaveBeenCalledWith(actor, 'local', 'c1', 'tok-secret');
    expect(s.executor.restartContainer).toHaveBeenCalledWith(actor, 'local', 'c1', 'tok-secret');
    expect(JSON.stringify(stopped)).not.toContain('tok-secret');
    expect((await s.auditLog('plugin.executor_invoke')).map((e) => e.outcome)).toEqual([
      'success',
      'success',
    ]);
    expect(JSON.stringify(await s.auditLog('plugin.'))).not.toContain('tok-secret');
  });
});

describe('refusals (permission_denied, audited, executor untouched)', () => {
  const denied = -32001;

  async function expectDenied(params: unknown, reason: string, ctx = context()): Promise<void> {
    const { invokeId } = s.broker.begin(ctx);
    const body = params as { invokeId: string };
    body.invokeId = invokeId;
    const before = executorCalls();
    expect(await code(handle(params))).toMatchObject({
      code: denied,
      message: 'permission_denied',
    });
    expect(executorCalls()).toBe(before);
    const log = await s.auditLog('plugin.executor_invoke');
    expect(log[log.length - 1]).toMatchObject({
      outcome: 'failure',
      details: { reason, denied: true },
    });
  }

  it('stop and restart without a confirmed destructive invoke', async () => {
    for (const ctx of [context(), context({ destructive: true }), context({ confirmed: true })]) {
      await expectDenied(
        call('x', 'docker.container.stop', { id: 'c1' }),
        'confirmation_missing',
        ctx,
      );
      await expectDenied(
        call('x', 'docker.container.restart', { id: 'c1' }),
        'confirmation_missing',
        ctx,
      );
    }
    expect(s.executor.requestConfirmation).not.toHaveBeenCalled();
  });

  it('writes to a container other than the invoked resource', async () => {
    await expectDenied(call('x', 'docker.container.start', { id: 'c2' }), 'out_of_scope');
    await expectDenied(call('x', 'docker.container.start', {}), 'out_of_scope');
    await expectDenied(
      call('x', 'docker.container.stop', { id: 'c2' }),
      'out_of_scope',
      context({ destructive: true, confirmed: true }),
    );
  });

  it('any action on another host', async () => {
    await expectDenied(call('x', 'docker.container.list', {}, 'remote'), 'out_of_scope');
    await expectDenied(call('x', 'docker.container.start', { id: 'c1' }, 'remote'), 'out_of_scope');
  });

  it('a resource kind without a host, and a resource id without one', async () => {
    await expectDenied(
      call('x', 'docker.container.list'),
      'resource_without_host',
      context({ resourceKind: 'fake.box' }),
    );
    await expectDenied(
      call('x', 'docker.container.list'),
      'resource_without_host',
      context({ resourceId: 'c1' }),
    );
  });

  it('a plugin without the approved permission executor.invoke', async () => {
    const original = s.catalog.get.bind(s.catalog);
    vi.spyOn(s.catalog, 'get').mockImplementation(async (id) => ({
      ...(await original(id)),
      approvedPermissions: ['resources.read'],
    }));
    await expectDenied(call('x', 'docker.container.list'), 'permission_not_approved');
  });

  it('without an invoke context, with an unknown id, after it ended, and for another plugin', async () => {
    expect(await code(handle(call('no-such-invoke', 'docker.container.list')))).toMatchObject({
      code: denied,
    });
    const first = s.broker.begin(context());
    first.end();
    expect(await code(handle(call(first.invokeId, 'docker.container.list')))).toMatchObject({
      code: denied,
    });
    const second = s.broker.begin(context());
    expect(
      await code(handle(call(second.invokeId, 'docker.container.list'), 'other-plugin')),
    ).toMatchObject({ code: denied });
    expect(executorCalls()).toBe(0);
    const log = await s.auditLog('plugin.executor_invoke');
    expect(log).toHaveLength(3);
    expect(log.every((e) => e.actor === null && e.outcome === 'failure')).toBe(true);
  });

  it('after the deadline of the invoke', async () => {
    const { invokeId } = s.broker.begin(context({ deadline: s.time.now().getTime() - 1 }));
    expect(await code(handle(call(invokeId, 'docker.container.list')))).toMatchObject({
      code: -32003,
    });
    expect(executorCalls()).toBe(0);
  });

  it('after too many calls in one invoke', async () => {
    const { invokeId } = s.broker.begin(context());
    for (let i = 0; i < MAX_EXECUTOR_CALLS_PER_INVOKE; i++) {
      await handle(call(invokeId, 'docker.container.list'));
    }
    expect(await code(handle(call(invokeId, 'docker.container.list')))).toMatchObject({
      code: -32002,
    });
    expect(s.executor.listContainers).toHaveBeenCalledTimes(MAX_EXECUTOR_CALLS_PER_INVOKE);
  });
});

describe('input and errors', () => {
  it('rejects actions outside the allowlist and malformed params as invalid params', async () => {
    const { invokeId } = s.broker.begin(context());
    for (const params of [
      call(invokeId, 'docker.container.exec', { id: 'c1' }),
      call(invokeId, 'docker.container.remove', { id: 'c1' }),
      call(invokeId, 'http.request'),
      { ...call(invokeId, 'docker.container.list'), user: 'admin' },
      call(invokeId, 'docker.container.list', {}, '../etc'),
      'garbage',
      undefined,
    ]) {
      expect(await code(handle(params)), JSON.stringify(params)).toMatchObject({ code: -32602 });
    }
    expect(await code(s.broker.handle('docker', 'core.exec', {}))).toMatchObject({ code: -32601 });
    expect(executorCalls()).toBe(0);
  });

  it('maps executor failures to fixed codes without executor internals, and audits writes', async () => {
    const { invokeId } = s.broker.begin(context());
    s.executor.startContainer.mockRejectedValueOnce(new ExecutorActionError('forbidden'));
    const first = await code(handle(call(invokeId, 'docker.container.start', { id: 'c1' })));
    expect(first).toMatchObject({ code: -32010, message: 'executor_error:forbidden' });
    s.executor.listContainers.mockRejectedValueOnce(new Error('dial tcp 10.0.0.5:2376 refused'));
    const second = await code(handle(call(invokeId, 'docker.container.list')));
    expect(second).toMatchObject({ code: -32010, message: 'executor_error:executor_unavailable' });
    expect(JSON.stringify([first, second])).not.toContain('10.0.0.5');
    expect(await s.auditLog('plugin.executor_invoke')).toMatchObject([
      { outcome: 'failure', details: { error: 'forbidden' } },
    ]);
  });
});

describe('through the plugin process', () => {
  it('lets a plugin act only on its own invoke and never shows it the token', async () => {
    const replies: unknown[] = [];
    s.spawner.last('docker').behavior.invoke = async (params, core) => {
      const ask = (action: string, args: object) =>
        core('core.executor.invoke', {
          invokeId: params.invokeId,
          action,
          host: 'local',
          args,
        });
      replies.push(await ask('docker.container.stop', { id: 'c1' }));
      replies.push(await ask('docker.container.stop', { id: 'other' }));
      replies.push(await ask('docker.container.exec', { id: 'c1' }));
      replies.push(
        await core('core.executor.invoke', {
          invokeId: 'forged',
          action: 'docker.container.list',
          host: 'local',
          args: {},
        }),
      );
      return { data: {} };
    };
    await s.actions.invoke(actor as never, 'docker.container', 'local:c1', 'stop', {
      confirm: true,
    });
    expect(replies).toMatchObject([
      { result: { action: 'stop' } },
      { error: { message: 'permission_denied' } },
      { error: { code: -32602 } },
      { error: { message: 'permission_denied' } },
    ]);
    expect(JSON.stringify(replies)).not.toContain('tok-secret');
    expect(s.executor.stopContainer).toHaveBeenCalledTimes(1);
    expect(s.executor.stopContainer).toHaveBeenCalledWith(actor, 'local', 'c1', 'tok-secret');
    const entries = (await s.auditLog()).map((e) => e.action);
    expect(entries.filter((a) => a === 'plugin.action_invoke')).toHaveLength(1);
    expect(entries.filter((a) => a === 'plugin.executor_invoke')).toHaveLength(3);
  });

  it('the invoke context is gone once the invoke is over', async () => {
    let id = '';
    s.spawner.last('docker').behavior.invoke = (params) => {
      id = params.invokeId;
      return Promise.resolve({});
    };
    await s.actions.invoke(actor as never, 'docker.container', 'local:c1', 'start', {});
    const late = await s.spawner.last('docker').callCore('core.executor.invoke', {
      invokeId: id,
      action: 'docker.container.start',
      host: 'local',
      args: { id: 'c1' },
    });
    expect(late.error?.message).toBe('permission_denied');
    expect(s.executor.startContainer).not.toHaveBeenCalled();
  });
});

describe('read-only context (plugin.resources.list)', () => {
  const readOnly = () => s.broker.begin(context({ resourceId: '', mode: 'read-only' }));

  it('allows the read actions on any host', async () => {
    const { invokeId } = readOnly();
    await expect(handle(call(invokeId, 'docker.container.list', {}, 'other'))).resolves.toEqual({
      containers: expect.any(Array),
    });
    expect(s.executor.listContainers).toHaveBeenCalledWith(actor, 'other', false);
  });

  it.each([
    'docker.container.start',
    'docker.container.stop',
    'docker.container.restart',
    'docker.container.inspect',
    'unifi.device.restart',
    'proxmox.guest.start',
    'proxmox.guest.shutdown',
    'proxmox.guest.reboot',
    'proxmox.guest.stop',
    'proxmox.guest.status',
    'k8s.workload.restart',
    'k8s.workload.scale',
    'wireguard.peer.add',
    'wireguard.peer.remove',
  ])('refuses %s without touching the executor', async (action) => {
    const { invokeId } = readOnly();
    const args = { id: 'web', site: 'default', mac: 'aa:bb:cc:dd:ee:01', vmid: 101, node: 'n1' };
    const family = action.split('.')[0];
    const error = await code(
      handle(
        call(
          invokeId,
          action,
          family === 'docker'
            ? { id: 'web' }
            : family === 'unifi'
              ? { site: args.site, mac: args.mac }
              : {},
        ),
      ),
    );
    expect(error).toMatchObject({ message: 'permission_denied' });
    expect(executorCalls()).toBe(0);
    expect(s.executor.requestConfirmation).not.toHaveBeenCalled();
  });

  it('refuses a plugin without a context after the list call ended', async () => {
    const ctx = readOnly();
    ctx.end();
    expect(await code(handle(call(ctx.invokeId, 'docker.container.list')))).toMatchObject({
      message: 'permission_denied',
    });
    expect(executorCalls()).toBe(0);
  });
});

describe('existing families are unchanged by the doco-cd allowlist', () => {
  beforeEach(async () => {
    await s.stop();
    s = await new PluginStack().start({
      docker: dockerManifest(),
      unifi: unifiManifest(),
      proxmox: proxmoxManifest(),
      dococd: dococdManifest(),
    });
    for (const id of ['docker', 'unifi', 'proxmox', 'dococd']) await s.enable(id);
  });

  /** Every executor call in the order it happened, as [method, ...args]. */
  const sequence = (): unknown[][] =>
    Object.entries(s.executor)
      .flatMap(([name, fn]) =>
        fn.mock.calls.map((args, i) => ({
          order: fn.mock.invocationCallOrder[i]!,
          entry: [name, ...args],
        })),
      )
      .sort((a, b) => a.order - b.order)
      .map((c) => c.entry);

  it('Docker: same client calls in the same order, same audit details', async () => {
    const { invokeId } = s.broker.begin(context());
    await handle(call(invokeId, 'docker.container.list', { all: true }));
    await handle(call(invokeId, 'docker.container.inspect', { id: 'c1' }));
    await handle(call(invokeId, 'docker.container.start', { id: 'c1' }));
    const ctx = s.broker.begin(context({ destructive: true, confirmed: true }));
    await handle(call(ctx.invokeId, 'docker.container.stop', { id: 'c1' }));
    expect(sequence()).toEqual([
      ['listContainers', actor, 'local', true],
      ['inspectContainer', actor, 'local', 'c1'],
      ['startContainer', actor, 'local', 'c1'],
      ['requestConfirmation', actor, 'stop', 'local', 'c1'],
      ['stopContainer', actor, 'local', 'c1', 'tok-secret'],
    ]);
    const audit = await s.auditLog('plugin.executor_invoke');
    expect(
      audit
        .map((e) => e.details)
        .sort((a, b) => JSON.stringify(a).localeCompare(JSON.stringify(b))),
    ).toEqual(
      [
        {
          executorAction: 'docker.container.start',
          host: 'local',
          containerId: 'c1',
          resourceKind: 'docker.container',
          resourceId: 'local:c1',
        },
        {
          executorAction: 'docker.container.stop',
          host: 'local',
          containerId: 'c1',
          resourceKind: 'docker.container',
          resourceId: 'local:c1',
        },
      ].sort((a, b) => JSON.stringify(a).localeCompare(JSON.stringify(b))),
    );
  });

  it('UniFi: same client calls in the same order', async () => {
    const ctx = s.broker.begin(
      context({
        pluginId: 'unifi',
        resourceKind: 'unifi.device',
        resourceId: 'lab:default:aa:bb:cc:dd:ee:01',
        destructive: true,
        confirmed: true,
      }),
    );
    const mac = 'aa:bb:cc:dd:ee:01';
    await handle(call(ctx.invokeId, 'unifi.site.list', {}, 'lab'), 'unifi');
    await handle(call(ctx.invokeId, 'unifi.device.list', { site: 'default' }, 'lab'), 'unifi');
    await handle(
      call(ctx.invokeId, 'unifi.device.restart', { site: 'default', mac }, 'lab'),
      'unifi',
    );
    expect(sequence()).toEqual([
      ['listUnifiSites', actor, 'lab'],
      ['listUnifiDevices', actor, 'lab', 'default'],
      ['requestUnifiRestartConfirmation', actor, 'lab', 'default', mac],
      ['restartUnifiDevice', actor, 'lab', 'default', mac, 'tok-secret'],
    ]);
  });

  it('Proxmox: same client calls in the same order', async () => {
    const ctx = s.broker.begin(
      context({
        pluginId: 'proxmox',
        resourceKind: 'proxmox.guest',
        resourceId: 'lab:pve1:qemu:101',
        destructive: true,
        confirmed: true,
      }),
    );
    const guest = { node: 'pve1', type: 'qemu', vmid: 101 };
    await handle(call(ctx.invokeId, 'proxmox.node.list', {}, 'lab'), 'proxmox');
    await handle(call(ctx.invokeId, 'proxmox.guest.start', guest, 'lab'), 'proxmox');
    await handle(call(ctx.invokeId, 'proxmox.guest.reboot', guest, 'lab'), 'proxmox');
    expect(sequence()).toEqual([
      ['listProxmoxNodes', actor, 'lab'],
      ['startProxmoxGuest', actor, 'lab', 'pve1', 'qemu', 101],
      ['requestProxmoxPowerConfirmation', actor, 'lab', 'reboot', 'pve1', 'qemu', 101],
      ['rebootProxmoxGuest', actor, 'lab', 'pve1', 'qemu', 101, 'tok-secret'],
    ]);
  });

  it('doco-cd actions stay out of reach of the other resource kinds', async () => {
    const { invokeId } = s.broker.begin(context());
    expect(await code(handle(call(invokeId, 'dococd.api.health')))).toMatchObject({
      message: 'permission_denied',
    });
    expect(executorCalls()).toBe(0);
  });
});
