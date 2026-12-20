import 'reflect-metadata';
import { afterEach, beforeEach, describe, expect, it } from 'vitest';
import { ExecutorActionError } from '../executor/executor.client.js';
import {
  MAX_EXECUTOR_CALLS_PER_INVOKE,
  parseUnifiResource,
  type InvokeContext,
} from './executor-broker.js';
import { dockerManifest, PluginStack, unifiManifest } from './test-support.js';

let s: PluginStack;
const actor = { id: 'u-op', role: 'operator' };
const MAC = 'aa:bb:cc:dd:ee:01';

beforeEach(async () => {
  s = await new PluginStack().start({ unifi: unifiManifest(), docker: dockerManifest() });
  await s.enable('unifi');
  await s.enable('docker');
});
afterEach(() => s.stop());

const context = (over: Partial<InvokeContext> = {}): InvokeContext => ({
  pluginId: 'unifi',
  actor,
  resourceKind: 'unifi.device',
  resourceId: `home:default:${MAC}`,
  destructive: false,
  confirmed: false,
  deadline: s.time.now().getTime() + 30_000,
  ...over,
});
const confirmedCtx = () => context({ destructive: true, confirmed: true });

const call = (invokeId: string, action: string, args: object = {}, host = 'home') => ({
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

const handle = (params: unknown) => s.broker.handle('unifi', 'core.executor.invoke', params);
const executorCalls = (): number =>
  Object.values(s.executor).reduce((n, fn) => n + fn.mock.calls.length, 0);

describe('parseUnifiResource', () => {
  it('splits endpoint, site and mac and lower-cases the mac', () => {
    expect(parseUnifiResource('home:default:AA:BB:CC:DD:EE:01')).toEqual({
      endpoint: 'home',
      site: 'default',
      mac: MAC,
    });
    for (const bad of [
      'home',
      'home:default',
      'home:default:nope',
      ':default:' + MAC,
      'h::' + MAC,
    ]) {
      expect(parseUnifiResource(bad), bad).toBeUndefined();
    }
  });
});

describe('allowed UniFi calls', () => {
  it('maps the list actions to the executor client; reads are not audited', async () => {
    const { invokeId } = s.broker.begin(context());
    await handle(call(invokeId, 'unifi.site.list'));
    await handle(call(invokeId, 'unifi.device.list', { site: 'default' }));
    await handle(call(invokeId, 'unifi.client.list', { site: 'default' }));
    expect(s.executor.listUnifiSites).toHaveBeenCalledWith(actor, 'home');
    expect(s.executor.listUnifiDevices).toHaveBeenCalledWith(actor, 'home', 'default');
    expect(s.executor.listUnifiClients).toHaveBeenCalledWith(actor, 'home', 'default');
    expect(await s.auditLog('plugin.executor_invoke')).toEqual([]);
  });

  it('restarts the own device with an upper-case mac, normalised once for token and action', async () => {
    const { invokeId } = s.broker.begin(confirmedCtx());
    const result = await handle(
      call(invokeId, 'unifi.device.restart', { site: 'default', mac: MAC.toUpperCase() }),
    );
    expect(s.executor.requestUnifiRestartConfirmation).toHaveBeenCalledWith(
      actor,
      'home',
      'default',
      MAC,
    );
    expect(s.executor.restartUnifiDevice).toHaveBeenCalledWith(
      actor,
      'home',
      'default',
      MAC,
      'tok-secret',
    );
    expect(JSON.stringify(result)).not.toContain('tok-secret');
    expect(await s.auditLog('plugin.executor_invoke')).toMatchObject([
      {
        actor: 'u-op',
        outcome: 'success',
        details: {
          executorAction: 'unifi.device.restart',
          host: 'home',
          site: 'default',
          mac: MAC,
          resourceKind: 'unifi.device',
        },
      },
    ]);
    expect(JSON.stringify(await s.auditLog('plugin.'))).not.toContain('tok-secret');
  });
});

describe('UniFi refusals (permission_denied, audited, executor untouched)', () => {
  async function expectDenied(params: unknown, reason: string, ctx = context()): Promise<void> {
    const { invokeId } = s.broker.begin(ctx);
    (params as { invokeId: string }).invokeId = invokeId;
    const before = executorCalls();
    const count = async () =>
      (await s.auditLog('plugin.executor_invoke')).filter(
        (e) =>
          e.outcome === 'failure' &&
          (e.details as { reason?: string; denied?: boolean }).reason === reason &&
          (e.details as { denied?: boolean }).denied === true,
      ).length;
    const entries = await count();
    expect(await code(handle(params))).toMatchObject({
      code: -32001,
      message: 'permission_denied',
    });
    expect(executorCalls()).toBe(before);
    // Entries of one fake instant have no stable order, so count per reason.
    expect(await count()).toBe(entries + 1);
  }

  it('another endpoint', async () => {
    await expectDenied(call('x', 'unifi.site.list', {}, 'other'), 'out_of_scope');
    await expectDenied(
      call('x', 'unifi.device.list', { site: 'default' }, 'other'),
      'out_of_scope',
    );
    await expectDenied(
      call('x', 'unifi.device.restart', { site: 'default', mac: MAC }, 'other'),
      'out_of_scope',
      confirmedCtx(),
    );
  });

  it('another site, and a missing site is invalid_args, never "default"', async () => {
    await expectDenied(call('x', 'unifi.device.list', { site: 'office' }), 'out_of_scope');
    await expectDenied(call('x', 'unifi.client.list', { site: 'office' }), 'out_of_scope');
    await expectDenied(call('x', 'unifi.device.list', {}), 'invalid_args');
    await expectDenied(call('x', 'unifi.client.list', {}), 'invalid_args');
    await expectDenied(
      call('x', 'unifi.device.restart', { mac: MAC }),
      'invalid_args',
      confirmedCtx(),
    );
    await expectDenied(
      call('x', 'unifi.device.restart', { site: 'office', mac: MAC }),
      'out_of_scope',
      confirmedCtx(),
    );
  });

  it('a foreign device, or a missing mac', async () => {
    await expectDenied(
      call('x', 'unifi.device.restart', { site: 'default', mac: 'aa:bb:cc:dd:ee:02' }),
      'out_of_scope',
      confirmedCtx(),
    );
    await expectDenied(
      call('x', 'unifi.device.restart', { site: 'default' }),
      'invalid_args',
      confirmedCtx(),
    );
  });

  it('restart without confirm or for a non-destructive invoke; no token is requested', async () => {
    for (const ctx of [context(), context({ destructive: true }), context({ confirmed: true })]) {
      await expectDenied(
        call('x', 'unifi.device.restart', { site: 'default', mac: MAC }),
        'confirmation_missing',
        ctx,
      );
    }
    expect(s.executor.requestUnifiRestartConfirmation).not.toHaveBeenCalled();
    expect(s.executor.restartUnifiDevice).not.toHaveBeenCalled();
  });

  it('the wrong resource kind and Docker actions on a unifi.device', async () => {
    await expectDenied(
      call('x', 'unifi.device.list', { site: 'default' }),
      'resource_without_host',
      context({ resourceKind: 'fake.box' }),
    );
    await expectDenied(
      call('x', 'unifi.device.list', { site: 'default' }),
      'out_of_scope',
      context({ resourceKind: 'docker.container', resourceId: 'home:c1' }),
    );
    await expectDenied(call('x', 'docker.container.list', {}), 'out_of_scope');
    await expectDenied(call('x', 'docker.container.start', { id: 'c1' }), 'out_of_scope');
    await expectDenied(
      call('x', 'unifi.site.list'),
      'resource_without_host',
      context({ resourceId: 'home:default:nope' }),
    );
  });

  it('foreign argument families are invalid params', async () => {
    const { invokeId } = s.broker.begin(context());
    for (const params of [
      call(invokeId, 'unifi.device.list', { site: 'default', id: 'c1' }),
      call(invokeId, 'docker.container.list', { site: 'default' }),
      call(invokeId, 'unifi.device.restart', { site: 'default', mac: 'nope' }),
    ]) {
      expect(await code(handle(params))).toMatchObject({ code: -32602 });
    }
    expect(executorCalls()).toBe(0);
  });

  it('call limit and deadline also apply', async () => {
    const { invokeId } = s.broker.begin(context());
    for (let i = 0; i < MAX_EXECUTOR_CALLS_PER_INVOKE; i++) {
      await handle(call(invokeId, 'unifi.site.list'));
    }
    expect(await code(handle(call(invokeId, 'unifi.site.list')))).toMatchObject({ code: -32002 });
    const late = s.broker.begin(context({ deadline: s.time.now().getTime() - 1 }));
    expect(await code(handle(call(late.invokeId, 'unifi.site.list')))).toMatchObject({
      code: -32003,
    });
  });
});

describe('UniFi executor errors', () => {
  it('maps failures to executor_error:<code>, audits restart failures, hides the token', async () => {
    const { invokeId } = s.broker.begin(confirmedCtx());
    s.executor.restartUnifiDevice.mockRejectedValueOnce(
      new ExecutorActionError('confirmation_invalid'),
    );
    const failed = await code(
      handle(call(invokeId, 'unifi.device.restart', { site: 'default', mac: MAC })),
    );
    expect(failed).toMatchObject({ code: -32010, message: 'executor_error:confirmation_invalid' });
    s.executor.listUnifiDevices.mockRejectedValueOnce(new Error('dial tcp 10.0.0.5:443 refused'));
    const second = await code(handle(call(invokeId, 'unifi.device.list', { site: 'default' })));
    expect(second.message).toBe('executor_error:executor_unavailable');
    expect(JSON.stringify([failed, second])).not.toMatch(/tok-secret|10\.0\.0\.5/);
    expect(await s.auditLog('plugin.executor_invoke')).toMatchObject([
      { outcome: 'failure', details: { error: 'confirmation_invalid', mac: MAC } },
    ]);
    expect(JSON.stringify(await s.auditLog('plugin.'))).not.toContain('tok-secret');
  });
});

describe('through the plugin process', () => {
  it('never shows the plugin the token', async () => {
    const replies: unknown[] = [];
    s.spawner.last('unifi').behavior.invoke = async (params, core) => {
      replies.push(
        await core('core.executor.invoke', {
          invokeId: params.invokeId,
          action: 'unifi.device.restart',
          host: 'home',
          args: { site: 'default', mac: MAC },
        }),
      );
      return { data: {} };
    };
    await s.actions.invoke(actor as never, 'unifi.device', `home:default:${MAC}`, 'restart', {
      confirm: true,
    });
    expect(replies).toMatchObject([{ result: { action: 'restart' } }]);
    expect(JSON.stringify(replies)).not.toContain('tok-secret');
    expect(s.executor.restartUnifiDevice).toHaveBeenCalledTimes(1);
  });
});
