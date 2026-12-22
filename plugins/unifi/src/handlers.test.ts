import { describe, expect, it } from 'vitest';
import { handleInvoke, parseDeviceId } from './handlers.js';
import { RpcError, type CoreChannel } from './rpc.js';

const ID = 'home:default:aa:bb:cc:dd:ee:ff';
const invoke = (action: string, resourceId = ID, resourceKind = 'unifi.device') => ({
  invokeId: 'inv-1',
  action,
  resourceKind,
  resourceId,
  input: {},
});

function core(result: unknown = {}, fail?: RpcError) {
  const calls: { method: string; params: Record<string, unknown> }[] = [];
  const channel: CoreChannel = {
    request: async (method, params) => {
      calls.push({ method, params: params as Record<string, unknown> });
      if (fail) throw fail;
      return result;
    },
  };
  return { channel, calls };
}

describe('handlers', () => {
  it('site.list calls only unifi.site.list on the endpoint', async () => {
    const c = core({ sites: [{ id: 's', name: 'default' }] });
    const res = (await handleInvoke(invoke('site.list'), c.channel)) as {
      data: { rows: unknown[] };
    };
    expect(c.calls).toEqual([
      {
        method: 'core.executor.invoke',
        params: { invokeId: 'inv-1', action: 'unifi.site.list', host: 'home', args: {} },
      },
    ]);
    expect(res.data.rows).toHaveLength(1);
  });

  it('device.list and client.list use host and site of the resource id', async () => {
    const c = core({
      devices: [{ name: 'AP', mac: 'aa:bb:cc:dd:ee:01' }],
      clients: [{ name: 'PC' }],
    });
    const dev = (await handleInvoke(invoke('device.list'), c.channel)) as {
      data: { rows: { id: string }[] };
    };
    await handleInvoke(invoke('client.list'), c.channel);
    expect(c.calls.map((x) => [x.params.action, x.params.host, x.params.args])).toEqual([
      ['unifi.device.list', 'home', { site: 'default' }],
      ['unifi.client.list', 'home', { site: 'default' }],
    ]);
    expect(dev.data.rows[0]?.id).toBe('home:default:aa:bb:cc:dd:ee:01');
  });

  it('restart sends exactly one unifi.device.restart with site and mac, no token', async () => {
    const c = core({ ok: true });
    await handleInvoke(invoke('restart'), c.channel);
    expect(c.calls).toHaveLength(1);
    expect(c.calls[0]?.params).toEqual({
      invokeId: 'inv-1',
      action: 'unifi.device.restart',
      host: 'home',
      args: { site: 'default', mac: 'aa:bb:cc:dd:ee:ff' },
    });
    expect(JSON.stringify(c.calls)).not.toMatch(/token/i);
  });

  it('restart without confirmation is refused by the core and the refusal is passed on', async () => {
    const c = core({}, new RpcError(-32001, 'permission_denied'));
    await expect(handleInvoke(invoke('restart'), c.channel)).rejects.toMatchObject({
      code: -32001,
    });
  });

  it('passes executor errors on with a fixed message, without upstream text', async () => {
    const c = core(
      {},
      new RpcError(-32010, 'executor_error:upstream_error https://10.0.0.1 secret'),
    );
    const error = await handleInvoke(invoke('device.list'), c.channel).catch((e: unknown) => e);
    expect(error).toMatchObject({ code: -32010, message: 'Executor call failed' });
    expect(JSON.stringify(error)).not.toContain('secret');
  });

  it('rejects wrong resources, unknown actions and bad params without calling the core', async () => {
    const c = core();
    await expect(
      handleInvoke(invoke('restart', ID, 'docker.container'), c.channel),
    ).rejects.toMatchObject({ code: -32602 });
    await expect(
      handleInvoke(invoke('restart', 'home:default:nope'), c.channel),
    ).rejects.toMatchObject({ code: -32602 });
    await expect(handleInvoke(invoke('exec'), c.channel)).rejects.toMatchObject({ code: -32601 });
    await expect(handleInvoke({ foo: 1 }, c.channel)).rejects.toMatchObject({ code: -32602 });
    expect(c.calls).toEqual([]);
  });

  it('parses device ids', () => {
    expect(parseDeviceId(ID)).toEqual({
      endpoint: 'home',
      site: 'default',
      mac: 'aa:bb:cc:dd:ee:ff',
    });
    expect(parseDeviceId('a:b:c')).toBeUndefined();
  });
});
