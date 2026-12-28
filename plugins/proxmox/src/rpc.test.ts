import { describe, expect, it, vi } from 'vitest';
import { PluginServer } from './rpc.js';

function setup(opts: { maxMessageBytes?: number } = {}) {
  const out: Record<string, unknown>[] = [];
  const onExit = vi.fn();
  const timers: (() => void)[] = [];
  const server = new PluginServer({
    pluginId: 'proxmox',
    write: (line) => out.push(JSON.parse(line) as Record<string, unknown>),
    onExit,
    setTimer: (fn) => timers.push(fn),
    clearTimer: () => undefined,
    ...opts,
  });
  const send = async (message: unknown) => {
    server.receive(
      Buffer.from(`${typeof message === 'string' ? message : JSON.stringify(message)}\n`),
    );
    await new Promise((r) => setImmediate(r));
  };
  return { server, out, send, onExit, timers };
}

const req = (id: number | string, method: string, params?: unknown) => ({
  jsonrpc: '2.0',
  id,
  method,
  params,
});

describe('PluginServer', () => {
  it('answers the handshake', async () => {
    const { send, out } = setup();
    await send(
      req(1, 'core.handshake', { protocolVersion: 3, manifestVersion: 1, pluginId: 'proxmox' }),
    );
    expect(out[0]).toEqual({
      jsonrpc: '2.0',
      id: 1,
      result: { protocolVersion: 3, manifestVersion: 1, pluginId: 'proxmox' },
    });
  });

  it('rejects a wrong protocol version and a foreign plugin id', async () => {
    const { send, out } = setup();
    await send(
      req(1, 'core.handshake', { protocolVersion: 1, manifestVersion: 1, pluginId: 'proxmox' }),
    );
    await send(
      req(2, 'core.handshake', { protocolVersion: 3, manifestVersion: 1, pluginId: 'other' }),
    );
    expect(out.map((m) => (m['error'] as { code: number }).code)).toEqual([-32602, -32602]);
  });

  it('answers health and unknown methods', async () => {
    const { send, out } = setup();
    await send(req(1, 'core.health'));
    await send(req(2, 'core.executor.invoke', {}));
    expect(out[0]).toMatchObject({ result: { status: 'ok' } });
    expect(out[1]).toMatchObject({ id: 2, error: { code: -32601 } });
  });

  it('exits after core.shutdown', async () => {
    const { send, out, onExit } = setup();
    await send(req(1, 'core.shutdown'));
    expect(out[0]).toMatchObject({ id: 1, result: null });
    expect(onExit).toHaveBeenCalledOnce();
  });

  it('exits when stdin ends', () => {
    const { server, onExit } = setup();
    server.end();
    expect(onExit).toHaveBeenCalledOnce();
  });

  it('answers invalid JSON and invalid messages with an error', async () => {
    const { send, out } = setup();
    await send('{nope');
    await send({ jsonrpc: '1.0', id: 1, method: 'core.health' });
    await send(req(3, 'plugin.invoke', { action: 'start' }));
    expect(out.map((m) => (m['error'] as { code: number }).code)).toEqual([-32700, -32600, -32602]);
  });

  it('closes on an oversized message', async () => {
    const { server, out, onExit } = setup({ maxMessageBytes: 100 });
    server.receive(Buffer.alloc(150, 0x61));
    expect(out[0]).toMatchObject({ error: { code: -32600 } });
    expect(onExit).toHaveBeenCalledOnce();
  });

  it('runs plugin.invoke through core.executor.invoke', async () => {
    const { send, out } = setup();
    await send(
      req(5, 'plugin.invoke', {
        invokeId: 'inv-1',
        action: 'stop',
        resourceKind: 'proxmox.guest',
        resourceId: 'pve:node1:lxc:101',
        input: {},
      }),
    );
    expect(out[0]).toMatchObject({
      method: 'core.executor.invoke',
      params: {
        invokeId: 'inv-1',
        action: 'proxmox.guest.stop',
        host: 'pve',
        args: { node: 'node1', type: 'lxc', vmid: 101 },
      },
    });
    const callId = out[0]?.['id'] as string;
    await send({
      jsonrpc: '2.0',
      id: callId,
      result: { vmid: 101, node: 'node1', type: 'lxc', action: 'stop', status: 'completed' },
    });
    expect(out[1]).toEqual({
      jsonrpc: '2.0',
      id: 5,
      result: { data: { vmid: 101, action: 'stop', status: 'completed' } },
    });
  });

  it('maps a core error answer to a stable error', async () => {
    const { send, out } = setup();
    await send(
      req(5, 'plugin.invoke', {
        invokeId: 'inv-1',
        action: 'stop',
        resourceKind: 'proxmox.guest',
        resourceId: 'pve:node1:lxc:101',
        input: {},
      }),
    );
    await send({
      jsonrpc: '2.0',
      id: out[0]?.['id'],
      error: { code: -32001, message: 'permission_denied' },
    });
    expect(out[1]).toMatchObject({ id: 5, error: { code: -32001, message: 'permission_denied' } });
  });

  it('times out an unanswered executor call', async () => {
    const { send, out, timers } = setup();
    await send(
      req(5, 'plugin.invoke', {
        invokeId: 'inv-1',
        action: 'start',
        resourceKind: 'proxmox.guest',
        resourceId: 'pve:node1:lxc:101',
        input: {},
      }),
    );
    timers[0]?.();
    await new Promise((r) => setImmediate(r));
    expect(out[1]).toMatchObject({ id: 5, error: { code: -32020, message: 'upstream_timeout' } });
  });
});
