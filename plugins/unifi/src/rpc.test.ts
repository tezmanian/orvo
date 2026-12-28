import { describe, expect, it } from 'vitest';
import { MAX_MESSAGE_BYTES, RpcError, RpcPeer } from './rpc.js';

function setup(onInvoke = async () => ({ data: {} }), onShutdown = () => {}) {
  const out: Record<string, unknown>[] = [];
  const peer = new RpcPeer({
    write: (line) => out.push(JSON.parse(line) as Record<string, unknown>),
    onInvoke,
    onShutdown,
  });
  return { peer, out };
}
const req = (method: string, params?: unknown) =>
  JSON.stringify({ jsonrpc: '2.0', id: 1, method, params });

describe('rpc', () => {
  it('answers the handshake with protocol 3', async () => {
    const { peer, out } = setup();
    await peer.handleLine(
      req('core.handshake', { protocolVersion: 3, manifestVersion: 1, pluginId: 'unifi' }),
    );
    expect(out[0]).toMatchObject({
      id: 1,
      result: { protocolVersion: 3, manifestVersion: 1, pluginId: 'unifi' },
    });
  });

  it('rejects another protocol version', async () => {
    const { peer, out } = setup();
    await peer.handleLine(
      req('core.handshake', { protocolVersion: 1, manifestVersion: 1, pluginId: 'unifi' }),
    );
    expect(out[0]).toMatchObject({ id: 1, error: { code: -32602 } });
  });

  it('answers health and calls onShutdown', async () => {
    let down = false;
    const { peer, out } = setup(undefined, () => (down = true));
    await peer.handleLine(req('core.health'));
    await peer.handleLine(req('core.shutdown'));
    expect(out[0]).toMatchObject({ result: { status: 'ok' } });
    expect(down).toBe(true);
  });

  it('answers unknown methods with METHOD_NOT_FOUND', async () => {
    const { peer, out } = setup();
    await peer.handleLine(req('core.exec', {}));
    expect(out[0]).toMatchObject({ error: { code: -32601 } });
  });

  it('answers invalid JSON and oversized messages without crashing', async () => {
    const { peer, out } = setup();
    await peer.handleLine('{ nope');
    await peer.handleLine('x'.repeat(MAX_MESSAGE_BYTES + 1));
    await peer.handleLine(JSON.stringify({ jsonrpc: '1.0', method: 'x' }));
    expect(out.map((o) => (o.error as { code: number }).code)).toEqual([-32700, -32600, -32600]);
  });

  it('hides handler errors that are not RpcErrors', async () => {
    const { peer, out } = setup(async () => {
      throw new Error('secret detail');
    });
    await peer.handleLine(req('plugin.invoke', {}));
    expect(JSON.stringify(out[0])).not.toContain('secret');
    expect(out[0]).toMatchObject({ error: { code: -32603 } });
  });

  it('passes RpcErrors of handlers on', async () => {
    const { peer, out } = setup(async () => {
      throw new RpcError(-32001, 'denied');
    });
    await peer.handleLine(req('plugin.invoke', {}));
    expect(out[0]).toMatchObject({ error: { code: -32001, message: 'denied' } });
  });

  it('correlates responses to plugin -> core requests', async () => {
    const { peer, out } = setup();
    const pending = peer.request('core.executor.invoke', { a: 1 });
    const sent = out[0] as { id: number };
    await peer.handleLine(JSON.stringify({ jsonrpc: '2.0', id: sent.id, result: { ok: true } }));
    await expect(pending).resolves.toEqual({ ok: true });
  });
});
