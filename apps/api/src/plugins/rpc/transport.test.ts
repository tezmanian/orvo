import { describe, expect, it } from 'vitest';
import { FakeChannel, FakeTime } from '../test-support.js';
import { PROTOCOL_VERSION } from './protocol.js';
import { type RpcError, RpcTransport, performHandshake } from './transport.js';

function setup(max = 1024) {
  const time = new FakeTime();
  const channel = new FakeChannel();
  const transport = new RpcTransport(channel, time, {
    maxMessageBytes: max,
    requestTimeoutMs: 1000,
  });
  const closed: (RpcError | undefined)[] = [];
  transport.onClose((reason) => closed.push(reason));
  return { time, channel, transport, closed };
}

const line = (value: unknown): string => JSON.stringify(value) + '\n';
const lastSent = (c: FakeChannel): { id: number; method: string } =>
  JSON.parse(c.sent[c.sent.length - 1] as string);

describe('RpcTransport', () => {
  it('matches a response to its request by id', async () => {
    const { channel, transport } = setup();
    const promise = transport.request('core.health');
    const { id } = lastSent(channel);
    channel.fromPlugin(line({ jsonrpc: '2.0', id, result: { status: 'ok' } }));
    await expect(promise).resolves.toEqual({ status: 'ok' });
  });

  it('handles a message split over several chunks', async () => {
    const { channel, transport } = setup();
    const promise = transport.request('core.health');
    const text = line({ jsonrpc: '2.0', id: lastSent(channel).id, result: 1 });
    channel.fromPlugin(text.slice(0, 7));
    channel.fromPlugin(text.slice(7));
    await expect(promise).resolves.toBe(1);
  });

  it('rejects a message above the limit, closes the connection and fails open requests', async () => {
    const { channel, transport, closed } = setup(100);
    const promise = transport.request('core.health');
    channel.fromPlugin('x'.repeat(101)); // no newline yet: the limit applies while buffering
    await expect(promise).rejects.toMatchObject({ kind: 'message_too_large' });
    expect(channel.closed).toBe(true);
    expect(transport.isClosed).toBe(true);
    expect(closed[0]?.kind).toBe('message_too_large');
  });

  it('rejects a complete line above the limit', () => {
    const { channel, closed } = setup(100);
    channel.fromPlugin(line({ jsonrpc: '2.0', id: 1, result: 'y'.repeat(200) }));
    expect(closed[0]?.kind).toBe('message_too_large');
  });

  it('closes on broken JSON', () => {
    const { channel, closed } = setup();
    channel.fromPlugin('{not json\n');
    expect(closed[0]?.kind).toBe('invalid_json');
    expect(channel.closed).toBe(true);
  });

  it.each([
    ['wrong jsonrpc version', { jsonrpc: '1.0', id: 1, result: 1 }],
    ['neither method nor result', { jsonrpc: '2.0', id: 1 }],
    ['not an object', [1, 2]],
  ])('closes on a schema violation: %s', (_n, value) => {
    const { channel, closed } = setup();
    channel.fromPlugin(line(value));
    expect(closed[0]?.kind).toBe('invalid_message');
  });

  it('answers requests from the plugin with method not found', () => {
    const { channel, transport } = setup();
    channel.fromPlugin(line({ jsonrpc: '2.0', id: 7, method: 'exec', params: { cmd: 'id' } }));
    expect(JSON.parse(channel.sent[0] as string)).toEqual({
      jsonrpc: '2.0',
      id: 7,
      error: { code: -32601, message: 'Method not found' },
    });
    expect(transport.isClosed).toBe(false);
  });

  it('times out a request using the injected scheduler', async () => {
    const { time, transport } = setup();
    const promise = transport.request('core.health');
    const result = promise.catch((e: RpcError) => e.kind);
    await time.advance(999);
    expect(time.pendingTimers).toBe(1);
    await time.advance(1);
    await expect(result).resolves.toBe('timeout');
    expect(time.pendingTimers).toBe(0);
  });

  it('ignores a late response to a timed-out request', async () => {
    const { time, channel, transport } = setup();
    const promise = transport.request('core.health').catch(() => 'timeout');
    const { id } = lastSent(channel);
    await time.advance(1000);
    await promise;
    channel.fromPlugin(line({ jsonrpc: '2.0', id, result: 1 }));
    expect(transport.isClosed).toBe(false);
  });

  it('fails open requests when the channel closes', async () => {
    const { channel, transport } = setup();
    const promise = transport.request('core.health');
    channel.end();
    await expect(promise).rejects.toMatchObject({ kind: 'closed' });
  });

  it('maps an error response to a remote_error', async () => {
    const { channel, transport } = setup();
    const promise = transport.request('core.health');
    channel.fromPlugin(
      line({ jsonrpc: '2.0', id: lastSent(channel).id, error: { code: -1, message: 'boom' } }),
    );
    await expect(promise).rejects.toMatchObject({ kind: 'remote_error', code: -1 });
  });
});

describe('performHandshake', () => {
  const manifest = { id: 'fake-provider', manifestVersion: 1 } as const;

  async function handshake(answer: unknown, m: { id: string; manifestVersion: number } = manifest) {
    const { channel, transport } = setup();
    const promise = performHandshake(transport, m as never);
    const sent = lastSent(channel);
    channel.fromPlugin(line({ jsonrpc: '2.0', id: sent.id, result: answer }));
    return { promise, sent: JSON.parse(channel.sent[0] as string) as Record<string, unknown> };
  }

  it('succeeds with matching versions and sends the core versions', async () => {
    const { promise, sent } = await handshake({
      protocolVersion: PROTOCOL_VERSION,
      manifestVersion: 1,
      pluginId: 'fake-provider',
    });
    await expect(promise).resolves.toMatchObject({ pluginId: 'fake-provider' });
    expect(sent).toMatchObject({
      method: 'core.handshake',
      params: { protocolVersion: PROTOCOL_VERSION, manifestVersion: 1 },
    });
  });

  it.each([
    [
      'wrong protocol version',
      { protocolVersion: 99, manifestVersion: 1, pluginId: 'fake-provider' },
    ],
    [
      'wrong manifest version',
      { protocolVersion: 1, manifestVersion: 2, pluginId: 'fake-provider' },
    ],
    ['wrong plugin id', { protocolVersion: 1, manifestVersion: 1, pluginId: 'other' }],
    ['malformed answer', { hello: true }],
  ])('fails on %s', async (_n, answer) => {
    const { promise } = await handshake(answer);
    await expect(promise).rejects.toMatchObject({ kind: 'handshake_failed' });
  });

  it('fails if the manifest version is not supported by the core', async () => {
    const { channel, transport } = setup();
    await expect(
      performHandshake(transport, { id: 'x', manifestVersion: 7 } as never),
    ).rejects.toMatchObject({ kind: 'handshake_failed' });
    expect(channel.sent).toHaveLength(0);
  });
});
