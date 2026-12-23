import { describe, expect, it, vi } from 'vitest';
import { handleInvoke, handleList } from './actions.js';
import { DockerExecutorClient, type ExecutorCall } from './executor.js';
import type { InvokeParams } from './protocol.js';

function setup() {
  const caller = vi.fn(async (call: ExecutorCall) => ({
    id: call.args.id ?? '',
    action: call.action.split('.').pop() ?? '',
    state: 'running',
  }));
  return { caller, client: new DockerExecutorClient(caller) };
}

const params = (over: Partial<InvokeParams> = {}): InvokeParams => ({
  invokeId: 'inv-1',
  action: 'start',
  resourceKind: 'docker.container',
  resourceId: 'h1:web',
  input: {},
  ...over,
});

describe('handleInvoke', () => {
  it.each(['start', 'stop', 'restart'])('runs %s on the container of the host', async (action) => {
    const { caller, client } = setup();
    await expect(handleInvoke(client, params({ action }))).resolves.toEqual({
      data: { id: 'web', action, state: 'running' },
    });
    expect(caller).toHaveBeenCalledWith({
      invokeId: 'inv-1',
      action: `docker.container.${action}`,
      host: 'h1',
      args: { id: 'web' },
    });
  });

  it.each([
    ['wrong resource kind', { resourceKind: 'docker.host' }],
    ['non-empty input', { input: { force: true } }],
    ['unknown action', { action: 'remove' }],
    ['list is no plugin.invoke action', { action: 'list' }],
    ['invalid resource id', { resourceId: 'web' }],
  ])('rejects %s without an executor call', async (_name, over) => {
    const { caller, client } = setup();
    await expect(handleInvoke(client, params(over))).rejects.toMatchObject({ name: 'PluginError' });
    expect(caller).not.toHaveBeenCalled();
  });

  it('propagates executor errors with a stable code', async () => {
    const caller = vi.fn(async () => {
      throw new Error('socket /var/run/docker.sock refused');
    });
    await expect(handleInvoke(new DockerExecutorClient(caller), params())).rejects.toMatchObject({
      code: -32603,
      message: 'Internal error',
    });
  });
});

describe('handleList', () => {
  const listParams = (filter?: { host?: string; all?: boolean }) => ({
    invokeId: 'inv-1',
    kind: 'docker.container',
    ...(filter ? { filter } : {}),
  });

  it('maps containers to the manifest columns and prefixes ids with the host', async () => {
    const caller = vi.fn(async () => ({
      containers: [
        {
          id: 'abc123',
          name: 'web',
          image: 'nginx',
          state: 'running',
          status: 'Up 2 hours',
          created: 'x',
          ports: null,
          labels: null,
        },
      ],
    }));
    await expect(
      handleList(new DockerExecutorClient(caller), listParams({ host: 'h1', all: true })),
    ).resolves.toEqual({
      items: [
        { id: 'h1:abc123', name: 'web', image: 'nginx', state: 'running', status: 'Up 2 hours' },
      ],
    });
    expect(caller).toHaveBeenCalledWith({
      invokeId: 'inv-1',
      action: 'docker.container.list',
      host: 'h1',
      args: { all: true },
    });
  });

  it('is empty without a host and calls nothing', async () => {
    const { caller, client } = setup();
    await expect(handleList(client, listParams())).resolves.toEqual({ items: [] });
    expect(caller).not.toHaveBeenCalled();
  });

  it('rejects other resource kinds', async () => {
    const { caller, client } = setup();
    await expect(
      handleList(client, { ...listParams({ host: 'h1' }), kind: 'docker.host' }),
    ).rejects.toMatchObject({ name: 'PluginError' });
    expect(caller).not.toHaveBeenCalled();
  });
});
