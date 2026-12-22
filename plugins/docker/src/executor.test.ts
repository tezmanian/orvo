import { describe, expect, it, vi } from 'vitest';
import {
  CoreRpcError,
  CoreTimeoutError,
  DockerExecutorClient,
  type ExecutorCall,
  PluginError,
  parseContainerResource,
} from './executor.js';

const summary = {
  id: 'abc',
  name: 'web',
  image: 'nginx',
  state: 'running',
  status: 'Up',
  created: '2026-01-01T00:00:00Z',
  ports: null,
  labels: null,
};
const detail = {
  id: 'abc',
  name: 'web',
  image: 'nginx',
  created: '2026-01-01T00:00:00Z',
  state: { status: 'running', running: true, paused: false, exitCode: 0 },
};

function client(reply: unknown | (() => Promise<unknown>)) {
  const caller = vi.fn(async (_call: ExecutorCall) =>
    typeof reply === 'function' ? await (reply as () => Promise<unknown>)() : reply,
  );
  return { caller, client: new DockerExecutorClient(caller) };
}

describe('DockerExecutorClient', () => {
  it('lists containers and normalises null fields', async () => {
    const { caller, client: c } = client({ containers: [summary] });
    const result = await c.listContainers('inv-1', 'h1', true);
    expect(result.containers[0]).toMatchObject({ id: 'abc', ports: [], labels: {} });
    expect(caller).toHaveBeenCalledWith({
      invokeId: 'inv-1',
      action: 'docker.container.list',
      host: 'h1',
      args: { all: true },
    });
  });

  it('treats a null container list as empty', async () => {
    const { client: c } = client({ containers: null });
    expect((await c.listContainers('i', 'h1')).containers).toEqual([]);
  });

  it('inspects a container', async () => {
    const { caller, client: c } = client(detail);
    expect((await c.inspectContainer('i', 'h1', 'web')).state.running).toBe(true);
    expect(caller.mock.calls[0]?.[0]).toMatchObject({
      action: 'docker.container.inspect',
      args: { id: 'web' },
    });
  });

  it.each([
    ['startContainer', 'docker.container.start'],
    ['stopContainer', 'docker.container.stop'],
    ['restartContainer', 'docker.container.restart'],
  ] as const)('%s calls %s', async (method, action) => {
    const { caller, client: c } = client({ id: 'web', action: 'x', state: 'running' });
    await expect(c[method]('i', 'h1', 'web')).resolves.toEqual({
      id: 'web',
      action: 'x',
      state: 'running',
    });
    expect(caller).toHaveBeenCalledWith({ invokeId: 'i', action, host: 'h1', args: { id: 'web' } });
  });

  it('rejects an invalid upstream response with a stable code', async () => {
    const { client: c } = client({ id: 1, secret: 'leak' });
    const error = await c.startContainer('i', 'h1', 'web').catch((e: unknown) => e);
    expect(error).toMatchObject({ code: -32021, message: 'invalid_upstream_response' });
    await expect(
      client({ containers: 'x' }).client.listContainers('i', 'h1'),
    ).rejects.toBeInstanceOf(PluginError);
    await expect(client({}).client.inspectContainer('i', 'h1', 'web')).rejects.toBeInstanceOf(
      PluginError,
    );
  });

  it('maps core errors without raw text', async () => {
    const failing = (code: number, message: string) =>
      client(async () => {
        throw new CoreRpcError(code, message);
      }).client.stopContainer('i', 'h1', 'web');
    await expect(failing(-32001, 'permission_denied')).rejects.toMatchObject({
      code: -32001,
      message: 'permission_denied',
    });
    await expect(failing(-32010, 'executor_error:not_found')).rejects.toMatchObject({
      message: 'executor_error:not_found',
    });
    await expect(failing(-32010, 'executor_error:bad token=SECRET')).rejects.toMatchObject({
      message: 'executor_error',
    });
    await expect(failing(-32003, 'invoke_expired')).rejects.toMatchObject({ code: -32003 });
    await expect(failing(-32002, 'whatever')).rejects.toMatchObject({ message: 'rate_limited' });
    await expect(failing(-1, 'boom /etc/passwd')).rejects.toMatchObject({
      code: -32603,
      message: 'Internal error',
    });
  });

  it('maps a timeout', async () => {
    const { client: c } = client(async () => {
      throw new CoreTimeoutError();
    });
    await expect(c.listContainers('i', 'h1')).rejects.toMatchObject({ code: -32020 });
  });
});

describe('parseContainerResource', () => {
  it('splits host and container', () => {
    expect(parseContainerResource('h1:web-1')).toEqual({ host: 'h1', container: 'web-1' });
  });
  it.each(['web', ':web', 'h1:', 'h 1:web', 'h1:-web', 'h1:a:b'])('rejects %s', (id) => {
    expect(() => parseContainerResource(id)).toThrow(PluginError);
  });
});
