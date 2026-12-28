import 'reflect-metadata';
import { afterEach, beforeEach, describe, expect, it } from 'vitest';
import { type ListParams, MAX_RESOURCE_LIST_BYTES } from './rpc/protocol.js';
import { LIST_TIMEOUT_MS } from './resource-list.service.js';
import { listerManifest, PluginStack } from './test-support.js';

let s: PluginStack;
const viewer = { id: 'u-view', role: 'viewer' } as const;

beforeEach(async () => {
  s = await new PluginStack().start({ lister: listerManifest() });
  await s.enable('lister');
});
afterEach(() => s.stop());

const answer = (items: unknown) => () => Promise.resolve({ items });
const setList = (fn: unknown) => {
  s.spawner.last('lister').behavior.list = fn as never;
};

async function failure(promise: Promise<unknown>): Promise<{ status: number; code: string }> {
  try {
    await promise;
  } catch (error) {
    const e = error as { getStatus(): number; getResponse(): { code: string } };
    return { status: e.getStatus(), code: e.getResponse().code };
  }
  throw new Error('expected a rejection');
}

describe('list', () => {
  it('returns the items of an enabled, running plugin', async () => {
    const seen: ListParams[] = [];
    setList((params: ListParams) => {
      seen.push(params);
      return Promise.resolve({ items: [{ id: 'a1', name: 'one', state: 'ok' }] });
    });
    await expect(s.resources.list(viewer, 'fake.item', { host: 'h1' })).resolves.toEqual({
      items: [{ id: 'a1', name: 'one', state: 'ok' }],
    });
    expect(seen[0]).toMatchObject({ kind: 'fake.item', filter: { host: 'h1' } });
  });

  it('is empty for an unknown kind', async () => {
    await expect(s.resources.list(viewer, 'nope.kind')).resolves.toEqual({ items: [] });
  });

  it('is empty when the plugin is disabled, stopped or its approval is outdated', async () => {
    setList(answer([{ id: 'a1', name: 'one' }]));
    await s.crash('lister');
    await expect(s.resources.list(viewer, 'fake.item')).resolves.toEqual({ items: [] });
    await s.catalog.disable('lister');
    await s.time.flush();
    await expect(s.resources.list(viewer, 'fake.item')).resolves.toEqual({ items: [] });
  });

  it('is empty when the plugin does not hold resources.read', async () => {
    const stack = await new PluginStack().start({
      lister: listerManifest({ permissions: ['executor.invoke'] }),
    });
    try {
      await stack.enable('lister');
      await expect(stack.resources.list(viewer, 'fake.item')).resolves.toEqual({ items: [] });
    } finally {
      await stack.stop();
    }
  });

  it.each([
    ['unknown column', [{ id: 'a1', name: 'x', secret: 'y' }]],
    ['object value', [{ id: 'a1', name: { nested: 1 } }]],
    ['array value', [{ id: 'a1', name: ['x'] }]],
    ['overlong value', [{ id: 'a1', name: 'x'.repeat(501) }]],
    ['invalid id', [{ id: '../x', name: 'x' }]],
    ['missing id', [{ name: 'x' }]],
  ])('rejects %s with 502 and no plugin text', async (_n, items) => {
    setList(answer(items));
    const result = await failure(s.resources.list(viewer, 'fake.item'));
    expect(result).toEqual({ status: 502, code: 'plugin_error' });
  });

  it('rejects an answer over 32 KiB', async () => {
    const items = Array.from({ length: 100 }, (_, i) => ({
      id: `a${i}`,
      name: 'x'.repeat(400),
    }));
    expect(JSON.stringify({ items }).length).toBeGreaterThan(MAX_RESOURCE_LIST_BYTES);
    setList(answer(items));
    expect(await failure(s.resources.list(viewer, 'fake.item'))).toEqual({
      status: 502,
      code: 'plugin_error',
    });
  });

  it('maps a plugin error to 502 without its text', async () => {
    setList(() => Promise.reject(new Error('SENTINEL-plugin-text')));
    try {
      await s.resources.list(viewer, 'fake.item');
      throw new Error('expected a rejection');
    } catch (error) {
      expect(JSON.stringify((error as { getResponse(): unknown }).getResponse())).not.toContain(
        'SENTINEL',
      );
      expect((error as { getStatus(): number }).getStatus()).toBe(502);
    }
  });

  it('answers 504 on a timeout', async () => {
    setList('hang');
    const pending = failure(s.resources.list(viewer, 'fake.item'));
    await s.time.advance(LIST_TIMEOUT_MS + 1);
    expect(await pending).toEqual({ status: 504, code: 'plugin_timeout' });
  });

  it('ends the read-only context with the call', async () => {
    let invokeId = '';
    let core: ((m: string, p: unknown) => Promise<unknown>) | undefined;
    setList((params: ListParams, c: typeof core) => {
      invokeId = params.invokeId;
      core = c;
      return Promise.resolve({ items: [] });
    });
    await s.resources.list(viewer, 'fake.item');
    const late = (await core?.('core.executor.invoke', {
      invokeId,
      action: 'docker.container.list',
      host: 'h1',
      args: {},
    })) as { error?: { message: string } };
    expect(late.error?.message).toBe('permission_denied');
    expect(s.executor.listContainers).not.toHaveBeenCalled();
  });

  it('lets the plugin read but not write while listing', async () => {
    const results: unknown[] = [];
    setList(async (params: ListParams, core: (m: string, p: unknown) => Promise<unknown>) => {
      const call = (action: string, args: Record<string, unknown>) =>
        core('core.executor.invoke', { invokeId: params.invokeId, action, host: 'h1', args });
      results.push(await call('docker.container.list', {}));
      results.push(await call('docker.container.stop', { id: 'web' }));
      return { items: [] };
    });
    await s.resources.list(viewer, 'fake.item');
    expect(results[0]).toMatchObject({ result: { containers: expect.any(Array) } });
    expect(results[1]).toMatchObject({ error: { message: 'permission_denied' } });
    expect(s.executor.listContainers).toHaveBeenCalledWith(
      { id: 'u-view', role: 'viewer' },
      'h1',
      false,
    );
    expect(s.executor.stopContainer).not.toHaveBeenCalled();
    expect(s.executor.requestConfirmation).not.toHaveBeenCalled();
  });
});
