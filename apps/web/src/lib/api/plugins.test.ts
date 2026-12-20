import { describe, expect, it, vi } from 'vitest';
import { ApiClient } from './client';
import { ApiError, describePluginError, NetworkError, ResponseValidationError } from './errors';
import { createPluginsApi } from './plugins';

const plugin = {
  id: 'fake',
  pluginId: 'fake',
  name: 'Fake',
  version: '1.0.0',
  state: 'pending-approval',
  requestedPermissions: ['container.exec'],
  approvedPermissions: null,
  errors: [],
  path: 'fake',
  missing: false,
  note: null,
  discoveredAt: '2026-12-18T10:00:00Z',
  updatedAt: '2026-12-18T10:00:00Z',
  runtime: { status: 'stopped', restartCount: 0, lastError: null, nextRetryAt: null },
};

function setup(responses: (Response | Error)[]) {
  const fetchMock = vi.fn<typeof fetch>();
  for (const r of responses) {
    if (r instanceof Error) fetchMock.mockRejectedValueOnce(r);
    else fetchMock.mockResolvedValueOnce(r);
  }
  const client = new ApiClient({ fetch: fetchMock });
  client.setCsrfToken('csrf');
  return { api: createPluginsApi(client), fetchMock };
}

const json = (body: unknown, status = 200) =>
  new Response(JSON.stringify(body), { status, headers: { 'content-type': 'application/json' } });

function call(fetchMock: ReturnType<typeof vi.fn<typeof fetch>>) {
  const [url, init] = fetchMock.mock.calls[0]!;
  const headers = new Headers(init?.headers);
  return {
    url: String(url),
    method: init?.method,
    csrf: headers.get('x-csrf-token'),
    body: init?.body ? JSON.parse(String(init.body)) : undefined,
  };
}

describe('plugins API client', () => {
  it('lists plugins and strips unknown fields', async () => {
    const { api, fetchMock } = setup([json({ plugins: [{ ...plugin, manifest: { x: 1 } }] })]);
    await expect(api.list()).resolves.toEqual({ plugins: [plugin] });
    expect(call(fetchMock)).toMatchObject({ url: '/api/plugins', method: 'GET' });
  });

  it('rescans with POST /plugins/rescan', async () => {
    const { api, fetchMock } = setup([json({ plugins: [] })]);
    await api.rescan();
    expect(call(fetchMock)).toEqual({
      url: '/api/plugins/rescan',
      method: 'POST',
      csrf: 'csrf',
      body: {},
    });
  });

  it('approves with exactly the given permission set', async () => {
    const { api, fetchMock } = setup([json({ ...plugin, state: 'approved' })]);
    await expect(api.approve('fake', ['container.exec'])).resolves.toMatchObject({
      state: 'approved',
    });
    expect(call(fetchMock)).toEqual({
      url: '/api/plugins/fake/approve',
      method: 'POST',
      csrf: 'csrf',
      body: { permissions: ['container.exec'] },
    });
  });

  it.each(['deny', 'enable', 'disable'] as const)('%s posts an empty body', async (name) => {
    const { api, fetchMock } = setup([json(plugin)]);
    await api[name]('a/b');
    expect(call(fetchMock)).toEqual({
      url: `/api/plugins/a%2Fb/${name}`,
      method: 'POST',
      csrf: 'csrf',
      body: {},
    });
  });

  it('rejects malformed responses', async () => {
    const { api } = setup([json({ plugins: [{ ...plugin, state: 'weird' }] })]);
    await expect(api.list()).rejects.toBeInstanceOf(ResponseValidationError);
  });

  it('maps errors to fixed texts', async () => {
    const { api } = setup([
      json({ code: 'forbidden', message: 'secret detail' }, 403),
      json({ code: 'not_found' }, 404),
      json({ code: 'conflict', message: 'secret detail' }, 409),
      new TypeError('offline'),
    ]);
    const texts: string[] = [];
    for (let i = 0; i < 4; i++) {
      texts.push(await api.enable('fake').then(() => '', describePluginError));
    }
    expect(texts[0]).toBe('You are not allowed to manage plugins.');
    expect(texts[1]).toContain('no longer exists');
    expect(texts[2]).toContain('Reload the list');
    expect(texts[3]).toContain('cannot be reached');
    expect(texts.join()).not.toContain('secret detail');
  });

  it('describes API and network errors directly', () => {
    expect(describePluginError(new ApiError(400, 'invalid_request'))).toBe(
      'The request was invalid.',
    );
    expect(describePluginError(new NetworkError())).toContain('cannot be reached');
  });
});
