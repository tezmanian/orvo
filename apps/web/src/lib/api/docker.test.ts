import { describe, expect, it, vi } from 'vitest';
import { ApiClient, CSRF_HEADER } from './client';
import { ApiError, RateLimitedError, ResponseValidationError, describeDockerError } from './errors';
import { InvalidDockerTargetError, createDockerApi } from './docker';
import { containerDetailSchema, containerListSchema, logLineSchema } from './schemas';

type Call = { url: string; init: RequestInit };

function setup(responses: Response[]) {
  const calls: Call[] = [];
  const queue = [...responses];
  const fetchMock = vi.fn(async (url: string, init: RequestInit) => {
    calls.push({ url, init });
    const next = queue.shift();
    if (!next) throw new Error('unexpected request');
    return next;
  });
  const client = new ApiClient({ fetch: fetchMock as unknown as typeof fetch });
  client.setCsrfToken('csrf-1');
  return { api: createDockerApi(client), calls };
}

const json = (body: unknown, status = 200, headers: Record<string, string> = {}) =>
  new Response(JSON.stringify(body), {
    status,
    headers: { 'content-type': 'application/json', ...headers },
  });

const container = {
  id: 'abc123',
  name: 'web',
  image: 'nginx',
  state: 'running',
  status: 'Up 1 hour',
  created: '2026-12-19T08:00:00Z',
  ports: null,
  labels: null,
  extra: 'dropped',
};

describe('schemas', () => {
  it('turns null ports and labels into defaults and drops unknown fields', () => {
    const parsed = containerListSchema.parse({ containers: [container], truncated: true });
    expect(parsed.containers[0]).toEqual({
      id: 'abc123',
      name: 'web',
      image: 'nginx',
      state: 'running',
      status: 'Up 1 hour',
      created: '2026-12-19T08:00:00Z',
      ports: [],
      labels: {},
    });
    expect(containerListSchema.parse({ containers: null }).containers).toEqual([]);
  });

  it('rejects missing required fields', () => {
    expect(containerListSchema.safeParse({ containers: [{ id: 'a' }] }).success).toBe(false);
    expect(containerDetailSchema.safeParse({ id: 'a' }).success).toBe(false);
  });

  it('validates log lines', () => {
    expect(logLineSchema.safeParse({ stream: 'stdout', line: 'x' }).success).toBe(true);
    expect(logLineSchema.safeParse({ stream: 'other', line: 'x' }).success).toBe(false);
    expect(logLineSchema.safeParse({ stream: 'stderr' }).success).toBe(false);
  });
});

describe('dockerApi', () => {
  it('lists hosts', async () => {
    const { api, calls } = setup([json({ hosts: [{ name: 'local' }, { name: 'nas' }] })]);
    expect(await api.listHosts()).toEqual(['local', 'nas']);
    expect(calls[0]!.url).toBe('/api/docker/hosts');
    expect(calls[0]!.init.method).toBe('GET');
  });

  it('lists containers with and without all', async () => {
    const { api, calls } = setup([json({ containers: [container] }), json({ containers: [] })]);
    expect((await api.listContainers('local')).containers).toHaveLength(1);
    await api.listContainers('local', true);
    expect(calls[0]!.url).toBe('/api/docker/hosts/local/containers');
    expect(calls[1]!.url).toBe('/api/docker/hosts/local/containers?all=true');
  });

  it('inspects a container', async () => {
    const detail = {
      id: 'abc',
      name: 'web',
      image: 'nginx',
      created: 'x',
      state: { status: 'running', running: true, paused: false, restarting: false, exitCode: 0 },
      restartPolicy: { name: 'always', maximumRetryCount: 0 },
      ports: null,
      mounts: null,
      networks: null,
      labels: null,
    };
    const { api, calls } = setup([json(detail)]);
    const result = await api.inspect('local', 'web.1');
    expect(result.mounts).toEqual([]);
    expect(calls[0]!.url).toBe('/api/docker/hosts/local/containers/web.1');
  });

  it('sends start as a POST with the CSRF header and no body', async () => {
    const { api, calls } = setup([json({ id: 'a', action: 'start', state: 'running' })]);
    await api.start('local', 'abc');
    expect(calls[0]!.url).toBe('/api/docker/hosts/local/containers/abc/start');
    expect(calls[0]!.init.method).toBe('POST');
    expect((calls[0]!.init.headers as Record<string, string>)[CSRF_HEADER]).toBe('csrf-1');
    expect(calls[0]!.init.body).toBeUndefined();
  });

  it('requests a confirmation with the action in the body', async () => {
    const { api, calls } = setup([json({ token: 't', expiresAt: '2026-12-19T12:01:00Z' })]);
    expect(await api.requestConfirmation('local', 'abc', 'stop')).toEqual({
      token: 't',
      expiresAt: '2026-12-19T12:01:00Z',
    });
    expect(calls[0]!.url).toBe('/api/docker/hosts/local/containers/abc/confirmations');
    expect(JSON.parse(calls[0]!.init.body as string)).toEqual({ action: 'stop' });
  });

  it('sends the token only in the body of stop and restart', async () => {
    const result = { id: 'a', action: 'x', state: 'ok' };
    const { api, calls } = setup([json(result), json(result)]);
    await api.stop('local', 'abc', 'tok-1');
    await api.restart('local', 'abc', 'tok-2');
    expect(calls[0]!.url).toBe('/api/docker/hosts/local/containers/abc/stop');
    expect(calls[1]!.url).toBe('/api/docker/hosts/local/containers/abc/restart');
    expect(JSON.parse(calls[0]!.init.body as string)).toEqual({ confirmationToken: 'tok-1' });
    expect(JSON.parse(calls[1]!.init.body as string)).toEqual({ confirmationToken: 'tok-2' });
    expect(calls.map((c) => c.url).join()).not.toContain('tok-');
  });

  it('rejects invalid hosts and ids before any request', async () => {
    const { api, calls } = setup([]);
    for (const [host, id] of [
      ['../x', 'abc'],
      ['local', 'a/b'],
      ['local', '../etc'],
      ['local', ''],
      ['', 'abc'],
      ['local', 'a'.repeat(129)],
    ] as const) {
      await expect(api.inspect(host, id)).rejects.toBeInstanceOf(InvalidDockerTargetError);
      await expect(api.stop(host, id, 'tok')).rejects.toBeInstanceOf(InvalidDockerTargetError);
    }
    expect(calls).toHaveLength(0);
  });

  it('builds the log URL for EventSource', () => {
    const { api } = setup([]);
    expect(api.logsUrl('local', 'abc', { tail: 50, follow: true })).toBe(
      '/api/docker/hosts/local/containers/abc/logs?tail=50&follow=true',
    );
    expect(api.logsUrl('local', 'abc', { follow: true, since: 1766145600 })).toBe(
      '/api/docker/hosts/local/containers/abc/logs?tail=100&follow=true&since=1766145600',
    );
    expect(() => api.logsUrl('local', 'abc', { tail: 6000 })).toThrow(InvalidDockerTargetError);
    expect(() => api.logsUrl('local', 'abc', { since: -1 })).toThrow(InvalidDockerTargetError);
    expect(() => api.logsUrl('bad/host', 'abc')).toThrow(InvalidDockerTargetError);
  });

  it('maps errors to fixed messages', async () => {
    const { api } = setup([
      json({ code: 'forbidden' }, 403),
      json({ code: 'not_found' }, 404),
      json({}, 429, { 'retry-after': '3' }),
      json({ code: 'confirmation_invalid', message: 'token tok-9 bad' }, 409),
    ]);
    const message = async (run: () => Promise<unknown>) =>
      run().then(
        () => 'ok',
        (error: unknown) => describeDockerError(error),
      );
    expect(await message(() => api.start('local', 'a'))).toBe('You are not allowed to do this.');
    expect(await message(() => api.inspect('local', 'a'))).toMatch(/not found/);
    expect(await message(() => api.listHosts())).toMatch(/Too many/);
    const conflict = await message(() => api.stop('local', 'a', 'tok-9'));
    expect(conflict).toMatch(/expired or already used/);
    expect(conflict).not.toContain('tok-9');
  });

  it('keeps typed errors', async () => {
    const { api } = setup([json({}, 429), json({ code: 'x' }, 403)]);
    await expect(api.listHosts()).rejects.toBeInstanceOf(RateLimitedError);
    await expect(api.listHosts()).rejects.toBeInstanceOf(ApiError);
  });

  it('rejects invalid responses', async () => {
    const { api } = setup([json({ hosts: 'nope' })]);
    await expect(api.listHosts()).rejects.toBeInstanceOf(ResponseValidationError);
  });
});
