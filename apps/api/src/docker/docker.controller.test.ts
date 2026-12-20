import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { AuditHarness } from '../audit/test-support.js';
import { ExecutorActionError, ExecutorClient } from '../executor/executor.client.js';
import { DockerModule } from './docker.module.js';

const TOKEN = 'SENTINEL-token-5d1e90';
const result = { id: 'aaa111', action: 'start', state: 'running' };
const confirmation = { token: TOKEN, expiresAt: '2026-01-01T00:01:00Z' };

const executor = {
  listHosts: vi.fn(),
  hostInfo: vi.fn(),
  listContainers: vi.fn(),
  inspectContainer: vi.fn(),
  requestConfirmation: vi.fn(),
  startContainer: vi.fn(),
  stopContainer: vi.fn(),
  restartContainer: vi.fn(),
};

let h: AuditHarness;
beforeEach(async () => {
  for (const fn of Object.values(executor)) fn.mockReset();
  executor.listHosts.mockResolvedValue([{ name: 'local' }]);
  executor.listContainers.mockResolvedValue({ containers: [] });
  executor.inspectContainer.mockResolvedValue({ id: 'aaa111' });
  executor.requestConfirmation.mockResolvedValue(confirmation);
  executor.startContainer.mockResolvedValue(result);
  executor.stopContainer.mockResolvedValue({ ...result, action: 'stop', state: 'stopped' });
  executor.restartContainer.mockResolvedValue({ ...result, action: 'restart' });
  h = await new AuditHarness().start({
    imports: [DockerModule],
    configure: (builder) => builder.overrideProvider(ExecutorClient).useValue(executor),
  });
});
afterEach(() => h.stop());

const base = '/api/docker/hosts/local/containers/aaa111';
const writes = [
  ['confirmations', { action: 'stop' }],
  ['start', undefined],
  ['stop', { confirmationToken: TOKEN }],
  ['restart', { confirmationToken: TOKEN }],
] as const;

async function auditText(): Promise<string> {
  const { items } = await h.audit.query({ limit: 100, offset: 0 });
  return JSON.stringify(items);
}

function noExecutorCalls(): void {
  for (const fn of Object.values(executor)) expect(fn).not.toHaveBeenCalled();
}

describe('access', () => {
  it('lets a viewer read', async () => {
    const viewer = await h.user('viewer');
    const hosts = await h.send('GET', '/api/docker/hosts', { as: viewer });
    expect([hosts.status, hosts.body]).toEqual([200, { hosts: [{ name: 'local' }] }]);
    expect((await h.send('GET', '/api/docker/hosts/local/containers', { as: viewer })).status).toBe(
      200,
    );
    expect(executor.listContainers).toHaveBeenCalledWith(
      expect.objectContaining({ id: viewer.id, role: 'viewer' }),
      'local',
      false,
    );
    expect((await h.send('GET', base, { as: viewer })).status).toBe(200);
  });

  it('parses ?all', async () => {
    const viewer = await h.user('viewer');
    await h.send('GET', '/api/docker/hosts/local/containers?all=true', { as: viewer });
    expect(executor.listContainers).toHaveBeenLastCalledWith(expect.anything(), 'local', true);
    const bad = await h.send('GET', '/api/docker/hosts/local/containers?all=maybe', {
      as: viewer,
    });
    expect(bad.status).toBe(400);
  });

  it('answers 403 for a viewer on every write and does not call the executor', async () => {
    const viewer = await h.user('viewer');
    for (const [verb, body] of writes) {
      const res = await h.send('POST', `${base}/${verb}`, { as: viewer, body });
      expect(res.status, verb).toBe(403);
    }
    noExecutorCalls();
  });

  it('answers 401 without a session', async () => {
    expect((await h.send('GET', '/api/docker/hosts')).status).toBe(401);
    expect((await h.send('POST', `${base}/start`)).status).toBe(401);
    noExecutorCalls();
  });

  it('lets an operator confirm, start, stop and restart, passing user and role on', async () => {
    const operator = await h.user('operator');
    const actor = expect.objectContaining({ id: operator.id, role: 'operator' });

    const conf = await h.send('POST', `${base}/confirmations`, {
      as: operator,
      body: { action: 'restart' },
    });
    expect([conf.status, conf.body]).toEqual([201, confirmation]);
    expect(executor.requestConfirmation).toHaveBeenCalledWith(actor, 'restart', 'local', 'aaa111');

    const started = await h.send('POST', `${base}/start`, { as: operator });
    expect([started.status, started.body]).toEqual([200, result]);
    expect(executor.startContainer).toHaveBeenCalledWith(actor, 'local', 'aaa111');

    const stopped = await h.send('POST', `${base}/stop`, {
      as: operator,
      body: { confirmationToken: TOKEN },
    });
    expect(stopped.status).toBe(200);
    expect(executor.stopContainer).toHaveBeenCalledWith(actor, 'local', 'aaa111', TOKEN);

    const restarted = await h.send('POST', `${base}/restart`, {
      as: operator,
      body: { confirmationToken: TOKEN },
    });
    expect(restarted.status).toBe(200);
    expect(executor.restartContainer).toHaveBeenCalledWith(actor, 'local', 'aaa111', TOKEN);
  });

  it('lets an admin start', async () => {
    const admin = await h.user('admin');
    expect((await h.send('POST', `${base}/start`, { as: admin })).status).toBe(200);
  });
});

describe('validation', () => {
  it.each(['stop', 'restart'])('rejects %s without a token', async (verb) => {
    const operator = await h.user('operator');
    for (const body of [undefined, {}, { confirmationToken: '' }, { confirmationToken: 5 }]) {
      const res = await h.send('POST', `${base}/${verb}`, { as: operator, body });
      expect(res.status).toBe(400);
    }
    const extra = await h.send('POST', `${base}/${verb}`, {
      as: operator,
      body: { confirmationToken: TOKEN, user: 'x' },
    });
    expect(extra.status).toBe(400);
    expect(JSON.stringify(extra.body)).not.toContain(TOKEN);
    noExecutorCalls();
  });

  it('rejects confirmations for other actions', async () => {
    const operator = await h.user('operator');
    for (const body of [undefined, { action: 'start' }, { action: 'delete' }]) {
      const res = await h.send('POST', `${base}/confirmations`, { as: operator, body });
      expect(res.status).toBe(400);
    }
    noExecutorCalls();
  });

  it('rejects invalid host and container ids before the executor', async () => {
    const operator = await h.user('operator');
    const longId = 'a'.repeat(129);
    const paths = [
      '/api/docker/hosts/-bad/containers',
      '/api/docker/hosts/bad%20host/containers',
      `/api/docker/hosts/${'h'.repeat(65)}/containers`,
      '/api/docker/hosts/local/containers/-x',
      '/api/docker/hosts/local/containers/a%2Fb',
      `/api/docker/hosts/local/containers/${longId}`,
    ];
    for (const path of paths) {
      expect((await h.send('GET', path, { as: operator })).status, path).toBe(400);
    }
    for (const verb of ['start', 'stop', 'restart', 'confirmations']) {
      for (const path of [
        `/api/docker/hosts/-bad/containers/aaa111/${verb}`,
        `/api/docker/hosts/local/containers/-x/${verb}`,
      ]) {
        const res = await h.send('POST', path, {
          as: operator,
          body: { confirmationToken: TOKEN, action: 'stop' },
        });
        expect(res.status, path).toBe(400);
      }
    }
    noExecutorCalls();
  });
});

describe('audit', () => {
  it('writes one success entry per mutating call, without the token', async () => {
    const operator = await h.user('operator');
    for (const [verb, body] of writes) {
      await h.send('POST', `${base}/${verb}`, { as: operator, body });
    }
    const { items } = await h.audit.query({ limit: 100, offset: 0 });
    const docker = items.filter((i) => i.action.startsWith('docker.'));
    expect(docker.map((i) => [i.action, i.outcome]).sort()).toEqual([
      ['docker.container_confirm', 'success'],
      ['docker.container_restart', 'success'],
      ['docker.container_start', 'success'],
      ['docker.container_stop', 'success'],
    ]);
    for (const entry of docker) {
      expect(entry.targetType).toBe('docker.container');
      expect(entry.targetId).toBe('aaa111');
      expect(entry.actorUserId).toBe(operator.id);
    }
    expect(await auditText()).not.toContain(TOKEN);
  });

  it('writes failure entries for executor errors and validation errors', async () => {
    const operator = await h.user('operator');
    executor.stopContainer.mockRejectedValue(new ExecutorActionError('confirmation_invalid'));
    executor.startContainer.mockRejectedValue(new ExecutorActionError('upstream_unavailable'));
    await h.send('POST', `${base}/stop`, { as: operator, body: { confirmationToken: TOKEN } });
    await h.send('POST', `${base}/start`, { as: operator });
    await h.send('POST', `${base}/restart`, { as: operator, body: {} });
    const { items } = await h.audit.query({ limit: 100, offset: 0 });
    expect(
      items
        .filter((i) => i.action.startsWith('docker.'))
        .map((i) => [i.action, i.outcome])
        .sort(),
    ).toEqual([
      ['docker.container_restart', 'failure'],
      ['docker.container_start', 'failure'],
      ['docker.container_stop', 'failure'],
    ]);
    expect(await auditText()).not.toContain(TOKEN);
  });

  it('writes no entry for reads', async () => {
    const viewer = await h.user('viewer');
    await h.send('GET', '/api/docker/hosts', { as: viewer });
    const { items } = await h.audit.query({ limit: 100, offset: 0 });
    expect(items.filter((i) => i.action.startsWith('docker.'))).toEqual([]);
  });
});

describe('executor errors', () => {
  it.each([
    ['forbidden', 403],
    ['not_found', 404],
    ['confirmation_required', 409],
    ['confirmation_invalid', 409],
    ['invalid_params', 400],
    ['upstream_unavailable', 502],
    ['upstream_error', 502],
    ['upstream_timeout', 504],
    ['made_up', 502],
  ])('maps %s to %i without leaking the token', async (code, status) => {
    const operator = await h.user('operator');
    executor.stopContainer.mockRejectedValue(new ExecutorActionError(code));
    const res = await h.send('POST', `${base}/stop`, {
      as: operator,
      body: { confirmationToken: TOKEN },
    });
    expect(res.status).toBe(status);
    expect(JSON.stringify(res.body)).not.toContain(TOKEN);
    expect(h.logs.join('\n')).not.toContain(TOKEN);
  });

  it('maps an unknown endpoint on reads to 404', async () => {
    const viewer = await h.user('viewer');
    executor.listContainers.mockRejectedValue(new ExecutorActionError('not_found'));
    const res = await h.send('GET', '/api/docker/hosts/nope/containers', { as: viewer });
    expect(res.status).toBe(404);
  });

  it('hides unexpected errors behind a generic 500', async () => {
    const viewer = await h.user('viewer');
    executor.listHosts.mockRejectedValue(new Error(`boom ${TOKEN}`));
    const res = await h.send('GET', '/api/docker/hosts', { as: viewer });
    expect(res.status).toBe(500);
    expect(JSON.stringify(res.body)).not.toContain(TOKEN);
  });
});
