import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { AuditHarness } from '../audit/test-support.js';
import { ExecutorActionError, ExecutorClient } from '../executor/executor.client.js';
import { AgentsModule } from './agents.module.js';

const SENTINEL = 'SENTINEL-enrol-token-5be2';
const ID = '0123456789abcdef0123456789abcdef';
const created = { name: 'host-a', token: SENTINEL, expiresAt: '2026-01-01T00:15:00Z' };
const list = {
  agents: [{ id: ID, name: 'host-a', status: 'active', enrolledAt: '2026-01-01T00:00:00Z' }],
  openTokens: 1,
};

const executor = {
  createAgentToken: vi.fn(),
  listAgents: vi.fn(),
  revokeAgent: vi.fn(),
};

let h: AuditHarness;
beforeEach(async () => {
  for (const fn of Object.values(executor)) fn.mockReset();
  executor.createAgentToken.mockResolvedValue(created);
  executor.listAgents.mockResolvedValue(list);
  executor.revokeAgent.mockResolvedValue(undefined);
  h = await new AuditHarness().start({
    imports: [AgentsModule],
    configure: (builder) => builder.overrideProvider(ExecutorClient).useValue(executor),
  });
});
afterEach(() => h.stop());

async function auditItems() {
  return (await h.audit.query({ limit: 100, offset: 0 })).items;
}

function noExecutorCalls(): void {
  for (const fn of Object.values(executor)) expect(fn).not.toHaveBeenCalled();
}

describe('access', () => {
  it.each(['viewer', 'operator'] as const)('answers 403 for a %s', async (role) => {
    const user = await h.user(role);
    for (const [method, path, body] of [
      ['GET', '/api/agents', undefined],
      ['POST', '/api/agents/tokens', { name: 'host-a' }],
      ['DELETE', `/api/agents/${ID}`, { confirm: true }],
    ] as const) {
      const res = await h.send(method, path, { as: user, body });
      expect(res.status, `${method} ${path}`).toBe(403);
    }
    noExecutorCalls();
  });

  it('answers 401 without a session', async () => {
    expect((await h.send('GET', '/api/agents')).status).toBe(401);
    expect((await h.send('POST', '/api/agents/tokens', { body: { name: 'a' } })).status).toBe(401);
    noExecutorCalls();
  });
});

describe('happy paths', () => {
  it('lists, creates a token and revokes; the actor comes from the session', async () => {
    const admin = await h.user('admin');
    const listed = await h.send('GET', '/api/agents', { as: admin });
    expect([listed.status, listed.body]).toEqual([200, list]);

    const res = await h.send('POST', '/api/agents/tokens', { as: admin, body: { name: 'host-a' } });
    expect([res.status, res.body]).toEqual([201, created]);
    expect(res.headers?.['cache-control']).toBe('no-store');
    expect(executor.createAgentToken).toHaveBeenCalledWith(
      expect.objectContaining({ id: admin.id, role: 'admin' }),
      'host-a',
    );

    const revoked = await h.send('DELETE', `/api/agents/${ID}`, {
      as: admin,
      body: { confirm: true },
    });
    expect([revoked.status, revoked.body]).toEqual([200, { revoked: true }]);
    expect(executor.revokeAgent).toHaveBeenCalledWith(
      expect.objectContaining({ id: admin.id, role: 'admin' }),
      ID,
    );
  });

  it('writes exactly one audit entry per create and revoke', async () => {
    const admin = await h.user('admin');
    await h.send('POST', '/api/agents/tokens', { as: admin, body: { name: 'host-a' } });
    await h.send('DELETE', `/api/agents/${ID}`, { as: admin, body: { confirm: true } });
    executor.createAgentToken.mockRejectedValueOnce(new ExecutorActionError('forbidden'));
    await h.send('POST', '/api/agents/tokens', { as: admin, body: { name: 'host-b' } });
    const items = await auditItems();
    expect(items.map((e) => [e.action, e.outcome]).sort()).toEqual([
      ['agents.revoke', 'success'],
      ['agents.token_create', 'failure'],
      ['agents.token_create', 'success'],
    ]);
  });
});

describe('validation', () => {
  const cases: Array<[string, string, string, unknown]> = [
    ['missing name', 'POST', '/api/agents/tokens', {}],
    ['empty name', 'POST', '/api/agents/tokens', { name: '' }],
    ['long name', 'POST', '/api/agents/tokens', { name: 'a'.repeat(64) }],
    ['bad name', 'POST', '/api/agents/tokens', { name: '../x' }],
    ['unknown field', 'POST', '/api/agents/tokens', { name: 'a', extra: 1 }],
    ['role in body', 'POST', '/api/agents/tokens', { name: 'a', role: 'admin' }],
    ['user in body', 'POST', '/api/agents/tokens', { name: 'a', user: 'x' }],
    ['bad id', 'DELETE', '/api/agents/ABC..', { confirm: true }],
    ['short id', 'DELETE', '/api/agents/abc', { confirm: true }],
    ['revoke with extra', 'DELETE', `/api/agents/${ID}`, { confirm: true, user: 'x' }],
    ['confirm false', 'DELETE', `/api/agents/${ID}`, { confirm: false }],
    ['confirm string', 'DELETE', `/api/agents/${ID}`, { confirm: 'true' }],
    ['no body', 'DELETE', `/api/agents/${ID}`, undefined],
  ];

  it.each(cases)('answers 400 for %s without calling the executor', async (_n, m, path, body) => {
    const admin = await h.user('admin');
    const res = await h.send(m, path, { as: admin, body });
    expect(res.status).toBe(400);
    noExecutorCalls();
  });

  it('records a revoke without confirmation as one failure entry', async () => {
    const admin = await h.user('admin');
    await h.send('DELETE', `/api/agents/${ID}`, { as: admin, body: {} });
    const items = await auditItems();
    expect(items.map((e) => [e.action, e.outcome, e.targetId])).toEqual([
      ['agents.revoke', 'failure', ID],
    ]);
  });
});

describe('the enrolment token never leaks', () => {
  it('appears in the create response only: not in audit, logs or error replies', async () => {
    const admin = await h.user('admin');
    const ok = await h.send('POST', '/api/agents/tokens', { as: admin, body: { name: 'host-a' } });
    expect(JSON.stringify(ok.body)).toContain(SENTINEL);

    const replies: unknown[] = [];
    executor.createAgentToken.mockRejectedValueOnce(new Error(`boom ${SENTINEL}`));
    replies.push(await h.send('POST', '/api/agents/tokens', { as: admin, body: { name: 'a' } }));
    executor.createAgentToken.mockRejectedValueOnce(
      Object.assign(new ExecutorActionError('invalid_params'), { detail: SENTINEL }),
    );
    replies.push(await h.send('POST', '/api/agents/tokens', { as: admin, body: { name: 'a' } }));
    executor.revokeAgent.mockRejectedValueOnce(new Error(`boom ${SENTINEL}`));
    replies.push(
      await h.send('DELETE', `/api/agents/${ID}`, { as: admin, body: { confirm: true } }),
    );
    replies.push(
      await h.send('POST', '/api/agents/tokens', { as: admin, body: { name: `${SENTINEL}/x` } }),
    );
    replies.push(
      await h.send('POST', '/api/agents/tokens', { as: admin, raw: `{"name":"${SENTINEL}" oops}` }),
    );
    replies.push(
      await h.send('POST', '/api/agents/tokens', {
        as: await h.user('viewer'),
        body: { name: 'a' },
      }),
    );

    expect(JSON.stringify(replies)).not.toContain(SENTINEL);
    expect(JSON.stringify(await auditItems())).not.toContain(SENTINEL);
    expect(h.logs.join('\n')).not.toContain(SENTINEL);
  });
});

describe('executor errors', () => {
  it('passes fixed text and status through', async () => {
    const admin = await h.user('admin');
    executor.listAgents.mockRejectedValueOnce(new ExecutorActionError('upstream_timeout'));
    const res = await h.send('GET', '/api/agents', { as: admin });
    expect(res.status).toBe(504);
    expect(res.body).toEqual({
      statusCode: 504,
      code: 'upstream_timeout',
      message: 'The executor timed out',
    });
  });
});
