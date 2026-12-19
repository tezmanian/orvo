import { describe, expect, it, vi } from 'vitest';
import { type AuditService } from '../audit/audit.service.js';
import { type AuthenticatedUser } from '../auth/request.js';
import { ExecutorActionError, type ExecutorClient } from '../executor/executor.client.js';
import { AgentsService } from './agents.service.js';

const SENTINEL = 'SENTINEL-agent-token-41ce';
const ID = '0123456789abcdef0123456789abcdef';
const actor: AuthenticatedUser = {
  id: 'u1',
  username: 'root',
  role: 'admin',
  totpEnabled: true,
  sessionId: 's1',
};
const created = { name: 'host-a', token: SENTINEL, expiresAt: '2026-01-01T00:15:00Z' };
const list = {
  agents: [{ id: ID, name: 'host-a', status: 'active', enrolledAt: '2026-01-01T00:00:00Z' }],
  openTokens: 0,
};

function setup(overrides: Partial<Record<keyof ExecutorClient, unknown>> = {}) {
  const executor = {
    createAgentToken: vi.fn().mockResolvedValue(created),
    listAgents: vi.fn().mockResolvedValue(list),
    revokeAgent: vi.fn().mockResolvedValue(undefined),
    ...overrides,
  };
  const record = vi.fn().mockResolvedValue(undefined);
  const service = new AgentsService(
    executor as unknown as ExecutorClient,
    { record } as unknown as AuditService,
  );
  return { service, executor, record };
}

describe('AgentsService audit', () => {
  it('writes exactly one entry per successful create and revoke', async () => {
    const { service, record } = setup();
    await expect(service.createToken(actor, { name: 'host-a' })).resolves.toEqual(created);
    await expect(service.revoke(actor, ID, { confirm: true })).resolves.toEqual({ revoked: true });
    expect(record.mock.calls.map(([e]) => [e.action, e.result, e.target, e.actor])).toEqual([
      ['agents.token_create', 'success', { type: 'agent', id: undefined }, 'u1'],
      ['agents.revoke', 'success', { type: 'agent', id: ID }, 'u1'],
    ]);
    expect(record.mock.calls[0]![0].details).toEqual({ name: 'host-a', status: 201 });
    expect(record.mock.calls[1]![0].details).toEqual({ name: 'host-a', status: 200 });
    expect(JSON.stringify(record.mock.calls)).not.toContain(SENTINEL);
  });

  it('writes exactly one failure entry per failed operation', async () => {
    const fail = vi.fn().mockRejectedValue(new ExecutorActionError('not_found'));
    const { service, record } = setup({ createAgentToken: fail, revokeAgent: fail });
    await expect(service.createToken(actor, { name: 'host-a' })).rejects.toMatchObject({
      status: 404,
    });
    await expect(service.revoke(actor, ID, { confirm: true })).rejects.toMatchObject({
      status: 404,
    });
    expect(record.mock.calls.map(([e]) => [e.action, e.result, e.details.code])).toEqual([
      ['agents.token_create', 'failure', 'not_found'],
      ['agents.revoke', 'failure', 'not_found'],
    ]);
  });

  it('rejects revoke without confirmation before contacting the executor', async () => {
    const { service, executor, record } = setup();
    await expect(service.revoke(actor, ID, {})).rejects.toMatchObject({ status: 400 });
    for (const fn of Object.values(executor)) expect(fn).not.toHaveBeenCalled();
    expect(record).toHaveBeenCalledTimes(1);
    expect(record.mock.calls[0]![0]).toMatchObject({ action: 'agents.revoke', result: 'failure' });
  });

  it('writes no entry for invalid input', async () => {
    const { service, record, executor } = setup();
    await expect(service.createToken(actor, { name: '../x' })).rejects.toMatchObject({
      status: 400,
    });
    await expect(service.createToken(actor, { name: 'a', role: 'admin' })).rejects.toBeDefined();
    expect(record).not.toHaveBeenCalled();
    expect(executor.createAgentToken).not.toHaveBeenCalled();
  });

  it('does not fail the request when the audit write fails and logs no details', async () => {
    const { service, record } = setup();
    record.mockRejectedValue(new Error(`db down ${SENTINEL}`));
    const logged: string[] = [];
    for (const level of ['error', 'warn', 'log'] as const) {
      vi.spyOn(console, level).mockImplementation((...a: unknown[]) => void logged.push(String(a)));
    }
    await expect(service.createToken(actor, { name: 'host-a' })).resolves.toEqual(created);
    expect(logged.join('\n')).not.toContain(SENTINEL);
    vi.restoreAllMocks();
  });
});

describe('AgentsService error handling', () => {
  it('turns unexpected errors into fixed texts without the token', async () => {
    const { service, record } = setup({
      createAgentToken: vi.fn().mockRejectedValue(new Error(`leak ${SENTINEL}`)),
    });
    const error = await service.createToken(actor, { name: 'host-a' }).catch((e: unknown) => e);
    expect(JSON.stringify(error)).not.toContain(SENTINEL);
    expect(String((error as Error).message)).not.toContain(SENTINEL);
    expect((error as { getStatus(): number }).getStatus()).toBe(500);
    expect(JSON.stringify(record.mock.calls)).not.toContain(SENTINEL);
  });

  it.each([
    ['forbidden', 403],
    ['not_found', 404],
    ['invalid_params', 400],
    ['upstream_unavailable', 502],
    ['upstream_error', 502],
    ['upstream_timeout', 504],
  ])('maps executor code %s to HTTP %i', async (code, status) => {
    const { service } = setup({
      listAgents: vi.fn().mockRejectedValue(new ExecutorActionError(code)),
    });
    await expect(service.list(actor)).rejects.toMatchObject({ status });
  });
});
