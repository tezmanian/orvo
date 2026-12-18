import { describe, expect, it, vi } from 'vitest';
import { type AuditService } from '../audit/audit.service.js';
import { type AuthenticatedUser } from '../auth/request.js';
import { ExecutorActionError, type ExecutorClient } from '../executor/executor.client.js';
import { CredentialsService } from './credentials.service.js';

const SENTINEL = 'SENTINEL-svc-77aa';
const actor: AuthenticatedUser = {
  id: 'u1',
  username: 'root',
  role: 'admin',
  totpEnabled: true,
  sessionId: 's1',
};
const meta = {
  id: 'abc-1',
  type: 'proxmox.token',
  name: 'pve',
  created: 'c',
  updated: 'u',
};

function setup(overrides: Partial<Record<keyof ExecutorClient, unknown>> = {}) {
  const executor = {
    createCredential: vi.fn().mockResolvedValue(meta),
    replaceCredential: vi.fn().mockResolvedValue(meta),
    deleteCredential: vi.fn().mockResolvedValue(undefined),
    listCredentials: vi.fn().mockResolvedValue([meta]),
    ...overrides,
  };
  const record = vi.fn().mockResolvedValue(undefined);
  const service = new CredentialsService(
    executor as unknown as ExecutorClient,
    { record } as unknown as AuditService,
  );
  return { service, executor, record };
}

describe('CredentialsService audit', () => {
  it('writes exactly one entry per successful create/replace/delete', async () => {
    const { service, record } = setup();
    await service.create(actor, { type: 'proxmox.token', name: 'pve', secret: SENTINEL });
    await service.replace(actor, 'abc-1', { secret: SENTINEL });
    await service.delete(actor, 'abc-1', { confirm: true });
    expect(record.mock.calls.map(([e]) => [e.action, e.result, e.target, e.actor])).toEqual([
      ['credentials.create', 'success', { type: 'credential', id: 'abc-1' }, 'u1'],
      ['credentials.replace', 'success', { type: 'credential', id: 'abc-1' }, 'u1'],
      ['credentials.delete', 'success', { type: 'credential', id: 'abc-1' }, 'u1'],
    ]);
    expect(record.mock.calls[0]![0].details).toEqual({
      credentialType: 'proxmox.token',
      name: 'pve',
      status: 201,
    });
    expect(JSON.stringify(record.mock.calls)).not.toContain(SENTINEL);
  });

  it('writes exactly one failure entry per failed operation', async () => {
    const fail = vi.fn().mockRejectedValue(new ExecutorActionError('not_found'));
    const { service, record } = setup({
      createCredential: fail,
      replaceCredential: fail,
      deleteCredential: fail,
    });
    await expect(
      service.create(actor, { type: 'proxmox.token', name: 'pve', secret: SENTINEL }),
    ).rejects.toMatchObject({ status: 404 });
    await expect(service.replace(actor, 'abc-1', { secret: SENTINEL })).rejects.toBeDefined();
    await expect(service.delete(actor, 'abc-1', { confirm: true })).rejects.toBeDefined();
    expect(record.mock.calls.map(([e]) => [e.action, e.result, e.details.code])).toEqual([
      ['credentials.create', 'failure', 'not_found'],
      ['credentials.replace', 'failure', 'not_found'],
      ['credentials.delete', 'failure', 'not_found'],
    ]);
    // Type and name are looked up for the trail of replace/delete.
    expect(record.mock.calls[2]![0].details).toMatchObject({
      credentialType: 'proxmox.token',
      name: 'pve',
    });
  });

  it('rejects delete without confirmation before contacting the executor', async () => {
    const { service, executor, record } = setup();
    await expect(service.delete(actor, 'abc-1', {})).rejects.toMatchObject({ status: 400 });
    for (const fn of Object.values(executor)) expect(fn).not.toHaveBeenCalled();
    expect(record).toHaveBeenCalledTimes(1);
    expect(record.mock.calls[0]![0]).toMatchObject({
      action: 'credentials.delete',
      result: 'failure',
    });
  });

  it('writes no entry for invalid input', async () => {
    const { service, record } = setup();
    await expect(service.create(actor, { type: 'nope' })).rejects.toMatchObject({ status: 400 });
    expect(record).not.toHaveBeenCalled();
  });

  it('does not fail the request when the audit write fails (fail open)', async () => {
    const { service, record } = setup();
    record.mockRejectedValue(new Error(`db down ${SENTINEL}`));
    const logged: string[] = [];
    for (const level of ['error', 'warn', 'log'] as const) {
      vi.spyOn(console, level).mockImplementation((...a: unknown[]) => void logged.push(String(a)));
    }
    await expect(
      service.create(actor, { type: 'proxmox.token', name: 'pve', secret: SENTINEL }),
    ).resolves.toEqual(meta);
    expect(logged.join('\n')).not.toContain(SENTINEL);
    vi.restoreAllMocks();
  });
});

describe('CredentialsService error handling', () => {
  it('turns executor and unexpected errors into fixed texts without the secret', async () => {
    const { service, record } = setup({
      createCredential: vi.fn().mockRejectedValue(new Error(`leak ${SENTINEL}`)),
    });
    const error = await service
      .create(actor, { type: 'proxmox.token', name: 'pve', secret: SENTINEL })
      .catch((e: unknown) => e);
    expect(JSON.stringify(error)).not.toContain(SENTINEL);
    expect(String((error as Error).message)).not.toContain(SENTINEL);
    expect((error as { getStatus(): number }).getStatus()).toBe(500);
    expect(JSON.stringify(record.mock.calls)).not.toContain(SENTINEL);
  });
});
