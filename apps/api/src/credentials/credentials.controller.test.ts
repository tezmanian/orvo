import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { AuditHarness } from '../audit/test-support.js';
import { ExecutorActionError, ExecutorClient } from '../executor/executor.client.js';
import { CredentialsModule } from './credentials.module.js';

const SENTINEL = 'SENTINEL-s3cr3t-0d41c7';
const meta = {
  id: 'abc-1',
  type: 'proxmox.token',
  name: 'pve',
  created: '2026-01-01T00:00:00Z',
  updated: '2026-01-01T00:00:00Z',
};

const executor = {
  createCredential: vi.fn(),
  replaceCredential: vi.fn(),
  deleteCredential: vi.fn(),
  listCredentials: vi.fn(),
};

let h: AuditHarness;
beforeEach(async () => {
  for (const fn of Object.values(executor)) fn.mockReset();
  executor.createCredential.mockResolvedValue(meta);
  executor.replaceCredential.mockResolvedValue(meta);
  executor.deleteCredential.mockResolvedValue(undefined);
  executor.listCredentials.mockResolvedValue([meta]);
  h = await new AuditHarness().start({
    imports: [CredentialsModule],
    configure: (builder) => builder.overrideProvider(ExecutorClient).useValue(executor),
  });
});
afterEach(() => h.stop());

const valid = { type: 'proxmox.token', name: 'pve', secret: SENTINEL };

async function auditText(): Promise<string> {
  const { items } = await h.audit.query({ limit: 100, offset: 0 });
  return JSON.stringify(items);
}

function noExecutorCalls(): void {
  for (const fn of Object.values(executor)) expect(fn).not.toHaveBeenCalled();
}

describe('access', () => {
  it.each(['viewer', 'operator'] as const)('answers 403 for a %s', async (role) => {
    const user = await h.user(role);
    for (const [method, path, body] of [
      ['GET', '/api/credentials', undefined],
      ['POST', '/api/credentials', valid],
      ['PUT', '/api/credentials/abc-1', { secret: SENTINEL }],
      ['DELETE', '/api/credentials/abc-1', { confirm: true }],
    ] as const) {
      const res = await h.send(method, path, { as: user, body });
      expect(res.status, `${method} ${path}`).toBe(403);
    }
    noExecutorCalls();
  });

  it('answers 401 without a session', async () => {
    expect((await h.send('GET', '/api/credentials')).status).toBe(401);
    expect((await h.send('POST', '/api/credentials', { body: valid })).status).toBe(401);
    noExecutorCalls();
  });
});

describe('happy paths', () => {
  it('lists, creates, replaces and deletes with metadata-only answers', async () => {
    const admin = await h.user('admin');
    const list = await h.send('GET', '/api/credentials', { as: admin });
    expect(list.body).toEqual({ entries: [meta] });

    const created = await h.send('POST', '/api/credentials', { as: admin, body: valid });
    expect([created.status, created.body]).toEqual([201, meta]);
    // The actor comes from the session, not from the request.
    expect(executor.createCredential).toHaveBeenCalledWith(
      expect.objectContaining({ id: admin.id, role: 'admin' }),
      valid,
    );

    const replaced = await h.send('PUT', '/api/credentials/abc-1', {
      as: admin,
      body: { secret: SENTINEL },
    });
    expect([replaced.status, replaced.body]).toEqual([200, meta]);

    const deleted = await h.send('DELETE', '/api/credentials/abc-1', {
      as: admin,
      body: { confirm: true },
    });
    expect([deleted.status, deleted.body]).toEqual([200, { deleted: true }]);
    expect(JSON.stringify([list.body, created.body, replaced.body, deleted.body])).not.toContain(
      SENTINEL,
    );
  });

  it('ignores user and role fields: they are rejected in the body', async () => {
    const admin = await h.user('admin');
    const res = await h.send('POST', '/api/credentials', {
      as: admin,
      body: { ...valid, role: 'admin', user: 'someone' },
    });
    expect(res.status).toBe(400);
    noExecutorCalls();
  });

  it('accepts a kubeconfig above the default 100 KiB body limit', async () => {
    const admin = await h.user('admin');
    // 86 KiB of text plus 10 KiB of newlines: a valid secret (<= 96 KiB), but
    // the JSON body is ~106 KiB because each newline is escaped to two bytes.
    const secret = 'k'.repeat(86 * 1024) + '\n'.repeat(10 * 1024);
    const res = await h.send('POST', '/api/credentials', {
      as: admin,
      body: { type: 'kubeconfig', name: 'k8s', secret },
    });
    expect(res.status).toBe(201);
    // ~110 KiB body passes the body parser and is rejected by the schema.
    const tooLong = await h.send('POST', '/api/credentials', {
      as: admin,
      body: { type: 'kubeconfig', name: 'k8s', secret: 'k'.repeat(110 * 1024) },
    });
    expect(tooLong.status).toBe(400);
    const big = await h.send('POST', '/api/credentials', {
      as: admin,
      body: { type: 'kubeconfig', name: 'k8s', secret: 'k'.repeat(130 * 1024) },
    });
    expect(big.status).toBe(413);
  });
});

describe('validation', () => {
  const cases: Array<[string, string, string, unknown]> = [
    ['unknown type', 'POST', '/api/credentials', { ...valid, type: 'ssh.key' }],
    ['empty name', 'POST', '/api/credentials', { ...valid, name: '' }],
    ['long name', 'POST', '/api/credentials', { ...valid, name: 'a'.repeat(65) }],
    ['bad name', 'POST', '/api/credentials', { ...valid, name: '../x' }],
    ['missing secret', 'POST', '/api/credentials', { type: valid.type, name: 'pve' }],
    ['empty secret', 'POST', '/api/credentials', { ...valid, secret: '' }],
    ['oversized secret', 'POST', '/api/credentials', { ...valid, secret: 'a'.repeat(9 * 1024) }],
    ['unknown field', 'POST', '/api/credentials', { ...valid, extra: 1 }],
    ['replace without secret', 'PUT', '/api/credentials/abc-1', {}],
    ['replace with name', 'PUT', '/api/credentials/abc-1', { secret: 'x', name: 'n' }],
    ['bad id', 'PUT', '/api/credentials/ABC..', { secret: 'x' }],
    ['bad id on delete', 'DELETE', '/api/credentials/ABC..', { confirm: true }],
    ['delete with secret', 'DELETE', '/api/credentials/abc-1', { confirm: true, secret: 'x' }],
    ['delete confirm false', 'DELETE', '/api/credentials/abc-1', { confirm: false }],
    ['delete confirm string', 'DELETE', '/api/credentials/abc-1', { confirm: 'true' }],
    ['delete without body', 'DELETE', '/api/credentials/abc-1', undefined],
  ];

  it.each(cases)('answers 400 for %s without calling the executor', async (_n, m, path, body) => {
    const admin = await h.user('admin');
    const res = await h.send(m, path, { as: admin, body });
    expect(res.status).toBe(400);
    noExecutorCalls();
    expect(JSON.stringify(res.body)).not.toContain(SENTINEL);
  });

  it('records a rejected delete without confirmation as failure', async () => {
    const admin = await h.user('admin');
    await h.send('DELETE', '/api/credentials/abc-1', { as: admin, body: {} });
    const { items } = await h.audit.query({ limit: 10, offset: 0 });
    expect(items.map((e) => [e.action, e.outcome, e.targetId])).toEqual([
      ['credentials.delete', 'failure', 'abc-1'],
    ]);
  });
});

describe('the secret never leaks', () => {
  it('stays out of responses, audit, logs and errors, incl. Nest default handlers', async () => {
    const admin = await h.user('admin');
    const replies: unknown[] = [];

    // Executor echoes the secret in thrown errors (generic and typed).
    executor.createCredential.mockRejectedValueOnce(new Error(`boom ${SENTINEL}`));
    replies.push(await h.send('POST', '/api/credentials', { as: admin, body: valid }));
    executor.replaceCredential.mockRejectedValueOnce(
      Object.assign(new ExecutorActionError('invalid_params'), { detail: SENTINEL }),
    );
    replies.push(
      await h.send('PUT', '/api/credentials/abc-1', { as: admin, body: { secret: SENTINEL } }),
    );

    // Validation failures that carry the secret in odd places.
    replies.push(
      await h.send('POST', '/api/credentials', {
        as: admin,
        body: { ...valid, type: SENTINEL, [SENTINEL]: 1 },
      }),
    );
    replies.push(
      await h.send('POST', '/api/credentials', {
        as: admin,
        body: { ...valid, name: SENTINEL.repeat(4) },
      }),
    );
    // Malformed JSON: body-parser error handled by Nest's default handler.
    replies.push(
      await h.send('POST', '/api/credentials', {
        as: admin,
        raw: `{"type":"proxmox.token","name":"pve","secret":"${SENTINEL}" oops}`,
      }),
    );
    replies.push(await h.send('PUT', '/api/credentials/abc-1', { as: admin, raw: `${SENTINEL}` }));
    // Denied before the handler runs.
    replies.push(
      await h.send('POST', '/api/credentials', { as: await h.user('viewer'), body: valid }),
    );

    expect(JSON.stringify(replies)).not.toContain(SENTINEL);
    expect(await auditText()).not.toContain(SENTINEL);
    expect(h.logs.join('\n')).not.toContain(SENTINEL);
  });
});

describe('executor errors', () => {
  it('passes fixed text and status through', async () => {
    const admin = await h.user('admin');
    executor.createCredential.mockRejectedValueOnce(new ExecutorActionError('upstream_timeout'));
    const res = await h.send('POST', '/api/credentials', { as: admin, body: valid });
    expect(res.status).toBe(504);
    expect(res.body).toEqual({
      statusCode: 504,
      code: 'upstream_timeout',
      message: 'The executor timed out',
    });
  });
});
