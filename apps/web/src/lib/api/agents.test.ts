import { describe, expect, it, vi } from 'vitest';
import { createAgentsApi } from './agents';
import { ApiClient } from './client';
import { ApiError, describeAgentError, ResponseValidationError } from './errors';
import { agentListResponseSchema, createAgentTokenInputSchema } from './schemas';

const agent = {
  id: '0123456789abcdef0123456789abcdef',
  name: 'host-a',
  status: 'active' as const,
  enrolledAt: '2026-12-18T10:00:00Z',
};

function setup(responses: Response[]) {
  const fetchMock = vi.fn<typeof fetch>();
  for (const response of responses) fetchMock.mockResolvedValueOnce(response);
  const client = new ApiClient({ fetch: fetchMock });
  client.setCsrfToken('csrf');
  return { api: createAgentsApi(client), fetchMock };
}

const json = (body: unknown, status = 200) =>
  new Response(JSON.stringify(body), { status, headers: { 'content-type': 'application/json' } });

function call(fetchMock: ReturnType<typeof vi.fn<typeof fetch>>, index = 0) {
  const [url, init] = fetchMock.mock.calls[index]!;
  const headers = new Headers(init?.headers);
  return {
    url: String(url),
    method: init?.method,
    csrf: headers.get('x-csrf-token'),
    body: init?.body ? JSON.parse(String(init.body)) : undefined,
  };
}

describe('agents API client', () => {
  it('lists agents with GET /agents', async () => {
    const { api, fetchMock } = setup([json({ agents: [agent], openTokens: 2 })]);
    await expect(api.list()).resolves.toEqual({ agents: [agent], openTokens: 2 });
    expect(call(fetchMock)).toMatchObject({ url: '/api/agents', method: 'GET' });
  });

  it('creates a token with POST /agents/tokens and the CSRF header', async () => {
    const reply = { name: 'host-a', token: 'tok', expiresAt: '2026-12-18T10:15:00Z' };
    const { api, fetchMock } = setup([json(reply, 201)]);
    await expect(api.createToken({ name: 'host-a' })).resolves.toEqual(reply);
    expect(call(fetchMock)).toEqual({
      url: '/api/agents/tokens',
      method: 'POST',
      csrf: 'csrf',
      body: { name: 'host-a' },
    });
  });

  it('revokes with DELETE /agents/:id and {confirm:true}', async () => {
    const { api, fetchMock } = setup([json({ revoked: true })]);
    await expect(api.revoke(agent.id)).resolves.toBeUndefined();
    expect(call(fetchMock)).toEqual({
      url: `/api/agents/${agent.id}`,
      method: 'DELETE',
      csrf: 'csrf',
      body: { confirm: true },
    });
  });

  it('rejects invalid responses', async () => {
    const { api } = setup([
      json({ agents: [{ ...agent, status: 'weird' }], openTokens: 0 }),
      json({ name: 'a', token: '', expiresAt: 'x' }, 201),
      json({ revoked: false }),
    ]);
    await expect(api.list()).rejects.toBeInstanceOf(ResponseValidationError);
    await expect(api.createToken({ name: 'a' })).rejects.toBeInstanceOf(ResponseValidationError);
    await expect(api.revoke(agent.id)).rejects.toBeInstanceOf(ResponseValidationError);
  });
});

describe('agent schemas and errors', () => {
  it('accepts revokedAt only as an optional string', () => {
    const revoked = { ...agent, status: 'revoked', revokedAt: '2026-12-18T11:00:00Z' };
    expect(agentListResponseSchema.safeParse({ agents: [revoked], openTokens: 0 }).success).toBe(
      true,
    );
    expect(agentListResponseSchema.safeParse({ agents: [agent], openTokens: -1 }).success).toBe(
      false,
    );
  });

  it('validates the name like the API and rejects extra fields', () => {
    expect(createAgentTokenInputSchema.safeParse({ name: 'host-a' }).success).toBe(true);
    expect(createAgentTokenInputSchema.safeParse({ name: '' }).success).toBe(false);
    expect(createAgentTokenInputSchema.safeParse({ name: '../x' }).success).toBe(false);
    expect(createAgentTokenInputSchema.safeParse({ name: 'a'.repeat(64) }).success).toBe(false);
    expect(createAgentTokenInputSchema.safeParse({ name: 'a', role: 'admin' }).success).toBe(false);
  });

  it('uses fixed texts that never echo server messages', () => {
    const error = new ApiError(403, 'forbidden', [
      { path: 'x', message: 'secret-token-in-message' },
    ]);
    expect(describeAgentError(error)).toBe('You are not allowed to manage agents.');
    expect(describeAgentError(error)).not.toContain('secret-token');
  });
});
