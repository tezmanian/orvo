import { describe, expect, it, vi } from 'vitest';
import { ApiClient } from './client';
import { createCredentialsApi } from './credentials';
import { ApiError, describeCredentialError, NetworkError, ResponseValidationError } from './errors';
import { createCredentialInputSchema, replaceCredentialInputSchema } from './schemas';

const meta = {
  id: 'abc-1',
  type: 'proxmox.token',
  name: 'pve',
  created: '2026-12-18T10:00:00Z',
  updated: '2026-12-18T11:00:00Z',
};

function setup(responses: Response[]) {
  const fetchMock = vi.fn<typeof fetch>();
  for (const response of responses) fetchMock.mockResolvedValueOnce(response);
  const client = new ApiClient({ fetch: fetchMock });
  client.setCsrfToken('csrf');
  return { api: createCredentialsApi(client), fetchMock };
}

const json = (body: unknown, status = 200) =>
  new Response(JSON.stringify(body), { status, headers: { 'content-type': 'application/json' } });

function call(fetchMock: ReturnType<typeof vi.fn<typeof fetch>>, index = 0) {
  const [url, init] = fetchMock.mock.calls[index]!;
  return {
    url: String(url),
    init: init!,
    body: init?.body ? JSON.parse(String(init.body)) : undefined,
  };
}

describe('credentials API client', () => {
  it('lists metadata and strips unknown fields such as a secret', async () => {
    const { api, fetchMock } = setup([json({ entries: [{ ...meta, secret: 'leak' }] })]);
    const entries = await api.list();
    expect(entries).toEqual([meta]);
    expect(JSON.stringify(entries)).not.toContain('leak');
    expect(call(fetchMock).url).toBe('/api/credentials');
    expect(call(fetchMock).init.method).toBe('GET');
  });

  it('creates with POST /credentials', async () => {
    const { api, fetchMock } = setup([json({ ...meta, secret: 'leak' }, 201)]);
    const created = await api.create({ type: 'proxmox.token', name: 'pve', secret: 's3cret' });
    expect(created).toEqual(meta);
    expect(call(fetchMock).init.method).toBe('POST');
    expect(call(fetchMock).body).toEqual({ type: 'proxmox.token', name: 'pve', secret: 's3cret' });
  });

  it('replaces with PUT /credentials/:id and only {secret}', async () => {
    const { api, fetchMock } = setup([json(meta)]);
    await api.replace('abc-1', { secret: 'new' });
    expect(call(fetchMock).url).toBe('/api/credentials/abc-1');
    expect(call(fetchMock).init.method).toBe('PUT');
    expect(call(fetchMock).body).toEqual({ secret: 'new' });
  });

  it('deletes with DELETE /credentials/:id and {confirm: true}', async () => {
    const { api, fetchMock } = setup([json({ deleted: true })]);
    await api.remove('abc-1');
    expect(call(fetchMock).url).toBe('/api/credentials/abc-1');
    expect(call(fetchMock).init.method).toBe('DELETE');
    expect(call(fetchMock).body).toEqual({ confirm: true });
  });

  it('rejects malformed responses', async () => {
    const { api } = setup([json({ entries: [{ id: 1 }] })]);
    await expect(api.list()).rejects.toBeInstanceOf(ResponseValidationError);
  });
});

describe('describeCredentialError', () => {
  it.each([403, 404, 409, 502, 504])('uses a fixed text for %i', (status) => {
    const text = describeCredentialError(new ApiError(status, 'whatever'));
    expect(text).not.toBe('The request failed.');
    expect(text).not.toContain('whatever');
  });

  it('does not use the setup-specific not_found text', () => {
    expect(describeCredentialError(new ApiError(404, 'not_found'))).not.toContain('Setup');
  });

  it('handles network errors', () => {
    expect(describeCredentialError(new NetworkError())).toContain('cannot be reached');
  });

  it('never echoes a secret carried in an unknown error', () => {
    expect(describeCredentialError(new Error('token=s3cret'))).toBe('Something went wrong.');
  });
});

describe('credential input schemas', () => {
  const valid = { type: 'proxmox.token', name: 'pve', secret: 'x' };

  it('accepts valid input and rejects unknown types and bad names', () => {
    expect(createCredentialInputSchema.safeParse(valid).success).toBe(true);
    expect(createCredentialInputSchema.safeParse({ ...valid, type: 'ssh.key' }).success).toBe(
      false,
    );
    expect(createCredentialInputSchema.safeParse({ ...valid, type: 'dococd.apikey' }).success).toBe(
      true,
    );
    expect(createCredentialInputSchema.safeParse({ ...valid, name: '-bad' }).success).toBe(false);
    expect(createCredentialInputSchema.safeParse({ ...valid, secret: '' }).success).toBe(false);
  });

  it('limits secrets to 8 KiB, kubeconfigs to 96 KiB', () => {
    const big = 'a'.repeat(8 * 1024 + 1);
    expect(createCredentialInputSchema.safeParse({ ...valid, secret: big }).success).toBe(false);
    expect(
      createCredentialInputSchema.safeParse({ ...valid, type: 'kubeconfig', secret: big }).success,
    ).toBe(true);
    expect(
      replaceCredentialInputSchema.safeParse({ secret: 'a'.repeat(96 * 1024 + 1) }).success,
    ).toBe(false);
  });
});
