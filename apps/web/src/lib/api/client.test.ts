import { describe, expect, it, vi } from 'vitest';
import { createAuthApi } from './auth';
import { ApiClient } from './client';
import {
  ApiError,
  NetworkError,
  RateLimitedError,
  ResponseValidationError,
  UnauthenticatedError,
  describeError,
} from './errors';

const ME = {
  id: 'u1',
  username: 'admin',
  role: 'admin',
  totpEnabled: true,
  totpEnrollmentRequired: false,
  csrfToken: 'csrf-1',
};

function jsonResponse(body: unknown, status = 200, headers: Record<string, string> = {}) {
  return new Response(JSON.stringify(body), {
    status,
    headers: { 'content-type': 'application/json', ...headers },
  });
}

function setup(...responses: (Response | Error)[]) {
  const queue = [...responses];
  const fetchMock = vi.fn<typeof fetch>(async () => {
    const next = queue.shift();
    if (next === undefined) throw new Error('unexpected request');
    if (next instanceof Error) throw next;
    return next;
  });
  const client = new ApiClient({ fetch: fetchMock });
  return { client, auth: createAuthApi(client), fetchMock };
}

function headersOf(fetchMock: ReturnType<typeof setup>['fetchMock'], call: number) {
  const init = fetchMock.mock.calls[call]?.[1];
  return (init?.headers ?? {}) as Record<string, string>;
}

describe('ApiClient requests', () => {
  it('uses relative /api URLs with same-origin credentials', async () => {
    const { auth, fetchMock } = setup(jsonResponse(ME));
    await auth.me();
    expect(fetchMock.mock.calls[0]?.[0]).toBe('/api/auth/me');
    expect(fetchMock.mock.calls[0]?.[1]?.credentials).toBe('same-origin');
  });

  it('sends no CSRF header on GET', async () => {
    const { auth, fetchMock } = setup(jsonResponse(ME), jsonResponse(ME));
    await auth.me();
    await auth.me();
    expect(headersOf(fetchMock, 1)['x-csrf-token']).toBeUndefined();
  });

  it('sends the CSRF token from login on state-changing requests', async () => {
    const { auth, fetchMock } = setup(jsonResponse(ME), new Response(null, { status: 204 }));
    await auth.login({ username: 'admin', password: 'secret-password' });
    await auth.logout();
    expect(headersOf(fetchMock, 0)['x-csrf-token']).toBeUndefined();
    expect(headersOf(fetchMock, 1)['x-csrf-token']).toBe('csrf-1');
  });

  it.each(['POST', 'PUT', 'PATCH', 'DELETE'] as const)('sends the CSRF token on %s', async (m) => {
    const { client, fetchMock } = setup(jsonResponse(ME), new Response(null, { status: 204 }));
    await client.loadMe();
    await client.empty(m, '/something', { a: 1 });
    expect(headersOf(fetchMock, 1)['x-csrf-token']).toBe('csrf-1');
    expect(headersOf(fetchMock, 1)['content-type']).toBe('application/json');
  });

  it('loads the CSRF token via /auth/me when none is known yet', async () => {
    const { auth, fetchMock } = setup(
      jsonResponse(ME),
      jsonResponse({ secret: 'ABC', otpauthUri: 'otpauth://totp/x?secret=ABC' }),
    );
    await auth.enrollTotp();
    expect(fetchMock.mock.calls[0]?.[0]).toBe('/api/auth/me');
    expect(headersOf(fetchMock, 1)['x-csrf-token']).toBe('csrf-1');
  });

  it('reloads the token once after a 403 csrf_rejected and retries', async () => {
    const { client, fetchMock } = setup(
      jsonResponse(ME),
      jsonResponse({ code: 'csrf_rejected' }, 403),
      jsonResponse({ ...ME, csrfToken: 'csrf-2' }),
      new Response(null, { status: 204 }),
    );
    await client.loadMe();
    await client.empty('POST', '/auth/logout');
    expect(headersOf(fetchMock, 3)['x-csrf-token']).toBe('csrf-2');
  });

  it('does not retry a second csrf_rejected', async () => {
    const { client, fetchMock } = setup(
      jsonResponse(ME),
      jsonResponse({ code: 'csrf_rejected' }, 403),
      jsonResponse(ME),
      jsonResponse({ code: 'csrf_rejected' }, 403),
    );
    await client.loadMe();
    await expect(client.empty('POST', '/x')).rejects.toMatchObject({ code: 'csrf_rejected' });
    expect(fetchMock).toHaveBeenCalledTimes(4);
  });

  it('never stores the CSRF token outside the client instance', async () => {
    const { client } = setup(jsonResponse(ME));
    await client.loadMe();
    expect(client.hasCsrfToken()).toBe(true);
    expect(new ApiClient().hasCsrfToken()).toBe(false);
  });
});

describe('ApiClient error mapping', () => {
  it('maps 400 with issues to ApiError', async () => {
    const issues = [{ path: 'password', message: 'too short' }];
    const { auth } = setup(jsonResponse({ code: 'invalid_request', issues }, 400));
    const error = await auth.login({ username: 'a', password: 'b' }).catch((e: unknown) => e);
    expect(error).toBeInstanceOf(ApiError);
    expect(error).toMatchObject({ status: 400, code: 'invalid_request', issues });
  });

  it('maps a plain 401 to UnauthenticatedError and forgets the token', async () => {
    const { client } = setup(jsonResponse(ME), jsonResponse({ code: 'unauthenticated' }, 401));
    await client.loadMe();
    await expect(client.loadMe()).rejects.toBeInstanceOf(UnauthenticatedError);
    expect(client.hasCsrfToken()).toBe(false);
  });

  it('keeps specific 401 codes (invalid_credentials, totp_required)', async () => {
    const { auth } = setup(
      jsonResponse({ code: 'invalid_credentials' }, 401),
      jsonResponse({ code: 'totp_required' }, 401),
    );
    const input = { username: 'admin', password: 'x' };
    await expect(auth.login(input)).rejects.toMatchObject({ code: 'invalid_credentials' });
    await expect(auth.login(input)).rejects.toMatchObject({ code: 'totp_required' });
  });

  it('maps 403 to ApiError with its code', async () => {
    const { auth } = setup(jsonResponse({ code: 'invalid_setup_token' }, 403));
    await expect(
      auth.setup({ token: 't', username: 'admin', password: 'long-enough-pw' }),
    ).rejects.toMatchObject({ status: 403, code: 'invalid_setup_token' });
  });

  it('maps 429 to RateLimitedError with the Retry-After hint', async () => {
    const { auth } = setup(jsonResponse({ code: 'rate_limited' }, 429, { 'retry-after': '42' }));
    const error = await auth.login({ username: 'a', password: 'b' }).catch((e: unknown) => e);
    expect(error).toBeInstanceOf(RateLimitedError);
    expect((error as RateLimitedError).retryAfterSeconds).toBe(42);
    expect(describeError(error)).toContain('42 seconds');
  });

  it('handles 5xx with a non-JSON body', async () => {
    const { auth } = setup(new Response('<html>Bad Gateway</html>', { status: 502 }));
    const error = await auth.me().catch((e: unknown) => e);
    expect(error).toMatchObject({ status: 502, code: 'unknown' });
    expect(describeError(error)).toBe('The server failed to process the request.');
  });

  it('maps fetch failures to NetworkError', async () => {
    const { auth } = setup(new TypeError('fetch failed: ECONNREFUSED 127.0.0.1'));
    const error = await auth.me().catch((e: unknown) => e);
    expect(error).toBeInstanceOf(NetworkError);
    expect((error as Error).message).not.toContain('ECONNREFUSED');
  });

  it('does not leak submitted credentials into error messages', async () => {
    const { auth } = setup(jsonResponse({ code: 'invalid_credentials' }, 401));
    const error = (await auth
      .login({ username: 'admin', password: 'hunter2-hunter2', totpCode: '123456' })
      .catch((e: unknown) => e)) as Error;
    expect(`${error.message} ${describeError(error)}`).not.toMatch(/hunter2|123456/);
  });
});

describe('response validation', () => {
  it('rejects a response that differs from the schema', async () => {
    const { auth } = setup(jsonResponse({ ...ME, totpEnabled: 'yes' }));
    await expect(auth.me()).rejects.toBeInstanceOf(ResponseValidationError);
  });

  it('rejects a non-JSON success body', async () => {
    const { auth } = setup(new Response('ok', { status: 200 }));
    await expect(auth.me()).rejects.toBeInstanceOf(ResponseValidationError);
  });

  it('rejects an enrol response with a non-otpauth URI', async () => {
    const { auth } = setup(
      jsonResponse(ME),
      jsonResponse({ secret: 'ABC', otpauthUri: 'https://evil.example' }),
    );
    await expect(auth.enrollTotp()).rejects.toBeInstanceOf(ResponseValidationError);
  });

  it('strips unknown fields', async () => {
    const { auth } = setup(jsonResponse({ ...ME, extra: 'x' }));
    expect(await auth.me()).toEqual(ME);
  });
});
