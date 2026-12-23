import { describe, expect, it, vi } from 'vitest';
import { buildUpstreamUrl, proxyToApi } from './api-proxy';

const env = { ORVO_API_URL: 'http://api:4000' };

describe('buildUpstreamUrl', () => {
  it('maps the path and query to the API origin', () => {
    const url = buildUpstreamUrl(
      new URL('http://web/api/docker/hosts?all=true'),
      'http://api:4000',
    );
    expect(url?.href).toBe('http://api:4000/api/docker/hosts?all=true');
  });

  it('rejects paths that leave /api/', () => {
    expect(
      buildUpstreamUrl(new URL('http://web/api/%2e%2e/secret'), 'http://api:4000'),
    ).toBeUndefined();
    expect(buildUpstreamUrl(new URL('http://web/api/../x'), 'http://api:4000')).toBeUndefined();
  });
});

describe('proxyToApi', () => {
  it('reads ORVO_API_URL per call and forwards method, cookie and csrf header', async () => {
    const fetchImpl = vi.fn(async () => new Response('{"ok":true}', { status: 201 }));
    const req = new Request('http://web/api/auth/login', {
      method: 'POST',
      headers: {
        cookie: 'sid=1',
        origin: 'http://127.0.0.1:3000',
        'x-csrf-token': 't',
        host: 'web',
      },
      body: '{}',
    });
    const res = await proxyToApi(req, env, fetchImpl as unknown as typeof fetch);
    expect(res.status).toBe(201);
    const [target, init] = fetchImpl.mock.calls[0] as unknown as [URL, RequestInit];
    expect(target.href).toBe('http://api:4000/api/auth/login');
    const sent = init.headers as Headers;
    expect(init.method).toBe('POST');
    expect(sent.get('cookie')).toBe('sid=1');
    expect(sent.get('origin')).toBe('http://127.0.0.1:3000');
    expect(sent.get('x-csrf-token')).toBe('t');
    expect(sent.has('host')).toBe(false);

    await proxyToApi(
      req.clone(),
      { ORVO_API_URL: 'http://other:1' },
      fetchImpl as unknown as typeof fetch,
    );
    expect((fetchImpl.mock.calls[1] as unknown as [URL])[0].origin).toBe('http://other:1');
  });

  it('passes the response body stream and set-cookie headers through', async () => {
    const headers = new Headers({
      'content-type': 'text/event-stream',
      'content-encoding': 'gzip',
    });
    headers.append('set-cookie', 'a=1; HttpOnly');
    headers.append('set-cookie', 'b=2');
    const fetchImpl = vi.fn(async () => new Response('data: x\n\n', { headers }));
    const res = await proxyToApi(
      new Request('http://web/api/x'),
      env,
      fetchImpl as unknown as typeof fetch,
    );
    expect(await res.text()).toBe('data: x\n\n');
    expect(res.headers.get('content-type')).toBe('text/event-stream');
    expect(res.headers.has('content-encoding')).toBe(false);
    expect(res.headers.getSetCookie()).toEqual(['a=1; HttpOnly', 'b=2']);
  });

  it('answers 502 when the API is unreachable and 404 outside /api/', async () => {
    const failing = vi.fn(async () => {
      throw new Error('ECONNREFUSED');
    });
    const res = await proxyToApi(
      new Request('http://web/api/x'),
      env,
      failing as unknown as typeof fetch,
    );
    expect(res.status).toBe(502);
    const out = await proxyToApi(
      new Request('http://web/api/%2e%2e/x'),
      env,
      failing as unknown as typeof fetch,
    );
    expect(out.status).toBe(404);
    expect(failing).toHaveBeenCalledTimes(1);
  });
});
