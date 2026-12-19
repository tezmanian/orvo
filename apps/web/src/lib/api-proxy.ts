import { resolveApiUrl } from './api-url';

/**
 * Runtime reverse proxy for `/api/*` (browser -> web -> API).
 *
 * This replaces a `rewrites()` entry in next.config.ts: Next.js evaluates
 * rewrites at BUILD time, which would bake ORVO_API_URL into the container
 * image. Here the variable is read per request, so one image works for every
 * deployment (see docs/decisions/0014-compose-deployment.md).
 *
 * It is not a generic proxy: the target host is fixed by ORVO_API_URL and the
 * resolved path must stay below `/api/`.
 */

const HOP_BY_HOP = new Set([
  'connection',
  'keep-alive',
  'proxy-authenticate',
  'proxy-authorization',
  'te',
  'trailer',
  'transfer-encoding',
  'upgrade',
  'host',
  'content-length',
]);

/** Returns the upstream URL for an incoming URL, or undefined if it is not below /api/. */
export function buildUpstreamUrl(incoming: URL, apiBase: string): URL | undefined {
  const target = new URL(incoming.pathname + incoming.search, apiBase);
  if (target.origin !== new URL(apiBase).origin || !target.pathname.startsWith('/api/')) {
    return undefined;
  }
  return target;
}

function forwardHeaders(source: Headers, dropEncoding: boolean): Headers {
  const out = new Headers();
  source.forEach((value, key) => {
    const name = key.toLowerCase();
    if (HOP_BY_HOP.has(name) || (dropEncoding && name === 'content-encoding')) {
      return;
    }
    out.append(key, value);
  });
  return out;
}

export async function proxyToApi(
  request: Request,
  env: Record<string, string | undefined> = process.env,
  fetchImpl: typeof fetch = fetch,
): Promise<Response> {
  const target = buildUpstreamUrl(new URL(request.url), resolveApiUrl(env));
  if (target === undefined) {
    return Response.json({ error: 'not_found' }, { status: 404 });
  }
  const headers = forwardHeaders(request.headers, false);
  // fetch() decodes compressed bodies itself; ask for an identity body so the
  // response can be streamed through unchanged (SSE must not be buffered).
  headers.set('accept-encoding', 'identity');
  const hasBody = request.method !== 'GET' && request.method !== 'HEAD';
  let upstream: Response;
  try {
    upstream = await fetchImpl(target, {
      method: request.method,
      headers,
      body: hasBody ? request.body : undefined,
      // Required by Node when streaming a request body.
      ...(hasBody ? { duplex: 'half' } : {}),
      redirect: 'manual',
      signal: request.signal,
    } as RequestInit);
  } catch {
    return Response.json({ error: 'api_unreachable' }, { status: 502 });
  }
  return new Response(upstream.body, {
    status: upstream.status,
    statusText: upstream.statusText,
    headers: forwardHeaders(upstream.headers, true),
  });
}
