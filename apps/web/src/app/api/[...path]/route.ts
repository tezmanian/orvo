import { proxyToApi } from '@/lib/api-proxy';

// Never cache or prerender: every call is forwarded to the API at request time.
export const dynamic = 'force-dynamic';

// Next passes a second (context) argument, so do not hand `proxyToApi` over directly.
const handler = (request: Request): Promise<Response> => proxyToApi(request);

export const GET = handler;
export const POST = handler;
export const PUT = handler;
export const PATCH = handler;
export const DELETE = handler;
export const HEAD = handler;
export const OPTIONS = handler;
