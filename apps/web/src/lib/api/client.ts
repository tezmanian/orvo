import { type z } from 'zod';
import {
  ApiError,
  NetworkError,
  RateLimitedError,
  ResponseValidationError,
  UnauthenticatedError,
} from './errors';
import { apiErrorBodySchema, meResponseSchema, type MeResponse } from './schemas';

export const CSRF_HEADER = 'x-csrf-token';
/** Requests that must not trigger a CSRF bootstrap (no session exists yet). */
const PUBLIC_PATHS = new Set(['/auth/login', '/auth/setup']);

export type HttpMethod = 'GET' | 'POST' | 'PUT' | 'PATCH' | 'DELETE';

export function isStateChanging(method: string): boolean {
  return !['GET', 'HEAD', 'OPTIONS'].includes(method.toUpperCase());
}

export interface ApiClientOptions {
  /** Defaults to the same-origin `/api` path that Next.js proxies to the API. */
  baseUrl?: string;
  /** Injectable for tests. */
  fetch?: typeof fetch;
}

/**
 * Thin fetch wrapper for the Orvo API. The browser only talks to its own origin;
 * the session cookie is HttpOnly and handled by the browser. The CSRF token is
 * kept in memory only (never in storage, URLs or logs) and is sent on
 * state-changing requests. The browser adds the `Origin` header itself.
 */
export class ApiClient {
  private csrfToken: string | null = null;
  private readonly baseUrl: string;
  private readonly fetchImpl: typeof fetch;

  constructor(options: ApiClientOptions = {}) {
    this.baseUrl = (options.baseUrl ?? '/api').replace(/\/+$/, '');
    this.fetchImpl = options.fetch ?? ((input, init) => fetch(input, init));
  }

  setCsrfToken(token: string | null): void {
    this.csrfToken = token;
  }

  hasCsrfToken(): boolean {
    return this.csrfToken !== null;
  }

  /** Sends a request and validates the JSON response with `schema`. */
  async json<S extends z.ZodType>(
    method: HttpMethod,
    path: string,
    schema: S,
    body?: unknown,
  ): Promise<z.output<S>> {
    const response = await this.send(method, path, body);
    let payload: unknown;
    try {
      payload = await response.json();
    } catch {
      throw new ResponseValidationError(path);
    }
    const parsed = schema.safeParse(payload);
    if (!parsed.success) {
      throw new ResponseValidationError(path);
    }
    return parsed.data;
  }

  /** Sends a request whose successful answer has no body (204). */
  async empty(method: HttpMethod, path: string, body?: unknown): Promise<void> {
    await this.send(method, path, body);
  }

  private async send(
    method: HttpMethod,
    path: string,
    body: unknown,
    isRetry = false,
  ): Promise<Response> {
    const stateChanging = isStateChanging(method);
    if (stateChanging && !this.csrfToken && !PUBLIC_PATHS.has(path)) {
      await this.loadMe();
    }

    const headers: Record<string, string> = { accept: 'application/json' };
    if (body !== undefined) {
      headers['content-type'] = 'application/json';
    }
    if (stateChanging && this.csrfToken) {
      headers[CSRF_HEADER] = this.csrfToken;
    }

    let response: Response;
    try {
      response = await this.fetchImpl(`${this.baseUrl}${path}`, {
        method,
        headers,
        body: body === undefined ? undefined : JSON.stringify(body),
        credentials: 'same-origin',
        cache: 'no-store',
      });
    } catch {
      // The underlying error is dropped on purpose: it must not leak request details.
      throw new NetworkError();
    }
    if (response.ok) {
      return response;
    }

    const error = await toApiError(response);
    if (error instanceof UnauthenticatedError) {
      this.csrfToken = null;
    }
    // A stale token (e.g. after a restart of the API) is fixed by one reload via /auth/me.
    if (error.code === 'csrf_rejected' && !isRetry && !PUBLIC_PATHS.has(path)) {
      await this.loadMe();
      return this.send(method, path, body, true);
    }
    throw error;
  }

  /** Loads the current user and remembers the CSRF token that belongs to the session. */
  async loadMe(): Promise<MeResponse> {
    const me = await this.json('GET', '/auth/me', meResponseSchema);
    this.csrfToken = me.csrfToken;
    return me;
  }
}

async function toApiError(response: Response): Promise<ApiError> {
  let body: z.infer<typeof apiErrorBodySchema> = {};
  try {
    const parsed = apiErrorBodySchema.safeParse(await response.json());
    if (parsed.success) {
      body = parsed.data;
    }
  } catch {
    // Non-JSON error body (e.g. a proxy error page): fall back to the status.
  }

  if (response.status === 429) {
    const header = Number.parseInt(response.headers.get('retry-after') ?? '', 10);
    return new RateLimitedError(Number.isFinite(header) && header >= 0 ? header : null);
  }
  if (response.status === 401 && (body.code === undefined || body.code === 'unauthenticated')) {
    return new UnauthenticatedError();
  }
  return new ApiError(response.status, body.code ?? 'unknown', body.issues);
}
