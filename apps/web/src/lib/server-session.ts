import 'server-only';
import { cookies } from 'next/headers';
import { meResponseSchema, type MeResponse } from './api/schemas';
import { resolveApiUrl } from './api-url';
import { SESSION_COOKIE } from './route-protection';

/**
 * Real session check for server components: asks the API (`GET /api/auth/me`)
 * with the browser's session cookie. Returns `null` when there is no valid
 * session. The cookie is only forwarded to the configured API.
 */
export async function getSession(): Promise<MeResponse | null> {
  const token = (await cookies()).get(SESSION_COOKIE)?.value;
  if (token === undefined) {
    return null;
  }
  let response: Response;
  try {
    response = await fetch(`${resolveApiUrl()}/api/auth/me`, {
      headers: { cookie: `${SESSION_COOKIE}=${token}`, accept: 'application/json' },
      cache: 'no-store',
    });
  } catch {
    return null;
  }
  if (!response.ok) {
    return null;
  }
  const parsed = meResponseSchema.safeParse(await response.json().catch(() => null));
  return parsed.success ? parsed.data : null;
}
