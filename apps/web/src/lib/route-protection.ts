/*
 * Pure route-protection logic (no Next.js imports, easy to test).
 *
 * Two layers use it:
 *  - `src/proxy.ts` only sees whether a session cookie is present. That is a
 *    convenience redirect, not a security check.
 *  - The server components call `GET /api/auth/me` and decide with the real
 *    session state. Only that check protects anything.
 */

export const SESSION_COOKIE = 'orvo_session';
export const LOGIN_PATH = '/login';
export const SETUP_PATH = '/setup';
const PUBLIC_PATHS: readonly string[] = [LOGIN_PATH, SETUP_PATH];

export function isPublicPath(pathname: string): boolean {
  return PUBLIC_PATHS.some((path) => pathname === path || pathname === `${path}/`);
}

/**
 * Only same-origin relative paths are accepted as redirect targets. Anything
 * else (absolute URLs, `//host`, `/\host`, control characters, auth pages)
 * falls back to the overview, so `?next=` cannot be used for open redirects.
 */
function hasControlChar(value: string): boolean {
  return [...value].some((char) => {
    const code = char.charCodeAt(0);
    return code < 0x20 || code === 0x7f;
  });
}

export function safeNextPath(next: string | null | undefined): string {
  if (typeof next !== 'string' || next === '' || !next.startsWith('/')) {
    return '/';
  }
  if (next.startsWith('//') || next.includes('\\') || hasControlChar(next)) {
    return '/';
  }
  const pathname = next.split(/[?#]/, 1)[0] ?? '';
  if (isPublicPath(pathname)) {
    return '/';
  }
  return next;
}

export function loginRedirectPath(from: string): string {
  const next = safeNextPath(from);
  return next === '/' ? LOGIN_PATH : `${LOGIN_PATH}?next=${encodeURIComponent(next)}`;
}

export type RouteDecision = { action: 'allow' } | { action: 'redirect'; to: string };

/** Decision of the proxy, based on the mere presence of the session cookie. */
export function decideByCookie(pathname: string, hasSessionCookie: boolean): RouteDecision {
  if (!isPublicPath(pathname) && !hasSessionCookie) {
    return { action: 'redirect', to: loginRedirectPath(pathname) };
  }
  return { action: 'allow' };
}

export interface SessionState {
  totpEnrollmentRequired: boolean;
}

/** Decision for a protected page, based on the verified session (`null` = none). */
export function decideProtected(session: SessionState | null): RouteDecision {
  if (session === null) {
    return { action: 'redirect', to: LOGIN_PATH };
  }
  if (session.totpEnrollmentRequired) {
    return { action: 'redirect', to: SETUP_PATH };
  }
  return { action: 'allow' };
}

/**
 * Decision for /login and /setup. Signed-in users with complete 2FA have no
 * business there; users with pending enrolment may only continue on /setup.
 */
export function decideAuthPage(
  pathname: typeof LOGIN_PATH | typeof SETUP_PATH,
  session: SessionState | null,
): RouteDecision {
  if (session === null) {
    return { action: 'allow' };
  }
  if (!session.totpEnrollmentRequired) {
    return { action: 'redirect', to: '/' };
  }
  return pathname === SETUP_PATH ? { action: 'allow' } : { action: 'redirect', to: SETUP_PATH };
}
