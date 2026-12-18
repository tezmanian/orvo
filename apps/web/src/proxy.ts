import { NextResponse, type NextRequest } from 'next/server';
import { SESSION_COOKIE, decideByCookie } from '@/lib/route-protection';

/**
 * Convenience redirect for visitors without a session cookie. It cannot tell
 * whether the cookie is valid - the server-side `/api/auth/me` check in the
 * layouts is what actually protects the pages.
 */
export function proxy(request: NextRequest): NextResponse {
  const { pathname } = request.nextUrl;
  const decision = decideByCookie(pathname, request.cookies.has(SESSION_COOKIE));
  if (decision.action === 'redirect') {
    return NextResponse.redirect(new URL(decision.to, request.url));
  }
  return NextResponse.next();
}

export const config = {
  // Not for the API rewrite, Next.js internals and static files.
  matcher: ['/((?!api/|_next/|favicon.ico|.*\\.[a-zA-Z0-9]+$).*)'],
};
