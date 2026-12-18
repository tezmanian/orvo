import { type Role } from './roles.js';

/** The authenticated principal attached to the request by `AuthGuard`. */
export interface AuthenticatedUser {
  id: string;
  username: string;
  role: Role;
  totpEnabled: boolean;
  sessionId: string;
}

/** Minimal request shape used by the auth code (no dependency on Express types). */
export interface AuthRequest {
  method: string;
  headers: Record<string, string | string[] | undefined>;
  socket: { remoteAddress?: string };
  user?: AuthenticatedUser;
  /** Hash of the session token; used for CSRF verification. Set by `AuthGuard`. */
  sessionTokenHash?: string;
}

export interface AuthResponse {
  setHeader(name: string, value: string | string[]): unknown;
}

export function headerValue(request: AuthRequest, name: string): string | undefined {
  const value = request.headers[name];
  return Array.isArray(value) ? value[0] : value;
}

/**
 * Client address from the socket only. Forwarding headers (X-Forwarded-For)
 * are never trusted: any client could forge them to dodge rate limiting.
 */
export function clientIp(request: AuthRequest): string {
  return request.socket.remoteAddress ?? 'unknown';
}
