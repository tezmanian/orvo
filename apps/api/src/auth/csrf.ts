import { createHmac, timingSafeEqual } from 'node:crypto';
import { Injectable } from '@nestjs/common';
import { SecretBox } from './secret-box.js';

export const CSRF_HEADER = 'x-csrf-token';

/** Methods that change state and therefore need a CSRF token. */
export function isStateChanging(method: string): boolean {
  return !['GET', 'HEAD', 'OPTIONS'].includes(method.toUpperCase());
}

/**
 * CSRF tokens are bound to the session: HMAC(key, sessionTokenHash). They need
 * no storage, can be re-delivered by `GET /auth/me` and die with the session.
 * Together with SameSite=Strict and the Origin check this stops cross-site
 * state changes (ADR 0010).
 */
@Injectable()
export class CsrfService {
  private readonly key: Buffer;

  constructor(box: SecretBox) {
    this.key = box.deriveKey('csrf');
  }

  tokenFor(sessionTokenHash: string): string {
    return createHmac('sha256', this.key).update(sessionTokenHash).digest('base64url');
  }

  verify(sessionTokenHash: string, presented: string | undefined): boolean {
    if (presented === undefined) {
      return false;
    }
    const expected = Buffer.from(this.tokenFor(sessionTokenHash));
    const given = Buffer.from(presented);
    return given.length === expected.length && timingSafeEqual(given, expected);
  }
}
