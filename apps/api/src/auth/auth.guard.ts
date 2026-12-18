import { type CanActivate, type ExecutionContext, Inject, Injectable } from '@nestjs/common';
import { Reflector } from '@nestjs/core';
import { type AppConfig } from '../config/config.js';
import { APP_CONFIG } from '../config/config.module.js';
import { SESSION_COOKIE, parseCookies } from './cookies.js';
import { CSRF_HEADER, CsrfService, isStateChanging } from './csrf.js';
import { ALLOW_PENDING_TOTP_KEY, IS_PUBLIC_KEY } from './decorators.js';
import { csrfRejected, totpEnrollmentRequired, unauthenticated } from './errors.js';
import { type AuthRequest, headerValue } from './request.js';
import { SessionService } from './session.service.js';
import { hashToken, safeEqual } from './token.js';

/**
 * The one authentication guard, registered globally (APP_GUARD). Everything is
 * closed by default; only `@Public()` endpoints are reachable without a
 * session. Checks run in this order:
 *
 *  1. valid session            -> else 401
 *  2. TOTP enrolment complete  -> else 403 `totp_enrollment_required`
 *                                 (except `@AllowPendingTotp()` endpoints)
 *  3. CSRF token + Origin on state-changing methods -> else 403
 *
 * Roles are checked afterwards by `RolesGuard`.
 */
@Injectable()
export class AuthGuard implements CanActivate {
  constructor(
    private readonly reflector: Reflector,
    private readonly sessions: SessionService,
    private readonly csrf: CsrfService,
    @Inject(APP_CONFIG) private readonly config: AppConfig,
  ) {}

  async canActivate(context: ExecutionContext): Promise<boolean> {
    if (context.getType() !== 'http') {
      return false;
    }
    const targets = [context.getHandler(), context.getClass()];
    if (this.reflector.getAllAndOverride<boolean>(IS_PUBLIC_KEY, targets)) {
      return true;
    }
    const request = context.switchToHttp().getRequest<AuthRequest>();

    const token = parseCookies(headerValue(request, 'cookie'))[SESSION_COOKIE];
    const resolved = await this.sessions.resolve(token);
    if (!resolved || token === undefined) {
      throw unauthenticated();
    }
    request.user = {
      id: resolved.user.id,
      username: resolved.user.username,
      role: resolved.user.role,
      totpEnabled: resolved.user.totpEnabled,
      sessionId: resolved.session.id,
    };
    request.sessionTokenHash = hashToken(token);

    if (
      !resolved.user.totpEnabled &&
      !this.reflector.getAllAndOverride<boolean>(ALLOW_PENDING_TOTP_KEY, targets)
    ) {
      throw totpEnrollmentRequired();
    }

    if (isStateChanging(request.method)) {
      const origin = headerValue(request, 'origin');
      const tokenOk = this.csrf.verify(request.sessionTokenHash, headerValue(request, CSRF_HEADER));
      if (origin === undefined || !safeEqual(origin, this.config.webOrigin) || !tokenOk) {
        throw csrfRejected();
      }
    }
    return true;
  }
}
