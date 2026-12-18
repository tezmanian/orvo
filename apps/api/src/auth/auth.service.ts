import { randomUUID } from 'node:crypto';
import { ConflictException, Inject, Injectable } from '@nestjs/common';
import { USER_REPOSITORY, type UserRepository } from '../db/repositories/types.js';
import { AuthAudit } from './audit.js';
import { BootstrapService } from './bootstrap.service.js';
import { CLOCK, type Clock } from './clock.js';
import { CsrfService } from './csrf.js';
import {
  RateLimitedException,
  invalidCredentials,
  invalidSetupToken,
  setupDisabled,
  totpRequired,
} from './errors.js';
import { LOGIN_THROTTLE, type LoginThrottle } from './login-throttle.js';
import { PasswordService } from './password.service.js';
import { type AuthenticatedUser } from './request.js';
import { SessionService } from './session.service.js';
import { TotpService } from './totp.service.js';
import { totpStep } from './totp.js';

export interface RequestContext {
  ip: string;
  userAgent?: string;
}

export interface MeResponse {
  id: string;
  username: string;
  role: string;
  totpEnabled: boolean;
  /** True until TOTP enrolment is complete; only the enrolment endpoints work then. */
  totpEnrollmentRequired: boolean;
  csrfToken: string;
}

export interface LoginResult {
  /** Session token for the cookie. Never logged or put in a response body. */
  sessionToken: string;
  maxAgeSeconds: number;
  me: MeResponse;
}

@Injectable()
export class AuthService {
  constructor(
    @Inject(USER_REPOSITORY) private readonly users: UserRepository,
    @Inject(CLOCK) private readonly clock: Clock,
    @Inject(LOGIN_THROTTLE) private readonly throttle: LoginThrottle,
    private readonly passwords: PasswordService,
    private readonly totp: TotpService,
    private readonly sessions: SessionService,
    private readonly csrf: CsrfService,
    private readonly bootstrap: BootstrapService,
    private readonly audit: AuthAudit,
  ) {}

  async setup(
    input: { token: string; username: string; password: string },
    ctx: RequestContext,
  ): Promise<{ id: string; username: string; role: string }> {
    // Once a user exists the endpoint is gone (also protects against a stale token).
    if ((await this.users.count()) > 0) {
      throw setupDisabled();
    }
    const ipKey = [`ip:${ctx.ip}`];
    await this.guardRate(ipKey, 'auth.setup', null, ctx);
    if (!this.bootstrap.consume(input.token)) {
      this.throttle.recordFailure(ipKey);
      await this.audit.record({
        action: 'auth.setup',
        outcome: 'failure',
        details: { reason: 'invalid_token', ip: ctx.ip },
      });
      throw invalidSetupToken();
    }
    const passwordHash = await this.passwords.hash(input.password);
    const user = await this.users.createIfEmpty(
      { id: randomUUID(), username: input.username, passwordHash, role: 'admin' },
      this.clock.now(),
    );
    if (!user) {
      throw setupDisabled();
    }
    this.bootstrap.invalidate();
    this.throttle.recordSuccess(ipKey);
    await this.audit.record({
      action: 'auth.setup',
      outcome: 'success',
      actorUserId: user.id,
      targetType: 'user',
      targetId: user.id,
      details: { role: 'admin', ip: ctx.ip },
    });
    return { id: user.id, username: user.username, role: user.role };
  }

  async login(
    input: { username: string; password: string; totpCode?: string },
    ctx: RequestContext,
    previousSessionId?: string,
  ): Promise<LoginResult> {
    const keys = [`user:${input.username}`, `ip:${ctx.ip}`];
    await this.guardRate(keys, 'auth.login', null, ctx);

    const user = await this.users.findByUsername(input.username);
    const passwordOk =
      user !== undefined && !user.disabled
        ? await this.passwords.verify(user.passwordHash, input.password)
        : (await this.passwords.verifyDummy(input.password), false);
    if (!user || !passwordOk) {
      this.throttle.recordFailure(keys);
      // The attempted username is not logged: it may be a mistyped password.
      await this.audit.record({
        action: 'auth.login',
        outcome: 'failure',
        actorUserId: user?.id ?? null,
        details: { reason: 'invalid_credentials', ip: ctx.ip },
      });
      throw invalidCredentials();
    }

    if (user.totpEnabled && user.totpSecretEnc) {
      if (input.totpCode === undefined) {
        // Not a failed guess: the password was right, the client has to ask for a code.
        throw totpRequired();
      }
      const step = this.totp.check(
        user.id,
        user.totpSecretEnc,
        input.totpCode,
        this.clock.now().getTime(),
        user.totpLastStep,
      );
      // consumeTotpStep is atomic, so a code cannot be used twice even concurrently.
      const accepted = step !== undefined && (await this.users.consumeTotpStep(user.id, step));
      if (!accepted) {
        this.throttle.recordFailure(keys);
        await this.audit.record({
          action: 'auth.login',
          outcome: 'failure',
          actorUserId: user.id,
          details: { reason: 'invalid_totp', ip: ctx.ip },
        });
        throw invalidCredentials();
      }
    }

    // Only the per-user counter is reset: a successful login must not let an
    // attacker with one valid account erase the IP's failure history.
    this.throttle.recordSuccess([keys[0]!]);
    if (previousSessionId) {
      await this.sessions.destroy(previousSessionId);
    }
    const created = await this.sessions.create(user.id, ctx);
    await this.audit.record({
      action: 'auth.login',
      outcome: 'success',
      actorUserId: user.id,
      targetType: 'session',
      targetId: created.session.id,
      details: { ip: ctx.ip, totp: user.totpEnabled },
    });
    return {
      sessionToken: created.token,
      maxAgeSeconds: created.maxAgeSeconds,
      me: this.toMe(user, created.session.tokenHash),
    };
  }

  async logout(user: AuthenticatedUser, ctx: RequestContext): Promise<void> {
    await this.sessions.destroy(user.sessionId);
    await this.audit.record({
      action: 'auth.logout',
      outcome: 'success',
      actorUserId: user.id,
      targetType: 'session',
      targetId: user.sessionId,
      details: { ip: ctx.ip },
    });
  }

  me(user: AuthenticatedUser, sessionTokenHash: string): MeResponse {
    return this.toMe(user, sessionTokenHash);
  }

  /** Starts (or restarts) enrolment. The secret is returned here and never again. */
  async enrollTotp(
    user: AuthenticatedUser,
    ctx: RequestContext,
  ): Promise<{ secret: string; otpauthUri: string }> {
    if (user.totpEnabled) {
      throw new ConflictException({
        statusCode: 409,
        code: 'totp_already_enabled',
        message: 'TOTP is already enabled',
      });
    }
    const created = this.totp.createSecret(user.id, user.username);
    if (!(await this.users.setPendingTotpSecret(user.id, created.encrypted, this.clock.now()))) {
      throw new ConflictException({
        statusCode: 409,
        code: 'totp_already_enabled',
        message: 'TOTP is already enabled',
      });
    }
    await this.audit.record({
      action: 'auth.totp.enroll',
      outcome: 'success',
      actorUserId: user.id,
      targetType: 'user',
      targetId: user.id,
      details: { ip: ctx.ip },
    });
    return { secret: created.secret, otpauthUri: created.uri };
  }

  /** Completes enrolment with a code from the authenticator app. */
  async verifyTotp(user: AuthenticatedUser, code: string, ctx: RequestContext): Promise<void> {
    const keys = [`user:${user.username}`, `ip:${ctx.ip}`];
    await this.guardRate(keys, 'auth.totp.verify', user.id, ctx);
    const stored = await this.users.findById(user.id);
    if (!stored || stored.totpEnabled || !stored.totpSecretEnc) {
      throw new ConflictException({
        statusCode: 409,
        code: 'totp_not_pending',
        message: 'No TOTP enrolment is pending',
      });
    }
    const now = this.clock.now();
    const step = this.totp.check(stored.id, stored.totpSecretEnc, code, now.getTime(), null);
    if (step === undefined || !(await this.users.enableTotp(stored.id, step, now))) {
      this.throttle.recordFailure(keys);
      await this.audit.record({
        action: 'auth.totp.verify',
        outcome: 'failure',
        actorUserId: user.id,
        details: { reason: 'invalid_code', ip: ctx.ip },
      });
      throw invalidCredentials();
    }
    this.throttle.recordSuccess([keys[0]!]);
    await this.audit.record({
      action: 'auth.totp.verify',
      outcome: 'success',
      actorUserId: user.id,
      targetType: 'user',
      targetId: user.id,
      details: { ip: ctx.ip, step: totpStep(now.getTime()) },
    });
  }

  private toMe(
    user: { id: string; username: string; role: string; totpEnabled: boolean },
    sessionTokenHash: string,
  ): MeResponse {
    return {
      id: user.id,
      username: user.username,
      role: user.role,
      totpEnabled: user.totpEnabled,
      totpEnrollmentRequired: !user.totpEnabled,
      csrfToken: this.csrf.tokenFor(sessionTokenHash),
    };
  }

  /** Throws 429 (and audits it) if any key is locked; blocked attempts are not counted again. */
  private async guardRate(
    keys: string[],
    action: string,
    actorUserId: string | null,
    ctx: RequestContext,
  ): Promise<void> {
    const wait = this.throttle.check(keys);
    if (wait > 0) {
      await this.audit.record({
        action,
        outcome: 'failure',
        actorUserId,
        details: { reason: 'rate_limited', retryAfterSeconds: wait, ip: ctx.ip },
      });
      throw new RateLimitedException(wait);
    }
  }
}
