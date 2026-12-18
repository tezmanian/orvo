import {
  Body,
  Controller,
  Get,
  HttpCode,
  Inject,
  Post,
  Req,
  Res,
  UseFilters,
} from '@nestjs/common';
import { type AppConfig } from '../config/config.js';
import { APP_CONFIG } from '../config/config.module.js';
import { AuthService, type MeResponse, type RequestContext } from './auth.service.js';
import {
  SESSION_COOKIE,
  clearSessionCookie,
  parseCookies,
  serializeSessionCookie,
} from './cookies.js';
import { SkipAudit } from '../audit/audit.decorators.js';
import { AllowPendingTotp, Public } from './decorators.js';
import { loginSchema, parseBody, setupSchema, totpVerifySchema } from './dto.js';
import { unauthenticated } from './errors.js';
import { RateLimitFilter } from './rate-limit.filter.js';
import { type AuthRequest, type AuthResponse, clientIp, headerValue } from './request.js';
import { SessionService } from './session.service.js';

// The auth endpoints are exempt from the default audit entry (see @SkipAudit): the service
// writes finer-grained entries itself (success, failure, rate limit).
const SELF_AUDITED =
  'AuthService writes its own detailed audit entries (success, failure, rate limit)';

function context(request: AuthRequest): RequestContext {
  return { ip: clientIp(request), userAgent: headerValue(request, 'user-agent') };
}

@Controller('auth')
@UseFilters(RateLimitFilter)
export class AuthController {
  constructor(
    private readonly auth: AuthService,
    private readonly sessions: SessionService,
    @Inject(APP_CONFIG) private readonly config: AppConfig,
  ) {}

  /** First-start bootstrap: creates the admin with the token from the server log. */
  @SkipAudit(SELF_AUDITED)
  @Public()
  @Post('setup')
  async setup(@Body() body: unknown, @Req() request: AuthRequest) {
    const input = parseBody(setupSchema, body);
    return this.auth.setup(input, context(request));
  }

  @SkipAudit(SELF_AUDITED)
  @Public()
  @Post('login')
  @HttpCode(200)
  async login(
    @Body() body: unknown,
    @Req() request: AuthRequest,
    @Res({ passthrough: true }) response: AuthResponse,
  ): Promise<MeResponse> {
    const input = parseBody(loginSchema, body);
    const old = parseCookies(headerValue(request, 'cookie'))[SESSION_COOKIE];
    const previous = await this.sessions.resolve(old);
    const result = await this.auth.login(input, context(request), previous?.session.id);
    response.setHeader(
      'Set-Cookie',
      serializeSessionCookie(result.sessionToken, {
        secure: this.config.cookieSecure,
        maxAgeSeconds: result.maxAgeSeconds,
      }),
    );
    return result.me;
  }

  @SkipAudit(SELF_AUDITED)
  @AllowPendingTotp()
  @Post('logout')
  @HttpCode(204)
  async logout(
    @Req() request: AuthRequest,
    @Res({ passthrough: true }) response: AuthResponse,
  ): Promise<void> {
    await this.auth.logout(this.user(request), context(request));
    response.setHeader('Set-Cookie', clearSessionCookie(this.config.cookieSecure));
  }

  @AllowPendingTotp()
  @Get('me')
  me(@Req() request: AuthRequest): MeResponse {
    return this.auth.me(this.user(request), request.sessionTokenHash ?? '');
  }

  @SkipAudit(SELF_AUDITED)
  @AllowPendingTotp()
  @Post('totp/enroll')
  @HttpCode(200)
  enroll(@Req() request: AuthRequest) {
    return this.auth.enrollTotp(this.user(request), context(request));
  }

  @SkipAudit(SELF_AUDITED)
  @AllowPendingTotp()
  @Post('totp/verify')
  @HttpCode(204)
  async verify(@Body() body: unknown, @Req() request: AuthRequest): Promise<void> {
    const input = parseBody(totpVerifySchema, body);
    await this.auth.verifyTotp(this.user(request), input.code, context(request));
  }

  private user(request: AuthRequest) {
    if (!request.user) {
      throw unauthenticated();
    }
    return request.user;
  }
}
