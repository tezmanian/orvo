import { join } from 'node:path';
import { Module } from '@nestjs/common';
import { APP_GUARD } from '@nestjs/core';
import { AuditModule } from '../audit/audit.module.js';
import { type AppConfig } from '../config/config.js';
import { APP_CONFIG } from '../config/config.module.js';
import { DbModule } from '../db/db.module.js';
import { AuthController } from './auth.controller.js';
import { AuthGuard } from './auth.guard.js';
import { AuthService } from './auth.service.js';
import { BootstrapService } from './bootstrap.service.js';
import { CLOCK, systemClock } from './clock.js';
import { CsrfService } from './csrf.js';
import { InMemoryLoginThrottle, LOGIN_THROTTLE } from './login-throttle.js';
import { PasswordService } from './password.service.js';
import { RolesGuard } from './roles.guard.js';
import { SecretBox, loadOrCreateKey } from './secret-box.js';
import { SessionService } from './session.service.js';
import { TotpService } from './totp.service.js';

/**
 * Authentication and authorisation. `AuthGuard` and `RolesGuard` are
 * registered globally, in this order; other modules only use the `@Public()`,
 * `@Roles()` decorators and must not add their own guards.
 */
@Module({
  imports: [DbModule, AuditModule],
  controllers: [AuthController],
  providers: [
    { provide: CLOCK, useValue: systemClock },
    {
      provide: LOGIN_THROTTLE,
      inject: [CLOCK],
      useFactory: (clock: { now(): Date }) =>
        new InMemoryLoginThrottle(() => clock.now().getTime()),
    },
    {
      provide: SecretBox,
      inject: [APP_CONFIG],
      useFactory: (config: AppConfig) =>
        new SecretBox(loadOrCreateKey(join(config.dataDir, 'secret.key'))),
    },
    PasswordService,
    TotpService,
    SessionService,
    CsrfService,
    BootstrapService,
    AuthService,
    AuthGuard,
    RolesGuard,
    { provide: APP_GUARD, useExisting: AuthGuard },
    { provide: APP_GUARD, useExisting: RolesGuard },
  ],
  exports: [AuthGuard, RolesGuard, SessionService],
})
export class AuthModule {}
