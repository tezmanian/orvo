import { Inject, Injectable, Logger, type OnApplicationBootstrap } from '@nestjs/common';
import { type AppConfig } from '../config/config.js';
import { APP_CONFIG } from '../config/config.module.js';
import { USER_REPOSITORY, type UserRepository } from '../db/repositories/types.js';
import { CLOCK, type Clock } from './clock.js';
import { hashToken, newToken, safeEqual } from './token.js';

interface PendingToken {
  hash: string;
  expiresAt: number;
}

/**
 * First-start bootstrap. If no user exists, a one-time setup token is created
 * and printed to the log; `POST /api/auth/setup` consumes it. Only the SHA-256
 * hash is kept (in memory), the token expires after `setupTokenTtlMs`, and a
 * restart issues a new one while no user exists.
 */
@Injectable()
export class BootstrapService implements OnApplicationBootstrap {
  private readonly logger = new Logger(BootstrapService.name);
  private pending: PendingToken | undefined;

  constructor(
    @Inject(USER_REPOSITORY) private readonly users: UserRepository,
    @Inject(APP_CONFIG) private readonly config: AppConfig,
    @Inject(CLOCK) private readonly clock: Clock,
  ) {}

  async onApplicationBootstrap(): Promise<void> {
    await this.issueIfNeeded();
  }

  /** Creates and logs a setup token if no user exists. Returns whether one was issued. */
  async issueIfNeeded(): Promise<boolean> {
    if ((await this.users.count()) > 0) {
      this.pending = undefined;
      return false;
    }
    const token = newToken();
    this.pending = {
      hash: hashToken(token),
      expiresAt: this.clock.now().getTime() + this.config.setupTokenTtlMs,
    };
    const minutes = Math.round(this.config.setupTokenTtlMs / 60_000);
    // The one deliberate exception to "never log tokens": the operator needs the
    // setup token to create the admin account, and it is printed exactly once,
    // is valid for a single use and expires (ADR 0010).
    this.logger.warn(
      `No user exists yet. One-time setup token (valid ${minutes} minutes, single use): ${token}`,
    );
    return true;
  }

  /**
   * Checks the token and, if valid, consumes it (synchronously, so two
   * concurrent requests cannot both succeed). Invalid, expired and missing
   * tokens return false.
   */
  consume(token: string): boolean {
    const pending = this.pending;
    if (!pending) {
      return false;
    }
    if (pending.expiresAt <= this.clock.now().getTime()) {
      this.pending = undefined;
      return false;
    }
    if (!safeEqual(hashToken(token), pending.hash)) {
      return false;
    }
    this.pending = undefined;
    return true;
  }

  /** Called once the admin exists: no token is valid any more. */
  invalidate(): void {
    this.pending = undefined;
  }
}
