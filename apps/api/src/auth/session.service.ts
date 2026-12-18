import { randomUUID } from 'node:crypto';
import { Inject, Injectable } from '@nestjs/common';
import { type AppConfig } from '../config/config.js';
import { APP_CONFIG } from '../config/config.module.js';
import {
  SESSION_REPOSITORY,
  USER_REPOSITORY,
  type Session,
  type SessionRepository,
  type User,
  type UserRepository,
} from '../db/repositories/types.js';
import { CLOCK, type Clock } from './clock.js';
import { isRole, type Role } from './roles.js';
import { hashToken, newToken } from './token.js';

export interface ResolvedSession {
  session: Session;
  user: User & { role: Role };
}

/**
 * Server-side sessions. The cookie holds a random 256-bit token; only its
 * SHA-256 hash is stored. A session ends at the absolute timeout
 * (`expiresAt`) or after `sessionIdleMs` without requests.
 */
@Injectable()
export class SessionService {
  constructor(
    @Inject(SESSION_REPOSITORY) private readonly sessions: SessionRepository,
    @Inject(USER_REPOSITORY) private readonly users: UserRepository,
    @Inject(APP_CONFIG) private readonly config: AppConfig,
    @Inject(CLOCK) private readonly clock: Clock,
  ) {}

  /** Every login creates a fresh token (no session fixation). */
  async create(
    userId: string,
    meta: { ip?: string; userAgent?: string },
  ): Promise<{ token: string; session: Session; maxAgeSeconds: number }> {
    const now = this.clock.now();
    await this.sessions.deleteExpired(now);
    const token = newToken();
    const session = await this.sessions.create(
      {
        id: randomUUID(),
        userId,
        tokenHash: hashToken(token),
        expiresAt: new Date(now.getTime() + this.config.sessionMaxMs),
        ip: meta.ip ?? null,
        userAgent: meta.userAgent?.slice(0, 256) ?? null,
      },
      now,
    );
    return { token, session, maxAgeSeconds: Math.floor(this.config.sessionMaxMs / 1000) };
  }

  /** Returns the live session and its user, or undefined (expired sessions are deleted). */
  async resolve(token: string | undefined): Promise<ResolvedSession | undefined> {
    if (!token) {
      return undefined;
    }
    const now = this.clock.now();
    const session = await this.sessions.findByTokenHash(hashToken(token));
    if (!session) {
      return undefined;
    }
    const idleDeadline = session.lastSeenAt.getTime() + this.config.sessionIdleMs;
    if (session.expiresAt.getTime() <= now.getTime() || idleDeadline <= now.getTime()) {
      await this.sessions.delete(session.id);
      return undefined;
    }
    const user = await this.users.findById(session.userId);
    if (!user || user.disabled || !isRole(user.role)) {
      await this.sessions.delete(session.id);
      return undefined;
    }
    await this.sessions.touch(session.id, now);
    return { session, user: { ...user, role: user.role } };
  }

  async destroy(sessionId: string): Promise<void> {
    await this.sessions.delete(sessionId);
  }
}
