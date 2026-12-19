import 'reflect-metadata';
import { request as httpRequest } from 'node:http';
import { type AddressInfo } from 'node:net';
import { mkdtempSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { type INestApplication, type ModuleMetadata, type Type } from '@nestjs/common';
import { type NestExpressApplication } from '@nestjs/platform-express';
import { configureHttp } from '../http-setup.js';
import { Test, type TestingModuleBuilder } from '@nestjs/testing';
import { AuthModule } from '../auth/auth.module.js';
import { CLOCK } from '../auth/clock.js';
import { CsrfService } from '../auth/csrf.js';
import { type Role } from '../auth/roles.js';
import { SessionService } from '../auth/session.service.js';
import { hashToken } from '../auth/token.js';
import { FakeClock } from '../auth/test-support.js';
import { loadConfig } from '../config/config.js';
import { ConfigModule } from '../config/config.module.js';
import { DbModule } from '../db/db.module.js';
import {
  AUDIT_LOG_REPOSITORY,
  USER_REPOSITORY,
  type AuditLogRepository,
  type UserRepository,
} from '../db/repositories/types.js';

export const ORIGIN = 'http://127.0.0.1:3000';

export interface TestUser {
  id: string;
  cookie: string;
  csrf: string;
}

export interface Reply {
  status: number;
  headers?: Record<string, string | string[] | undefined>;
  body: any; // eslint-disable-line @typescript-eslint/no-explicit-any -- test helper, shapes asserted per test
}

/**
 * Real HTTP on loopback with a temporary SQLite database and a fake clock.
 * Users and sessions are created directly (fast, no password hashing); no
 * network beyond 127.0.0.1 and no external services.
 */
export class AuditHarness {
  clock = new FakeClock();
  logs: string[] = [];
  app!: INestApplication;
  port = 0;
  dir = mkdtempSync(join(tmpdir(), 'orvo-audit-'));
  audit!: AuditLogRepository;
  users!: UserRepository;
  private sessions!: SessionService;
  private csrf!: CsrfService;

  async start(
    extra: {
      controllers?: Type<unknown>[];
      imports?: NonNullable<ModuleMetadata['imports']>;
      env?: Record<string, string>;
      /** Override providers (e.g. the executor client) before the module compiles. */
      configure?: (builder: TestingModuleBuilder) => TestingModuleBuilder;
    } = {},
  ): Promise<this> {
    const config = loadConfig(
      {
        ORVO_DATA_DIR: this.dir,
        ORVO_COOKIE_SECURE: 'false',
        ORVO_WEB_ORIGIN: ORIGIN,
        ...extra.env,
      },
      this.dir,
    );
    const sink = (message: unknown, ...rest: unknown[]) =>
      void this.logs.push([message, ...rest].map(String).join(' '));
    const builder = Test.createTestingModule({
      imports: [ConfigModule.forRoot(config), DbModule, AuthModule, ...(extra.imports ?? [])],
      controllers: extra.controllers ?? [],
    })
      .overrideProvider(CLOCK)
      .useValue(this.clock);
    const moduleRef = await (extra.configure ? extra.configure(builder) : builder).compile();
    this.app = moduleRef.createNestApplication<NestExpressApplication>({
      logger: { log: sink, error: sink, warn: sink, debug: sink, verbose: sink },
    });
    configureHttp(this.app as NestExpressApplication);
    this.app.setGlobalPrefix('api');
    await this.app.init();
    await this.app.listen(0, '127.0.0.1');
    this.port = (this.app.getHttpServer().address() as AddressInfo).port;
    this.audit = moduleRef.get(AUDIT_LOG_REPOSITORY);
    this.users = moduleRef.get(USER_REPOSITORY);
    this.sessions = moduleRef.get(SessionService);
    this.csrf = moduleRef.get(CsrfService, { strict: false });
    return this;
  }

  async stop(): Promise<void> {
    await this.app.close();
    rmSync(this.dir, { recursive: true, force: true });
  }

  /** A fully enrolled user with a live session. */
  async user(role: Role, username: string = role): Promise<TestUser> {
    const created = await this.users.create(
      { id: `id-${username}`, username, passwordHash: 'not-a-real-hash', role },
      this.clock.now(),
    );
    await this.users.setPendingTotpSecret(created.id, 'enc', this.clock.now());
    await this.users.enableTotp(created.id, 1, this.clock.now());
    const { token } = await this.sessions.create(created.id, { ip: '127.0.0.1' });
    return {
      id: created.id,
      cookie: `orvo_session=${token}`,
      csrf: this.csrf.tokenFor(hashToken(token)),
    };
  }

  send(
    method: string,
    path: string,
    options: { as?: TestUser; body?: unknown; raw?: string; csrf?: boolean } = {},
  ): Promise<Reply> {
    const headers: Record<string, string> = {};
    const payload =
      options.raw ?? (options.body === undefined ? undefined : JSON.stringify(options.body));
    if (payload !== undefined) {
      headers['content-type'] = 'application/json';
      headers['content-length'] = String(Buffer.byteLength(payload));
    }
    if (options.as) {
      headers.cookie = options.as.cookie;
      if (options.csrf !== false) headers['x-csrf-token'] = options.as.csrf;
    }
    if (method !== 'GET') headers.origin = ORIGIN;
    return new Promise((resolve, reject) => {
      const req = httpRequest(
        { host: '127.0.0.1', port: this.port, method, path, headers, agent: false },
        (res) => {
          const chunks: Buffer[] = [];
          res.on('data', (c: Buffer) => chunks.push(c));
          res.on('end', () => {
            const text = Buffer.concat(chunks).toString('utf8');
            let body: unknown;
            try {
              body = text ? JSON.parse(text) : undefined;
            } catch {
              body = text;
            }
            resolve({ status: res.statusCode ?? 0, headers: res.headers, body });
          });
        },
      );
      req.on('error', reject);
      req.end(payload);
    });
  }
}
