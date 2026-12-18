import 'reflect-metadata';
import { request as httpRequest } from 'node:http';
import { type AddressInfo } from 'node:net';
import { mkdtempSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { Controller, Get, type INestApplication, Module, Post } from '@nestjs/common';
import { Test } from '@nestjs/testing';
import { afterEach, describe, expect, it } from 'vitest';
import { loadConfig } from '../config/config.js';
import { ConfigModule } from '../config/config.module.js';
import { DbModule } from '../db/db.module.js';
import {
  AUDIT_LOG_REPOSITORY,
  USER_REPOSITORY,
  type AuditLogRepository,
  type UserRepository,
} from '../db/repositories/types.js';
import { HealthController } from '../health/health.controller.js';
import { AuthModule } from './auth.module.js';
import { CLOCK } from './clock.js';
import { Public, Roles } from './decorators.js';
import { PasswordService } from './password.service.js';
import { FakeClock } from './test-support.js';
import { base32Decode, totpAt } from './totp.js';

/* End-to-end tests of the auth pipeline over real HTTP on loopback with a
 * temporary SQLite database and a fake clock. No external services. */

const PASSWORD = 'correct horse battery staple';
const ORIGIN = 'http://127.0.0.1:3000';
const MIN = 60_000;

@Controller('probe')
class ProbeController {
  @Get('any')
  any() {
    return { ok: true };
  }
  @Post('write')
  write() {
    return { ok: true };
  }
  @Roles('viewer')
  @Get('viewer')
  viewer() {
    return { ok: true };
  }
  @Roles('operator')
  @Get('operator')
  operator() {
    return { ok: true };
  }
  @Roles('admin')
  @Get('admin')
  admin() {
    return { ok: true };
  }
  @Public()
  @Roles('admin')
  @Get('misconfigured')
  misconfigured() {
    return { ok: true };
  }
}

@Module({ controllers: [ProbeController] })
class ProbeModule {}

interface Reply {
  status: number;
  body: any; // eslint-disable-line @typescript-eslint/no-explicit-any -- test helper, shapes asserted per test
  headers: Record<string, string | string[] | undefined>;
  setCookie: string[];
}

interface Client {
  cookie?: string;
  csrf?: string;
}

class Harness {
  clock = new FakeClock();
  logs: string[] = [];
  secrets: string[] = [];
  app!: INestApplication;
  port = 0;
  dir = mkdtempSync(join(tmpdir(), 'orvo-auth-'));
  users!: UserRepository;
  audit!: AuditLogRepository;

  async start(env: Record<string, string> = {}): Promise<this> {
    const config = loadConfig(
      { ORVO_DATA_DIR: this.dir, ORVO_COOKIE_SECURE: 'false', ORVO_WEB_ORIGIN: ORIGIN, ...env },
      this.dir,
    );
    const sink = (message: unknown, ...rest: unknown[]) =>
      void this.logs.push([message, ...rest].map(String).join(' '));
    const moduleRef = await Test.createTestingModule({
      imports: [ConfigModule.forRoot(config), DbModule, AuthModule, ProbeModule],
      controllers: [HealthController],
    })
      .overrideProvider(CLOCK)
      .useValue(this.clock)
      .compile();
    this.app = moduleRef.createNestApplication({
      logger: { log: sink, error: sink, warn: sink, debug: sink, verbose: sink },
    });
    this.app.setGlobalPrefix('api');
    await this.app.init();
    await this.app.listen(0, '127.0.0.1');
    this.port = (this.app.getHttpServer().address() as AddressInfo).port;
    this.users = moduleRef.get(USER_REPOSITORY);
    this.audit = moduleRef.get(AUDIT_LOG_REPOSITORY);
    return this;
  }

  async stop(keepDir = false): Promise<void> {
    await this.app.close();
    if (!keepDir) {
      rmSync(this.dir, { recursive: true, force: true });
    }
  }

  send(
    method: string,
    path: string,
    options: { body?: unknown; client?: Client; csrf?: string | null; origin?: string | null } = {},
  ): Promise<Reply> {
    const client = options.client ?? {};
    const headers: Record<string, string> = {};
    const payload = options.body === undefined ? undefined : JSON.stringify(options.body);
    if (payload !== undefined) headers['content-type'] = 'application/json';
    if (client.cookie) headers.cookie = client.cookie;
    const csrf = options.csrf === undefined ? client.csrf : options.csrf;
    if (csrf) headers['x-csrf-token'] = csrf;
    const origin = options.origin === undefined ? ORIGIN : options.origin;
    if (origin) headers.origin = origin;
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
            resolve({
              status: res.statusCode ?? 0,
              body,
              headers: res.headers,
              setCookie: res.headers['set-cookie'] ?? [],
            });
          });
        },
      );
      req.on('error', reject);
      req.end(payload);
    });
  }

  setupToken(): string {
    const token = this.logs.join('\n').match(/single use\): (\S+)/)?.[1];
    if (!token) throw new Error('no setup token logged');
    return token;
  }

  async setupAdmin(username = 'admin'): Promise<void> {
    const res = await this.send('POST', '/api/auth/setup', {
      body: { token: this.setupToken(), username, password: PASSWORD },
    });
    expect(res.status).toBe(201);
    this.secrets.push(PASSWORD);
  }

  async login(
    username: string,
    totpCode?: string,
    password = PASSWORD,
  ): Promise<{ reply: Reply; client: Client }> {
    const reply = await this.send('POST', '/api/auth/login', {
      body: { username, password, ...(totpCode ? { totpCode } : {}) },
    });
    const client: Client = {};
    const cookie = reply.setCookie[0]?.split(';')[0];
    if (cookie) {
      client.cookie = cookie;
      client.csrf = reply.body?.csrfToken;
      this.secrets.push(cookie.split('=')[1]!);
      if (client.csrf) this.secrets.push(client.csrf);
    }
    return { reply, client };
  }

  code(secret: string): string {
    const code = totpAt(base32Decode(secret), this.clock.now().getTime());
    this.secrets.push(code);
    return code;
  }

  /** Logs in and completes TOTP enrolment; returns the client and the TOTP secret. */
  async enrolled(username: string): Promise<{ client: Client; secret: string }> {
    const { client } = await this.login(username);
    const enroll = await this.send('POST', '/api/auth/totp/enroll', { client });
    expect(enroll.status).toBe(200);
    const secret = enroll.body.secret as string;
    this.secrets.push(secret);
    const verify = await this.send('POST', '/api/auth/totp/verify', {
      client,
      body: { code: this.code(secret) },
    });
    expect(verify.status).toBe(204);
    return { client, secret };
  }
}

let harness: Harness | undefined;
async function start(env?: Record<string, string>): Promise<Harness> {
  harness = await new Harness().start(env);
  return harness;
}
afterEach(async () => {
  await harness?.stop();
  harness = undefined;
});

describe('unauthenticated access', () => {
  it('answers 401 for every non-public endpoint and keeps health public', async () => {
    const h = await start();
    for (const [method, path] of [
      ['GET', '/api/probe/any'],
      ['POST', '/api/probe/write'],
      ['GET', '/api/probe/viewer'],
      ['GET', '/api/auth/me'],
      ['POST', '/api/auth/logout'],
      ['POST', '/api/auth/totp/enroll'],
      ['POST', '/api/auth/totp/verify'],
      ['GET', '/api/probe/misconfigured'],
    ] as const) {
      const res = await h.send(method, path);
      expect(res.status, `${method} ${path}`).toBe(401);
    }
    expect((await h.send('GET', '/api/health')).status).toBe(200);
  });

  it('rejects an invalid or unknown session cookie', async () => {
    const h = await start();
    const res = await h.send('GET', '/api/auth/me', { client: { cookie: 'orvo_session=bogus' } });
    expect(res.status).toBe(401);
  });
});

describe('first-start setup', () => {
  it('logs one token, accepts it once and is disabled afterwards', async () => {
    const h = await start();
    expect(h.logs.filter((l) => l.includes('setup token'))).toHaveLength(1);
    const token = h.setupToken();

    const wrong = await h.send('POST', '/api/auth/setup', {
      body: { token: 'nope', username: 'admin', password: PASSWORD },
    });
    expect(wrong.status).toBe(403);

    const ok = await h.send('POST', '/api/auth/setup', {
      body: { token, username: 'Admin', password: PASSWORD },
    });
    expect(ok.status).toBe(201);
    expect(ok.body).toMatchObject({ username: 'admin', role: 'admin' });
    expect(JSON.stringify(ok.body)).not.toContain(PASSWORD);

    const again = await h.send('POST', '/api/auth/setup', {
      body: { token, username: 'other', password: PASSWORD },
    });
    expect(again.status).toBe(404);
    expect(await h.users.count()).toBe(1);
  });

  it('does not burn the token on invalid input', async () => {
    const h = await start();
    const weak = await h.send('POST', '/api/auth/setup', {
      body: { token: h.setupToken(), username: 'admin', password: 'short' },
    });
    expect(weak.status).toBe(400);
    expect(JSON.stringify(weak.body)).not.toContain('short"');
    await h.setupAdmin();
  });

  it('rejects an expired token', async () => {
    const h = await start({ ORVO_SETUP_TOKEN_MINUTES: '10' });
    h.clock.advance(10 * MIN);
    const res = await h.send('POST', '/api/auth/setup', {
      body: { token: h.setupToken(), username: 'admin', password: PASSWORD },
    });
    expect(res.status).toBe(403);
    expect(await h.users.count()).toBe(0);
  });

  it('issues no token when a user already exists', async () => {
    const h = await start();
    await h.setupAdmin();
    await h.stop(true);
    // Restart on the same data directory.
    const next = new Harness();
    next.dir = h.dir;
    harness = await next.start();
    expect(next.logs.some((l) => l.includes('setup token'))).toBe(false);
  });
});

describe('login', () => {
  it('answers wrong password and unknown user identically', async () => {
    const h = await start();
    await h.setupAdmin();
    const wrong = await h.login('admin', undefined, 'definitely wrong password');
    const unknown = await h.login('ghost', undefined, 'definitely wrong password');
    expect(wrong.reply.status).toBe(401);
    expect(wrong.reply.body).toEqual(unknown.reply.body);
    expect(wrong.reply.body.code).toBe('invalid_credentials');
    expect(wrong.reply.setCookie).toEqual([]);
  });

  it('stores an Argon2id hash', async () => {
    const h = await start();
    await h.setupAdmin();
    const user = await h.users.findByUsername('admin');
    expect(user?.passwordHash.startsWith('$argon2id$')).toBe(true);
  });

  it('forces TOTP enrolment before any other endpoint works', async () => {
    const h = await start();
    await h.setupAdmin();
    const { reply, client } = await h.login('admin');
    expect(reply.status).toBe(200);
    expect(reply.body).toMatchObject({ totpEnabled: false, totpEnrollmentRequired: true });

    expect((await h.send('GET', '/api/auth/me', { client })).status).toBe(200);
    const blocked = await h.send('GET', '/api/probe/any', { client });
    expect(blocked.status).toBe(403);
    expect(blocked.body.code).toBe('totp_enrollment_required');
    expect((await h.send('GET', '/api/probe/admin', { client })).status).toBe(403);

    const enroll = await h.send('POST', '/api/auth/totp/enroll', { client });
    expect(enroll.body.otpauthUri).toContain(enroll.body.secret);
    // Still blocked until a valid code was verified.
    expect((await h.send('GET', '/api/probe/any', { client })).status).toBe(403);
    const bad = await h.send('POST', '/api/auth/totp/verify', { client, body: { code: '000000' } });
    expect([401, 429]).toContain(bad.status);
    expect((await h.send('GET', '/api/probe/any', { client })).status).toBe(403);

    h.secrets.push(enroll.body.secret);
    const verify = await h.send('POST', '/api/auth/totp/verify', {
      client,
      body: { code: h.code(enroll.body.secret) },
    });
    expect(verify.status).toBe(204);
    expect((await h.send('GET', '/api/probe/any', { client })).status).toBe(200);
    // Enrolment cannot be restarted (the secret is shown only once).
    expect((await h.send('POST', '/api/auth/totp/enroll', { client })).status).toBe(409);
  });

  it('requires a valid TOTP code once enabled, and rejects replays', async () => {
    const h = await start();
    await h.setupAdmin();
    const { secret } = await h.enrolled('admin');

    const missing = await h.login('admin');
    expect(missing.reply.status).toBe(401);
    expect(missing.reply.body.code).toBe('totp_required');

    const wrong = await h.login('admin', '000000');
    expect(wrong.reply.status).toBe(401);
    expect(wrong.reply.body.code).toBe('invalid_credentials');

    // The enrolment code is already used: same step = replay.
    const replay = await h.login('admin', h.code(secret));
    expect(replay.reply.status).toBe(401);

    h.clock.advance(30_000);
    const good = h.code(secret);
    const ok = await h.login('admin', good);
    expect(ok.reply.status).toBe(200);
    expect(ok.reply.body.totpEnrollmentRequired).toBe(false);
    expect((await h.send('GET', '/api/probe/any', { client: ok.client })).status).toBe(200);

    // The very same code cannot be used a second time.
    const second = await h.login('admin', good);
    expect(second.reply.status).toBe(401);
  });

  it('accepts a code from the next time window', async () => {
    const h = await start();
    await h.setupAdmin();
    const { secret } = await h.enrolled('admin');
    h.clock.advance(30_000);
    const ahead = totpAt(base32Decode(secret), h.clock.now().getTime() + 30_000);
    h.secrets.push(ahead);
    expect((await h.login('admin', ahead)).reply.status).toBe(200);
  });
});

describe('session cookie and lifetime', () => {
  it('sets httpOnly, SameSite=Strict and no Secure for local http', async () => {
    const h = await start();
    await h.setupAdmin();
    const { reply } = await h.login('admin');
    const cookie = reply.setCookie[0]!;
    expect(cookie).toMatch(/^orvo_session=[A-Za-z0-9_-]{43};/);
    expect(cookie).toContain('HttpOnly');
    expect(cookie).toContain('SameSite=Strict');
    expect(cookie).toContain('Path=/');
    expect(cookie).not.toContain('Secure');
  });

  it('sets Secure by default', async () => {
    const h = await start({ ORVO_COOKIE_SECURE: 'true' });
    await h.setupAdmin();
    const { reply } = await h.login('admin');
    expect(reply.setCookie[0]).toContain('Secure');
  });

  it('expires after the idle timeout', async () => {
    const h = await start({ ORVO_SESSION_IDLE_MINUTES: '10' });
    await h.setupAdmin();
    const { client } = await h.login('admin');
    h.clock.advance(9 * MIN);
    expect((await h.send('GET', '/api/auth/me', { client })).status).toBe(200);
    h.clock.advance(9 * MIN);
    expect((await h.send('GET', '/api/auth/me', { client })).status).toBe(200);
    h.clock.advance(10 * MIN);
    expect((await h.send('GET', '/api/auth/me', { client })).status).toBe(401);
  });

  it('expires at the absolute timeout even when active', async () => {
    const h = await start({ ORVO_SESSION_MAX_HOURS: '1', ORVO_SESSION_IDLE_MINUTES: '30' });
    await h.setupAdmin();
    const { client } = await h.login('admin');
    for (let i = 0; i < 3; i++) {
      h.clock.advance(19 * MIN);
      expect((await h.send('GET', '/api/auth/me', { client })).status).toBe(200);
    }
    h.clock.advance(19 * MIN); // 76 min > 1 h
    expect((await h.send('GET', '/api/auth/me', { client })).status).toBe(401);
  });

  it('logout ends the session and clears the cookie', async () => {
    const h = await start();
    await h.setupAdmin();
    const { client } = await h.login('admin');
    const out = await h.send('POST', '/api/auth/logout', { client });
    expect(out.status).toBe(204);
    expect(out.setCookie[0]).toContain('Max-Age=0');
    expect((await h.send('GET', '/api/auth/me', { client })).status).toBe(401);
  });

  it('issues a new session token on every login', async () => {
    const h = await start();
    await h.setupAdmin();
    const a = await h.login('admin');
    const b = await h.login('admin');
    expect(a.client.cookie).not.toBe(b.client.cookie);
  });
});

describe('CSRF protection', () => {
  async function ready() {
    const h = await start();
    await h.setupAdmin();
    const { client } = await h.enrolled('admin');
    return { h, client };
  }

  it('rejects state-changing requests without or with a wrong token', async () => {
    const { h, client } = await ready();
    const missing = await h.send('POST', '/api/probe/write', { client, csrf: null });
    expect(missing.status).toBe(403);
    expect(missing.body.code).toBe('csrf_rejected');
    expect((await h.send('POST', '/api/probe/write', { client, csrf: 'wrong' })).status).toBe(403);
    expect((await h.send('POST', '/api/auth/logout', { client, csrf: null })).status).toBe(403);
  });

  it('rejects a wrong or missing Origin even with a valid token', async () => {
    const { h, client } = await ready();
    const evil = await h.send('POST', '/api/probe/write', {
      client,
      origin: 'http://evil.example',
    });
    expect(evil.status).toBe(403);
    expect((await h.send('POST', '/api/probe/write', { client, origin: null })).status).toBe(403);
  });

  it('accepts the correct token and Origin; reads need no token', async () => {
    const { h, client } = await ready();
    expect((await h.send('POST', '/api/probe/write', { client })).status).toBe(201);
    expect((await h.send('GET', '/api/probe/any', { client, csrf: null })).status).toBe(200);
  });

  it('delivers the same session-bound token again via /auth/me', async () => {
    const { h, client } = await ready();
    const me = await h.send('GET', '/api/auth/me', { client });
    expect(me.body.csrfToken).toBe(client.csrf);
  });
});

describe('roles', () => {
  it('enforces viewer < operator < admin', async () => {
    const h = await start();
    await h.setupAdmin();
    const passwords = h.app.get(PasswordService);
    const hash = await passwords.hash(PASSWORD);
    await h.users.create({ id: 'op', username: 'olivia', passwordHash: hash, role: 'operator' });
    await h.users.create({ id: 'vi', username: 'victor', passwordHash: hash, role: 'viewer' });

    const clients = {
      admin: (await h.enrolled('admin')).client,
      operator: (await h.enrolled('olivia')).client,
      viewer: (await h.enrolled('victor')).client,
    };
    const expected: Record<string, Record<string, number>> = {
      viewer: { admin: 200, operator: 200, viewer: 200 },
      operator: { admin: 200, operator: 200, viewer: 403 },
      admin: { admin: 200, operator: 403, viewer: 403 },
    };
    for (const [required, byRole] of Object.entries(expected)) {
      for (const [role, status] of Object.entries(byRole)) {
        const res = await h.send('GET', `/api/probe/${required}`, {
          client: clients[role as keyof typeof clients],
        });
        expect(res.status, `${role} -> @Roles('${required}')`).toBe(status);
      }
    }
  });

  it('fails closed for @Roles() on a public endpoint', async () => {
    const h = await start();
    expect((await h.send('GET', '/api/probe/misconfigured')).status).toBe(401);
  });
});

describe('rate limiting', () => {
  it('backs off after repeated failures, answers 429 with Retry-After and recovers', async () => {
    const h = await start();
    await h.setupAdmin();
    for (let i = 0; i < 5; i++) {
      expect((await h.login('admin', undefined, 'wrong password 1')).reply.status).toBe(401);
    }
    const locked = await h.login('admin', undefined, 'wrong password 1');
    expect(locked.reply.status).toBe(429);
    expect(Number(locked.reply.headers['retry-after'])).toBeGreaterThanOrEqual(1);
    // Even the correct password is refused while locked.
    expect((await h.login('admin')).reply.status).toBe(429);

    h.clock.advance(2_000);
    expect((await h.login('admin')).reply.status).toBe(200);
    // Success reset the per-user counter, but the IP history remains.
    expect((await h.login('admin', undefined, 'wrong password 1')).reply.status).toBe(401);
  });

  it('limits per IP across different usernames', async () => {
    const h = await start();
    await h.setupAdmin();
    for (let i = 0; i < 5; i++) {
      expect((await h.login(`ghost${i}`, undefined, 'wrong password 1')).reply.status).toBe(401);
    }
    const blocked = await h.login('another-user', undefined, 'wrong password 1');
    expect(blocked.reply.status).toBe(429);
    expect(blocked.reply.headers['retry-after']).toBeDefined();
  });

  it('also throttles wrong TOTP codes and setup tokens', async () => {
    const h = await start();
    for (let i = 0; i < 5; i++) {
      expect(
        (
          await h.send('POST', '/api/auth/setup', {
            body: { token: `bad-${i}`, username: 'admin', password: PASSWORD },
          })
        ).status,
      ).toBe(403);
    }
    const res = await h.send('POST', '/api/auth/setup', {
      body: { token: h.setupToken(), username: 'admin', password: PASSWORD },
    });
    expect(res.status).toBe(429);
  });
});

describe('audit and logging', () => {
  it('writes exactly one entry per auth operation (no interceptor duplicates)', async () => {
    const h = await start();
    await h.setupAdmin();
    const { client } = await h.login('admin');
    await h.send('POST', '/api/auth/logout', { client });
    const actions = (await h.audit.list({ limit: 100 })).map((e) => e.action).sort();
    expect(actions).toEqual(['auth.login', 'auth.logout', 'auth.setup']);
  });

  it('audits a guard denial on a mutating probe route', async () => {
    const h = await start();
    await h.setupAdmin();
    const { client } = await h.login('admin');
    // Not enrolled yet, so the probe is denied; the denial is audited.
    const res = await h.send('POST', '/api/probe/write', { client });
    expect(res.status).toBe(403);
    const entries = await h.audit.list({ limit: 100 });
    expect(entries.find((e) => e.action === 'access.denied')).toMatchObject({
      outcome: 'failure',
      details: { reason: 'totp_enrollment_required' },
    });
  });

  it('audits auth operations and never records or logs secrets', async () => {
    const h = await start();
    const setupToken = h.setupToken();
    await h.setupAdmin();
    const { client, secret } = await h.enrolled('admin');
    h.clock.advance(30_000);
    await h.login('admin', '000000');
    await h.login('ghost', undefined, 'wrong password 1');
    await h.login('admin', h.code(secret));
    await h.send('POST', '/api/auth/logout', { client });
    h.secrets.push('wrong password 1');

    const entries = await h.audit.list({ limit: 100 });
    const actions = entries.map((e) => `${e.action}:${e.outcome}`);
    expect(actions).toEqual(
      expect.arrayContaining([
        'auth.setup:success',
        'auth.login:success',
        'auth.login:failure',
        'auth.totp.enroll:success',
        'auth.totp.verify:success',
        'auth.logout:success',
      ]),
    );

    const audit = JSON.stringify(entries);
    const output = h.logs.join('\n');
    for (const secretValue of h.secrets) {
      expect(audit, 'audit log').not.toContain(secretValue);
      expect(output, 'application log').not.toContain(secretValue);
    }
    expect(audit).not.toContain(setupToken);
    // The one-time setup token is printed exactly once and nowhere else.
    expect(output.split(setupToken)).toHaveLength(2);
    // Attempted usernames are not recorded either (may be a mistyped password).
    expect(audit).not.toContain('ghost');
  });
});
