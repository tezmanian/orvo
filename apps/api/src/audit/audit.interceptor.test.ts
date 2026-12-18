import 'reflect-metadata';
import {
  Body,
  Controller,
  Delete,
  ForbiddenException,
  Get,
  HttpCode,
  Param,
  Patch,
  Post,
  Put,
} from '@nestjs/common';
import { afterEach, beforeEach, describe, expect, it } from 'vitest';
import { Roles } from '../auth/decorators.js';
import { Audit, SkipAudit } from './audit.decorators.js';
import { AuditHarness } from './test-support.js';

const PASSWORD = 'correct horse battery staple';

@Controller('widgets')
class WidgetsController {
  @Post()
  create(@Body() _body: unknown) {
    return { ok: true };
  }

  @Put(':id')
  replace(@Param('id') id: string) {
    return { id };
  }

  @Patch(':id')
  @HttpCode(204)
  update(@Param('id') _id: string) {
    return undefined;
  }

  @Delete(':id')
  @Audit({ action: 'widgets.remove', targetType: 'widget' })
  remove(@Param('id') _id: string) {
    return { ok: true };
  }

  @Post('explode')
  explode() {
    throw new ForbiddenException({ statusCode: 403, code: 'nope', message: 'No' });
  }

  @Post('crash')
  crash() {
    throw new Error(`database password=${PASSWORD} failed`);
  }

  @Post('skipped')
  @SkipAudit('Test endpoint that writes its own entry')
  skipped() {
    return { ok: true };
  }

  @Get('read')
  read() {
    return { ok: true };
  }

  @Roles('admin')
  @Post('admin-only')
  adminOnly() {
    return { ok: true };
  }
}

let h: AuditHarness;
beforeEach(async () => {
  h = await new AuditHarness().start({ controllers: [WidgetsController] });
});
afterEach(() => h.stop());

const entries = async () => (await h.audit.list({ limit: 100 })).reverse();

describe('AuditInterceptor', () => {
  it('audits a successful mutation with actor, default action and status', async () => {
    const user = await h.user('operator');
    const res = await h.send('POST', '/api/widgets', { as: user, body: { name: 'a' } });
    expect(res.status).toBe(201);
    expect(await entries()).toEqual([
      expect.objectContaining({
        actorUserId: user.id,
        action: 'widgets.create',
        outcome: 'success',
        targetType: null,
        details: { method: 'POST', route: '/api/widgets', bodyKeys: ['name'], status: 201 },
      }),
    ]);
  });

  it('takes the target from the :id parameter and the status from @HttpCode', async () => {
    const user = await h.user('operator');
    await h.send('PUT', '/api/widgets/w-1', { as: user, body: {} });
    h.clock.advance(1000);
    await h.send('PATCH', '/api/widgets/w-2', { as: user, body: {} });
    const [put, patch] = await entries();
    expect(put).toMatchObject({
      action: 'widgets.replace',
      targetType: 'widgets',
      targetId: 'w-1',
      details: { route: '/api/widgets/:id', status: 200 },
    });
    expect(patch).toMatchObject({ action: 'widgets.update', targetId: 'w-2' });
    expect(patch?.details).toMatchObject({ status: 204 });
  });

  it('honours @Audit() for action and target type', async () => {
    const user = await h.user('operator');
    await h.send('DELETE', '/api/widgets/w-9', { as: user });
    expect((await entries())[0]).toMatchObject({
      action: 'widgets.remove',
      targetType: 'widget',
      targetId: 'w-9',
      outcome: 'success',
    });
  });

  it('audits a failing handler, keeps the exception unchanged and records the status', async () => {
    const user = await h.user('operator');
    const res = await h.send('POST', '/api/widgets/explode', { as: user, body: {} });
    expect(res.status).toBe(403);
    expect(res.body).toEqual({ statusCode: 403, code: 'nope', message: 'No' });
    expect(await entries()).toEqual([
      expect.objectContaining({
        action: 'widgets.explode',
        outcome: 'failure',
        details: expect.objectContaining({ status: 403 }),
      }),
    ]);
  });

  it('records 500 for unexpected errors without leaking the error message', async () => {
    const user = await h.user('operator');
    const res = await h.send('POST', '/api/widgets/crash', { as: user, body: {} });
    expect(res.status).toBe(500);
    const list = await entries();
    expect(list).toHaveLength(1);
    expect(list[0]).toMatchObject({ outcome: 'failure', details: { status: 500 } });
    expect(JSON.stringify(list)).not.toContain(PASSWORD);
  });

  it('does not audit reads', async () => {
    const user = await h.user('viewer');
    expect((await h.send('GET', '/api/widgets/read', { as: user })).status).toBe(200);
    expect(await entries()).toEqual([]);
  });

  it('does not audit endpoints with @SkipAudit(reason)', async () => {
    const user = await h.user('operator');
    expect((await h.send('POST', '/api/widgets/skipped', { as: user, body: {} })).status).toBe(201);
    expect(await entries()).toEqual([]);
  });

  it('stores body key names only, never values', async () => {
    const user = await h.user('operator');
    await h.send('POST', '/api/widgets', {
      as: user,
      body: { password: PASSWORD, token: 'tok-123', nested: { apiKey: 'key-456' } },
    });
    const list = await entries();
    expect(list[0]?.details).toMatchObject({ bodyKeys: ['password', 'token', 'nested'] });
    expect(JSON.stringify(list)).not.toMatch(/correct horse|tok-123|key-456/);
  });

  it('fails open: a broken audit write does not change the answer and is logged loudly', async () => {
    const user = await h.user('operator');
    const append = h.audit.append.bind(h.audit);
    h.audit.append = () => Promise.reject(new Error(`disk full ${PASSWORD}`));
    const res = await h.send('POST', '/api/widgets', { as: user, body: {} });
    h.audit.append = append;
    expect(res.status).toBe(201);
    expect(res.body).toEqual({ ok: true });
    const log = h.logs.join('\n');
    expect(log).toContain('AUDIT WRITE FAILED action=widgets.create');
    expect(log).not.toContain(PASSWORD);
    expect(await entries()).toEqual([]);
  });
});

describe('denials', () => {
  it('audits a role denial (403) with the actor', async () => {
    const viewer = await h.user('viewer');
    const res = await h.send('POST', '/api/widgets/admin-only', { as: viewer, body: {} });
    expect(res.status).toBe(403);
    expect(res.body.code).toBe('insufficient_role');
    expect(await entries()).toEqual([
      expect.objectContaining({
        actorUserId: viewer.id,
        action: 'access.denied',
        outcome: 'failure',
        details: {
          method: 'POST',
          route: '/api/widgets/admin-only',
          status: 403,
          reason: 'insufficient_role',
        },
      }),
    ]);
  });

  it('audits a CSRF rejection (403)', async () => {
    const user = await h.user('operator');
    const res = await h.send('POST', '/api/widgets', { as: user, body: {}, csrf: false });
    expect(res.status).toBe(403);
    expect(await entries()).toEqual([
      expect.objectContaining({
        actorUserId: user.id,
        action: 'access.denied',
        details: expect.objectContaining({ reason: 'csrf_rejected' }),
      }),
    ]);
  });

  it('audits an unauthenticated mutation (401) but not an unauthenticated read', async () => {
    expect((await h.send('POST', '/api/widgets', { body: {} })).status).toBe(401);
    expect((await h.send('GET', '/api/widgets/read')).status).toBe(401);
    expect(await entries()).toEqual([
      expect.objectContaining({
        actorUserId: null,
        action: 'access.denied',
        details: expect.objectContaining({ status: 401, reason: 'unauthenticated' }),
      }),
    ]);
  });

  it('does not record a handler-thrown 403 twice', async () => {
    const user = await h.user('operator');
    await h.send('POST', '/api/widgets/explode', { as: user, body: {} });
    expect((await entries()).map((e) => e.action)).toEqual(['widgets.explode']);
  });
});

describe('@SkipAudit', () => {
  it.each(['', '   '])('rejects an empty reason (%j)', (reason) => {
    expect(() => SkipAudit(reason)).toThrow(/reason/);
  });
});
