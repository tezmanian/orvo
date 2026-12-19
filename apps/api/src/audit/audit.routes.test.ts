import 'reflect-metadata';
import { RequestMethod } from '@nestjs/common';
import { DiscoveryModule, DiscoveryService, Reflector } from '@nestjs/core';
import { Test } from '@nestjs/testing';
import { afterEach, describe, expect, it } from 'vitest';
import { AppModule } from '../app.module.js';
import { loadConfig } from '../config/config.js';
import { ExecutorClient } from '../executor/executor.client.js';
import { mkdtempSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { AuditInterceptor } from './audit.interceptor.js';
import { AUDIT_SKIP_KEY } from './audit.decorators.js';

const MUTATING = new Set([
  RequestMethod.POST,
  RequestMethod.PUT,
  RequestMethod.PATCH,
  RequestMethod.DELETE,
]);

/**
 * Route scan: every mutating route of the real application module is either
 * covered by the global audit interceptor or carries an explicit
 * `@SkipAudit(reason)`. A new POST/PUT/PATCH/DELETE route that is not in
 * EXPECTED_SKIPS must therefore be audited (the default) or this test fails
 * until the opt-out is reviewed.
 */
const EXPECTED_SKIPS = [
  'AuthController.setup',
  'AuthController.login',
  'AuthController.logout',
  'AuthController.enroll',
  'AuthController.verify',
  // CredentialsService writes the entries itself (credential type and name).
  'CredentialsController.create',
  'CredentialsController.replace',
  'CredentialsController.delete',
  // AgentsService writes the entries itself (agent name or id, never a token).
  'AgentsController.createToken',
  'AgentsController.revoke',
  // PluginActionsService writes plugin.action_invoke itself, also for rejections.
  'ResourceActionsController.invoke',
];

let dir: string | undefined;
afterEach(() => {
  if (dir) rmSync(dir, { recursive: true, force: true });
});

describe('route scan', () => {
  it('audits every mutating route or skips it explicitly with a reason', async () => {
    dir = mkdtempSync(join(tmpdir(), 'orvo-routes-'));
    const config = loadConfig({ ORVO_DATA_DIR: dir }, dir);
    const moduleRef = await Test.createTestingModule({
      imports: [AppModule.forRoot(config), DiscoveryModule],
    })
      // The real client reads mTLS files at startup; the scan needs no executor.
      .overrideProvider(ExecutorClient)
      .useValue({})
      .compile();
    const reflector = moduleRef.get(Reflector);
    const discovery = moduleRef.get(DiscoveryService);

    const audited: string[] = [];
    const skipped: string[] = [];
    for (const wrapper of discovery.getControllers()) {
      const proto = (wrapper.metatype as { prototype: object }).prototype;
      for (const name of Object.getOwnPropertyNames(proto)) {
        const handler = (proto as Record<string, unknown>)[name];
        if (name === 'constructor' || typeof handler !== 'function') continue;
        const method = Reflect.getMetadata('method', handler) as RequestMethod | undefined;
        if (method === undefined || !MUTATING.has(method)) continue;
        const id = `${wrapper.metatype?.name}.${name}`;
        const reason = reflector.get<string | undefined>(AUDIT_SKIP_KEY, handler);
        if (reason === undefined) {
          audited.push(id);
        } else {
          expect(reason.trim(), `${id}: skip reason`).not.toBe('');
          skipped.push(id);
        }
      }
    }

    // The interceptor that audits everything else is registered globally.
    expect(discovery.getProviders().some((p) => p.instance instanceof AuditInterceptor)).toBe(true);
    expect(skipped.sort()).toEqual([...EXPECTED_SKIPS].sort());
    expect(audited).not.toEqual(expect.arrayContaining(skipped));
    await moduleRef.close();
  });
});
