import 'reflect-metadata';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { consumerManifest, PluginStack, providerManifest } from './test-support.js';
import { PluginInvokeError } from './plugin-supervisor.service.js';
import { type InvokeParams } from './rpc/protocol.js';

let s: PluginStack;
const operator = { id: 'u-op', role: 'operator' } as const;
const viewer = { id: 'u-view', role: 'viewer' } as const;
const valid = { note: 'SECRET-NOTE', level: 2 };

beforeEach(async () => {
  s = await new PluginStack().start({
    provider: providerManifest(),
    consumer: consumerManifest(),
  });
  await s.enable('provider');
  await s.enable('consumer');
});
afterEach(() => s.stop());

const invoke = (
  actor: { id: string; role: 'viewer' | 'operator' | 'admin' },
  action: string,
  body: unknown,
  kind = 'fake.box',
) => s.actions.invoke(actor, kind, 'box1', action, body);

const audits = async () => s.auditLog('plugin.action_invoke');

async function failure(promise: Promise<unknown>): Promise<{ status: number; code: string }> {
  try {
    await promise;
  } catch (error) {
    const e = error as { getStatus(): number; getResponse(): { code: string } };
    return { status: e.getStatus(), code: e.getResponse().code };
  }
  throw new Error('expected a rejection');
}

describe('listing', () => {
  it('describes the available actions without internals', async () => {
    const list = await s.actions.actionsFor('fake.box', 'box1');
    expect(list.map((a) => a.id)).toEqual(['inspect', 'wipe', 'always']);
    expect(list[1]).toMatchObject({
      pluginId: 'consumer',
      destructive: true,
      confirm: 'Really wipe?',
      input: null,
    });
    expect(list[0]?.input?.fields.map((f) => f.name)).toEqual(['note', 'level', 'mode']);
  });
});

describe('successful invoke', () => {
  it('sends plugin.invoke with validated input and audits names only', async () => {
    const seen: InvokeParams[] = [];
    s.spawner.last('consumer').behavior.invoke = (params) => {
      seen.push(params);
      return Promise.resolve({ data: { answer: 42 } });
    };
    const result = await invoke(operator, 'inspect', { input: valid });
    expect(result).toEqual({ data: { answer: 42 } });
    expect(seen).toHaveLength(1);
    expect(seen[0]).toMatchObject({
      action: 'inspect',
      resourceKind: 'fake.box',
      resourceId: 'box1',
      input: valid,
    });
    const log = await audits();
    expect(log).toHaveLength(1);
    expect(log[0]).toMatchObject({
      actor: 'u-op',
      outcome: 'success',
      details: { actionId: 'inspect', resourceKind: 'fake.box', inputFields: ['note', 'level'] },
    });
    expect(JSON.stringify(log)).not.toContain('SECRET-NOTE');
  });

  it('runs a destructive action with confirm: true', async () => {
    await expect(invoke(operator, 'wipe', { confirm: true })).resolves.toEqual({
      data: { ok: true },
    });
    expect((await audits())[0]?.details).toMatchObject({ confirmed: true });
  });

  it('also accepts an empty body for an action without input', async () => {
    await expect(invoke(operator, 'always', undefined)).resolves.toBeDefined();
  });
});

describe('rejections (each one is audited, none reaches the plugin)', () => {
  const called = (): string[] =>
    s.spawner.last('consumer').requests.filter((r) => r === 'plugin.invoke');

  it('a viewer cannot invoke', async () => {
    expect(await failure(invoke(viewer, 'always', {}))).toEqual({
      status: 403,
      code: 'permission_denied',
    });
    expect((await audits())[0]).toMatchObject({
      actor: 'u-view',
      outcome: 'failure',
      details: { reason: 'role_required' },
    });
    expect(called()).toEqual([]);
  });

  it('destructive without confirmation', async () => {
    for (const body of [{}, { confirm: false }]) {
      expect(await failure(invoke(operator, 'wipe', body))).toEqual({
        status: 409,
        code: 'confirmation_required',
      });
    }
    const log = await audits();
    expect(log.map((e) => [e.outcome, e.details?.['reason']])).toEqual([
      ['failure', 'confirmation_required'],
      ['failure', 'confirmation_required'],
    ]);
    expect(called()).toEqual([]);
  });

  it('missing approval of executor.invoke (approval changed after the registry was built)', async () => {
    const original = s.catalog.get.bind(s.catalog);
    vi.spyOn(s.catalog, 'get').mockImplementation(async (id) => ({
      ...(await original(id)),
      approvedPermissions: ['resources.read'],
    }));
    expect(await failure(invoke(operator, 'always', {}))).toEqual({
      status: 403,
      code: 'permission_denied',
    });
    expect((await audits())[0]?.details).toMatchObject({ reason: 'permission_denied' });
    expect(called()).toEqual([]);
  });

  it.each([
    ['missing required field', {}],
    ['unknown field', { note: 'x', surprise: 1 }],
    ['wrong type', { note: 5 }],
    ['number out of range', { note: 'x', level: 9 }],
    ['non-integer', { note: 'x', level: 1.5 }],
    ['value too long', { note: 'x'.repeat(21) }],
    ['select value not offered', { note: 'x', mode: 'slow' }],
  ])('invalid input: %s', async (_name, input) => {
    const outcome = await failure(invoke(operator, 'inspect', { input }));
    expect(outcome).toEqual({ status: 400, code: 'invalid_input' });
    const entry = (await audits())[0];
    expect(entry).toMatchObject({ outcome: 'failure', details: { reason: 'invalid_input' } });
    expect(called()).toEqual([]);
  });

  it('never writes input values to the audit log', async () => {
    await failure(
      invoke(operator, 'inspect', { input: { note: 'LEAK-ME', surprise: 'LEAK-TOO' } }),
    );
    expect(JSON.stringify(await audits())).not.toMatch(/LEAK/);
  });

  it('invalid bodies', async () => {
    for (const body of [{ extra: 1 }, { confirm: 'yes' }, { input: 'x' }, { input: [] }]) {
      expect((await failure(invoke(operator, 'always', body))).code, JSON.stringify(body)).toBe(
        'invalid_request',
      );
    }
    expect(
      (await failure(invoke(operator, 'inspect', { input: { note: 'x'.repeat(20_000) } }))).status,
    ).toBe(400);
  });

  it('unknown action and unknown resource kind', async () => {
    expect(await failure(invoke(operator, 'nope', {}))).toEqual({
      status: 404,
      code: 'action_not_found',
    });
    expect((await failure(invoke(operator, 'always', {}, 'other.kind'))).status).toBe(404);
    expect((await audits()).map((e) => e.details?.['reason'])).toEqual([
      'action_not_found',
      'action_not_found',
    ]);
  });

  it('an action whose capability provider is gone is unknown', async () => {
    await s.crash('provider');
    expect((await failure(invoke(operator, 'inspect', { input: valid }))).code).toBe(
      'action_not_found',
    );
    expect(called()).toEqual([]);
  });
});

describe('disabled plugins', () => {
  it('offer no actions and cannot be invoked, with an audited 404', async () => {
    await s.catalog.disable('consumer');
    await s.time.flush();
    expect(await s.actions.actionsFor('fake.box', 'box1')).toEqual([]);
    expect(await failure(invoke(operator, 'always', {}))).toEqual({
      status: 404,
      code: 'action_not_found',
    });
    expect((await audits()).at(-1)).toMatchObject({
      actor: 'u-op',
      outcome: 'failure',
      details: { reason: 'action_not_found' },
    });
    expect(s.spawner.last('consumer').requests).not.toContain('plugin.invoke');
  });
});

describe('failures after the checks', () => {
  it('answers 503 if the plugin stopped in between', async () => {
    vi.spyOn(s.supervisor, 'invoke').mockRejectedValue(new PluginInvokeError('plugin_unavailable'));
    expect(await failure(invoke(operator, 'always', {}))).toEqual({
      status: 503,
      code: 'plugin_unavailable',
    });
    expect((await audits())[0]).toMatchObject({
      outcome: 'failure',
      details: { reason: 'plugin_unavailable' },
    });
  });

  it('answers 502 without plugin text and audits the failure', async () => {
    s.spawner.last('consumer').behavior.invoke = () => Promise.reject(new Error('plugin secret'));
    const outcome = await failure(invoke(operator, 'always', {}));
    expect(outcome).toEqual({ status: 502, code: 'plugin_error' });
    expect(JSON.stringify(await audits())).not.toContain('plugin secret');
    expect((await audits())[0]?.outcome).toBe('failure');
  });

  it('answers 504 if the plugin does not answer in time', async () => {
    s.spawner.last('consumer').behavior.invoke = 'hang';
    const pending = failure(invoke(operator, 'always', {}));
    await s.time.advance(31_000);
    expect(await pending).toEqual({ status: 504, code: 'plugin_timeout' });
  });

  it('a failing audit write does not fail the invoke', async () => {
    vi.spyOn(s.audit, 'record').mockRejectedValue(new Error('db down'));
    await expect(invoke(operator, 'always', {})).resolves.toBeDefined();
  });
});
