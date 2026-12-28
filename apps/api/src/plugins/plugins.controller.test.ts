import { afterEach, beforeEach, describe, expect, it } from 'vitest';
import { AuditHarness, type TestUser } from '../audit/test-support.js';
import { ExecutorClient } from '../executor/executor.client.js';
import { PLUGIN_SPAWNER } from './plugin-process.js';
import { PluginsModule } from './plugins.module.js';
import {
  listerManifest,
  consumerManifest,
  FakeSpawner,
  mockExecutor,
  PluginFixture,
  providerManifest,
} from './test-support.js';

let fixture: PluginFixture;
let h: AuditHarness;
let admin: TestUser;
let spawner: FakeSpawner;

async function start(): Promise<void> {
  h = await new AuditHarness().start({
    imports: [PluginsModule],
    env: { ORVO_PLUGINS_DIR: fixture.pluginsDir },
    // Fake processes: no real child process is ever started.
    configure: (builder) =>
      builder
        .overrideProvider(PLUGIN_SPAWNER)
        .useValue(spawner)
        // No real executor connection (needs certificates); calls are mocked.
        .overrideProvider(ExecutorClient)
        .useValue(mockExecutor()),
  });
  admin = await h.user('admin');
}

beforeEach(() => {
  spawner = new FakeSpawner();
  fixture = new PluginFixture();
  fixture.write('provider', providerManifest());
  fixture.write('consumer', consumerManifest());
  fixture.write('broken', '{ nope');
});
afterEach(async () => {
  await h.stop();
  fixture.cleanup();
});

async function auditActions(): Promise<{ action: string; targetId: string | null }[]> {
  const { items } = await h.audit.query({ limit: 100, offset: 0 });
  return items
    .filter((e) => e.action.startsWith('plugin.'))
    .map((e) => ({ action: e.action, targetId: e.targetId }));
}

describe('startup scan', () => {
  it('lists the plugins found at start-up with relative paths only', async () => {
    await start();
    const res = await h.send('GET', '/api/plugins', { as: admin });
    expect(res.status).toBe(200);
    expect(res.body.plugins.map((p: { id: string; state: string }) => [p.id, p.state])).toEqual([
      ['broken', 'invalid'],
      ['consumer', 'pending-approval'],
      ['provider', 'pending-approval'],
    ]);
    expect(JSON.stringify(res.body)).not.toContain(fixture.root);
    const detail = await h.send('GET', '/api/plugins/provider', { as: admin });
    expect(detail.body).toMatchObject({ path: 'provider', manifest: { id: 'fake-provider' } });
    expect(JSON.stringify(detail.body)).not.toContain(fixture.root);
    // Discovery by the scan is audited without an actor.
    expect((await auditActions()).filter((a) => a.action === 'plugin.discover')).toHaveLength(2);
  });
});

describe('runtime status', () => {
  beforeEach(start);

  const flush = (): Promise<void> => new Promise((resolve) => setTimeout(resolve, 50));

  it('shows the process status of every plugin', async () => {
    const before = await h.send('GET', '/api/plugins/provider', { as: admin });
    expect(before.body.runtime).toEqual({
      status: 'stopped',
      restartCount: 0,
      lastError: null,
      nextRetryAt: null,
    });
    await h.send('POST', '/api/plugins/provider/approve', {
      as: admin,
      body: { permissions: ['resources.read'] },
    });
    await h.send('POST', '/api/plugins/provider/enable', { as: admin, body: {} });
    await flush();
    const list = await h.send('GET', '/api/plugins', { as: admin });
    const byId = Object.fromEntries(
      list.body.plugins.map((p: { id: string; runtime: { status: string } }) => [
        p.id,
        p.runtime.status,
      ]),
    );
    expect(byId).toEqual({ broken: 'stopped', consumer: 'stopped', provider: 'running' });
    expect(spawner.specs.map((s) => s.id)).toEqual(['provider']);
    expect((await auditActions()).filter((a) => a.action === 'plugin.start')).toEqual([
      { action: 'plugin.start', targetId: 'provider' },
    ]);

    await h.send('POST', '/api/plugins/provider/disable', { as: admin, body: {} });
    await flush();
    const after = await h.send('GET', '/api/plugins/provider', { as: admin });
    expect(after.body.runtime.status).toBe('stopped');
    expect(spawner.last('provider').running).toBe(false);
  });
});

describe('access control', () => {
  const routes = [
    ['GET', '/api/plugins', undefined],
    ['GET', '/api/plugins/provider', undefined],
    ['POST', '/api/plugins/rescan', {}],
    ['POST', '/api/plugins/provider/approve', { permissions: ['resources.read'] }],
    ['POST', '/api/plugins/provider/deny', {}],
    ['POST', '/api/plugins/provider/enable', {}],
    ['POST', '/api/plugins/provider/disable', {}],
  ] as const;

  it.each(['viewer', 'operator'] as const)('answers 403 for a %s', async (role) => {
    await start();
    const user = await h.user(role);
    for (const [method, path, body] of routes) {
      expect((await h.send(method, path, { as: user, body })).status, `${method} ${path}`).toBe(
        403,
      );
    }
    expect((await h.send('GET', '/api/plugins/provider', { as: admin })).body.state).toBe(
      'pending-approval',
    );
  });

  it('answers 401 without a session', async () => {
    await start();
    for (const [method, path, body] of routes) {
      expect((await h.send(method, path, { body })).status, `${method} ${path}`).toBe(401);
    }
  });

  it('rejects state changes without a CSRF token', async () => {
    await start();
    for (const [method, path, body] of routes.filter(([m]) => m === 'POST')) {
      const res = await h.send(method, path, { as: admin, body, csrf: false });
      expect([res.status, res.body.code], path).toEqual([403, 'csrf_rejected']);
    }
    expect((await h.send('GET', '/api/plugins/provider', { as: admin })).body.state).toBe(
      'pending-approval',
    );
  });
});

describe('workflow', () => {
  beforeEach(start);

  it('approves, enables, disables and audits every change', async () => {
    const approve = await h.send('POST', '/api/plugins/provider/approve', {
      as: admin,
      body: { permissions: ['resources.read'] },
    });
    expect([approve.status, approve.body.state, approve.body.approvedPermissions]).toEqual([
      200,
      'approved',
      ['resources.read'],
    ]);
    expect(
      (await h.send('POST', '/api/plugins/provider/enable', { as: admin, body: {} })).body,
    ).toMatchObject({ state: 'enabled' });
    expect(
      (await h.send('POST', '/api/plugins/provider/disable', { as: admin, body: {} })).body,
    ).toMatchObject({ state: 'disabled' });
    expect(
      (await h.send('POST', '/api/plugins/consumer/deny', { as: admin, body: {} })).body,
    ).toMatchObject({ state: 'disabled', approvedPermissions: null });
    expect((await h.send('POST', '/api/plugins/rescan', { as: admin, body: {} })).status).toBe(200);

    const actions = await auditActions();
    for (const entry of [
      { action: 'plugin.approve', targetId: 'provider' },
      { action: 'plugin.enable', targetId: 'provider' },
      { action: 'plugin.disable', targetId: 'provider' },
      { action: 'plugin.deny', targetId: 'consumer' },
      { action: 'plugin.rescan', targetId: null },
    ]) {
      expect(actions).toContainEqual(entry);
    }
    const { items } = await h.audit.query({ action: 'plugin.approve', limit: 10, offset: 0 });
    expect(items[0]).toMatchObject({ actorUserId: admin.id, outcome: 'success' });
  });

  it('refuses to enable an unapproved plugin with 409 and audits the failure', async () => {
    const res = await h.send('POST', '/api/plugins/provider/enable', { as: admin, body: {} });
    expect([res.status, res.body.code]).toEqual([409, 'not_approved']);
    const { items } = await h.audit.query({ action: 'plugin.enable', limit: 10, offset: 0 });
    expect(items[0]).toMatchObject({ outcome: 'failure', targetId: 'provider' });
    expect((await h.send('GET', '/api/plugins/provider', { as: admin })).body.state).toBe(
      'pending-approval',
    );
  });

  it('refuses to approve a plugin with invalid manifest (409)', async () => {
    const res = await h.send('POST', '/api/plugins/broken/approve', {
      as: admin,
      body: { permissions: [] },
    });
    expect(res.status).toBe(409);
  });

  it('answers 409 when the approved permissions differ from the requested ones', async () => {
    const res = await h.send('POST', '/api/plugins/provider/approve', {
      as: admin,
      body: { permissions: ['resources.read', 'resources.write'] },
    });
    expect([res.status, res.body.code]).toEqual([409, 'permissions_mismatch']);
  });

  it('answers 400 for invalid bodies and ids, 404 for unknown plugins', async () => {
    for (const body of [
      {},
      { permissions: 'resources.read' },
      { permissions: ['root'] },
      { permissions: [], extra: 1 },
    ]) {
      const res = await h.send('POST', '/api/plugins/provider/approve', { as: admin, body });
      expect([res.status, res.body.code], JSON.stringify(body)).toEqual([400, 'invalid_request']);
    }
    expect(
      (await h.send('POST', '/api/plugins/provider/deny', { as: admin, body: { x: 1 } })).status,
    ).toBe(400);
    expect((await h.send('GET', '/api/plugins/..%2Fetc', { as: admin })).status).toBe(400);
    expect((await h.send('GET', '/api/plugins/unknown', { as: admin })).status).toBe(404);
    for (const action of ['approve', 'deny', 'enable', 'disable']) {
      const res = await h.send('POST', `/api/plugins/unknown/${action}`, {
        as: admin,
        body: action === 'approve' ? { permissions: [] } : {},
      });
      expect(res.status, action).toBe(404);
    }
  });

  it('rescan picks up changed permissions, resets the approval and audits it with actor null', async () => {
    await h.send('POST', '/api/plugins/provider/approve', {
      as: admin,
      body: { permissions: ['resources.read'] },
    });
    await h.send('POST', '/api/plugins/provider/enable', { as: admin, body: {} });

    fixture.write(
      'provider',
      providerManifest({ permissions: ['resources.read', 'network.manage'] }),
    );
    const res = await h.send('POST', '/api/plugins/rescan', { as: admin, body: {} });
    expect(res.status).toBe(200);
    const provider = res.body.plugins.find((p: { id: string }) => p.id === 'provider');
    expect(provider).toMatchObject({ state: 'pending-approval', approvedPermissions: null });

    const { items } = await h.audit.query({
      action: 'plugin.approval_reset',
      limit: 10,
      offset: 0,
    });
    expect(items).toHaveLength(1);
    expect(items[0]).toMatchObject({ actorUserId: null, targetId: 'provider' });
    expect(items[0]?.details).toMatchObject({
      oldPermissions: ['resources.read'],
      newPermissions: ['network.manage', 'resources.read'],
    });
    expect(
      (await h.send('POST', '/api/plugins/provider/enable', { as: admin, body: {} })).status,
    ).toBe(409);
  });
});

describe('plugin registry and actions', () => {
  beforeEach(start);

  const flush = (): Promise<void> => new Promise((resolve) => setTimeout(resolve, 50));
  const post = (as: TestUser, path: string, body: unknown, csrf = true) =>
    h.send('POST', path, { as, body, csrf });

  async function enableBoth(): Promise<void> {
    for (const [id, permissions] of [
      ['provider', ['resources.read']],
      ['consumer', ['executor.invoke', 'resources.read']],
    ] as const) {
      await h.send('POST', `/api/plugins/${id}/approve`, { as: admin, body: { permissions } });
      await h.send('POST', `/api/plugins/${id}/enable`, { as: admin, body: {} });
    }
    await flush();
  }

  const actionsPath = '/api/resources/fake.box/box1/actions';

  it('lets every signed-in role read the registry; the admin catalog stays admin-only', async () => {
    await enableBoth();
    const users = { viewer: await h.user('viewer'), operator: await h.user('operator'), admin };
    for (const role of ['viewer', 'operator', 'admin'] as const) {
      const user = users[role];
      const registry = await h.send('GET', '/api/plugin-registry/plugins', { as: user });
      expect(registry.status, role).toBe(200);
      expect(registry.body.plugins).toEqual([
        {
          id: 'consumer',
          name: 'Fake consumer',
          version: '0.1.0',
          runtime: 'running',
          navigation: [{ id: 'boxes', label: 'Boxes', icon: 'box', view: 'boxes' }],
        },
        expect.objectContaining({ id: 'provider', runtime: 'running' }),
      ]);
      expect(JSON.stringify(registry.body)).not.toContain(fixture.root);
      expect((await h.send('GET', actionsPath, { as: user })).status, role).toBe(200);
      expect((await h.send('GET', '/api/plugins', { as: user })).status, role).toBe(
        role === 'admin' ? 200 : 403,
      );
    }
    expect((await h.send('GET', '/api/plugin-registry/plugins')).status).toBe(401);
    expect((await h.send('GET', actionsPath)).status).toBe(401);
  });

  it('lists the actions only while the provider runs', async () => {
    const viewer = await h.user('viewer');
    expect((await h.send('GET', actionsPath, { as: viewer })).body.actions).toEqual([]);
    await enableBoth();
    const list = (await h.send('GET', actionsPath, { as: viewer })).body.actions;
    expect(list.map((a: { id: string }) => a.id)).toEqual(['inspect', 'wipe', 'always']);
    await h.send('POST', '/api/plugins/provider/disable', { as: admin, body: {} });
    await flush();
    expect(
      (await h.send('GET', actionsPath, { as: viewer })).body.actions.map(
        (a: { id: string }) => a.id,
      ),
    ).toEqual(['always']);
  });

  it('allows invoke for operator and admin, not for viewer, and audits once per call', async () => {
    await enableBoth();
    const path = `${actionsPath}/inspect`;
    const body = { input: { note: 'hello' } };
    const viewer = await h.user('viewer');
    const users = { operator: await h.user('operator'), admin };
    expect((await post(viewer, path, body)).status).toBe(403);
    for (const role of ['operator', 'admin'] as const) {
      const user = users[role];
      const res = await post(user, path, body);
      expect([res.status, res.body], role).toEqual([200, { data: { ok: true } }]);
    }
    const { items } = await h.audit.query({ action: 'plugin.action_invoke', limit: 10, offset: 0 });
    expect(items).toHaveLength(2); // the viewer was stopped by the role guard, the interceptor adds nothing
    expect(items.every((e) => e.outcome === 'success' && e.targetId === 'consumer')).toBe(true);
    expect(JSON.stringify(items)).not.toContain('hello');
  });

  it('needs a CSRF token and a session for invoke', async () => {
    await enableBoth();
    const operator = await h.user('operator');
    const path = `${actionsPath}/always`;
    expect([(await post(operator, path, {}, false)).body.code]).toEqual(['csrf_rejected']);
    expect((await h.send('POST', path, { body: {} })).status).toBe(401);
  });

  it('answers 409 for destructive without confirmation and 200 with it', async () => {
    await enableBoth();
    const operator = await h.user('operator');
    const path = `${actionsPath}/wipe`;
    const refused = await post(operator, path, {});
    expect([refused.status, refused.body.code]).toEqual([409, 'confirmation_required']);
    expect((await post(operator, path, { confirm: true })).status).toBe(200);
  });

  it('validates path parameters, body and input', async () => {
    await enableBoth();
    const operator = await h.user('operator');
    const ok = `${actionsPath}/inspect`;
    for (const body of [{ extra: 1 }, { confirm: 'yes' }, { input: [] }]) {
      expect((await post(operator, ok, body)).body.code, JSON.stringify(body)).toBe(
        'invalid_request',
      );
    }
    const bad = await post(operator, ok, { input: { note: 7 } });
    expect([bad.status, bad.body.code, bad.body.issues]).toEqual([
      400,
      'invalid_input',
      [{ path: 'note', rule: 'invalid_type' }],
    ]);
    expect(JSON.stringify(bad.body)).not.toContain('7');
    for (const path of [
      '/api/resources/BAD%20KIND/box1/actions',
      '/api/resources/fake.box/..%2Fx/actions',
      `/api/resources/fake.box/${'a'.repeat(101)}/actions`,
    ]) {
      expect((await h.send('GET', path, { as: operator })).status, path).toBe(400);
    }
    expect((await post(operator, '/api/resources/fake.box/box1/actions/BAD!', {})).status).toBe(
      400,
    );
    expect((await post(operator, `${actionsPath}/unknown`, {})).status).toBe(404);
  });

  it('has no route that runs arbitrary commands or requests', async () => {
    await enableBoth();
    const operator = await h.user('operator');
    for (const path of [
      '/api/exec',
      '/api/plugins/consumer/exec',
      '/api/resources/fake.box/box1/exec',
    ]) {
      expect((await post(operator, path, { command: 'id' })).status, path).toBe(404);
    }
  });
});

describe('resource lists', () => {
  const flush = (): Promise<void> => new Promise((resolve) => setTimeout(resolve, 50));

  it('serves GET /api/resources/:kind from the plugin and keeps the actions routes', async () => {
    fixture.write('lister', listerManifest());
    await start();
    const viewer = await h.user('viewer');
    expect((await h.send('GET', '/api/resources/fake.item')).status).toBe(401);
    // Not enabled yet: empty, not an error.
    expect((await h.send('GET', '/api/resources/fake.item', { as: viewer })).body).toEqual({
      items: [],
    });
    await h.send('POST', '/api/plugins/lister/approve', {
      as: admin,
      body: { permissions: ['resources.read', 'executor.invoke'] },
    });
    await h.send('POST', '/api/plugins/lister/enable', { as: admin, body: {} });
    await flush();
    spawner.last('lister').behavior.list = () =>
      Promise.resolve({ items: [{ id: 'a1', name: 'one', state: 'ok' }] });
    const list = await h.send('GET', '/api/resources/fake.item?host=h1', { as: viewer });
    expect([list.status, list.body]).toEqual([
      200,
      { items: [{ id: 'a1', name: 'one', state: 'ok' }] },
    ]);
    // The new route does not shadow the actions routes.
    const actions = await h.send('GET', '/api/resources/fake.item/a1/actions', { as: viewer });
    expect([actions.status, actions.body]).toEqual([200, { actions: [] }]);
    // Bad kind, unknown query keys: 400.
    expect((await h.send('GET', '/api/resources/BAD%20KIND', { as: viewer })).status).toBe(400);
    expect((await h.send('GET', '/api/resources/fake.item?cmd=ls', { as: viewer })).status).toBe(
      400,
    );
    // Disabled again: empty.
    await h.send('POST', '/api/plugins/lister/disable', { as: admin, body: {} });
    await flush();
    expect((await h.send('GET', '/api/resources/fake.item', { as: viewer })).body).toEqual({
      items: [],
    });
  });
});
