import { mkdirSync, readFileSync, symlinkSync, writeFileSync } from 'node:fs';
import { join } from 'node:path';
import 'reflect-metadata';
import { afterEach, beforeEach, describe, expect, it } from 'vitest';
import { AuditService } from '../audit/audit.service.js';
import { FakeClock } from '../auth/test-support.js';
import { type AppConfig } from '../config/config.js';
import { SqliteAuditLogRepository, SqlitePluginRepository } from '../db/repositories/sqlite.js';
import { type AuditEntry } from '../db/repositories/types.js';
import { createTempDb, type TempDb } from '../db/test-helpers.js';
import { MAX_MANIFEST_BYTES, PluginCatalogService } from './plugin-catalog.service.js';
import { consumerManifest, PluginFixture, providerManifest } from './test-support.js';

let fixture: PluginFixture;
let db: TempDb;
let catalog: PluginCatalogService;
let auditRepo: SqliteAuditLogRepository;

beforeEach(() => {
  fixture = new PluginFixture();
  db = createTempDb();
  const clock = new FakeClock();
  auditRepo = new SqliteAuditLogRepository(db.handle);
  catalog = new PluginCatalogService(
    { pluginsDir: fixture.pluginsDir } as AppConfig,
    new SqlitePluginRepository(db.handle),
    clock,
    new AuditService(auditRepo, clock),
  );
});
afterEach(() => {
  db.cleanup();
  fixture.cleanup();
});

const audit = async (): Promise<AuditEntry[]> => (await auditRepo.list()).reverse();
const actions = async (): Promise<string[]> => (await audit()).map((e) => e.action);

describe('discovery', () => {
  it('finds nothing without a plugin directory', async () => {
    fixture.cleanup();
    expect(await catalog.rescan()).toEqual([]);
    expect(await catalog.list()).toEqual([]);
  });

  it('puts a valid manifest into pending-approval and audits it with actor null', async () => {
    fixture.write('provider', providerManifest());
    await catalog.rescan();
    const p = await catalog.get('provider');
    expect(p).toMatchObject({
      id: 'provider',
      pluginId: 'fake-provider',
      state: 'pending-approval',
      requestedPermissions: ['resources.read'],
      approvedPermissions: null,
      path: 'provider',
      errors: [],
    });
    const [entry] = await audit();
    expect(entry).toMatchObject({
      action: 'plugin.discover',
      actorUserId: null,
      targetType: 'plugin',
      targetId: 'provider',
    });
  });

  it('requires approval even when no permissions are requested', async () => {
    fixture.write('quiet', providerManifest({ permissions: [] }));
    await catalog.rescan();
    expect((await catalog.get('quiet')).state).toBe('pending-approval');
  });

  it.each([
    ['broken JSON', '{ nope', /not valid JSON/],
    ['an invalid manifest', { manifestVersion: 1, id: 'Bad Id' }, /id/],
    ['an unsupported manifestVersion', { manifestVersion: 99 }, /manifestVersion/],
  ])('marks %s invalid with readable errors', async (_name, content, pattern) => {
    fixture.write('bad', content);
    await catalog.rescan();
    const p = await catalog.get('bad');
    expect(p.state).toBe('invalid');
    expect(p.errors.join('\n')).toMatch(pattern);
    expect(p.errors.join('\n')).not.toContain(fixture.root);
  });

  it('marks a directory without manifest invalid', async () => {
    mkdirSync(join(fixture.pluginsDir, 'empty'));
    await catalog.rescan();
    expect(await catalog.get('empty')).toMatchObject({
      state: 'invalid',
      errors: ['manifest.json not found'],
    });
  });

  it('rejects an oversized manifest without parsing it', async () => {
    fixture.write('big', ' '.repeat(MAX_MANIFEST_BYTES + 1));
    await catalog.rescan();
    expect((await catalog.get('big')).errors[0]).toMatch(/larger than 256 KiB/);
  });

  it('rejects symlinked manifests and plugin directories', async () => {
    const outside = fixture.write('../outside', providerManifest({ id: 'outside' }));
    const linked = join(fixture.pluginsDir, 'linked-manifest');
    mkdirSync(linked);
    symlinkSync(join(outside, 'manifest.json'), join(linked, 'manifest.json'));
    symlinkSync(outside, join(fixture.pluginsDir, 'linked-dir'));
    await catalog.rescan();
    expect((await catalog.get('linked-manifest')).state).toBe('invalid');
    expect((await catalog.get('linked-dir')).state).toBe('invalid');
    expect((await catalog.list()).map((p) => p.pluginId)).not.toContain('outside');
  });

  it('recognises the real UniFi plugin manifest as a valid plugin awaiting approval', async () => {
    const manifest = readFileSync(
      new URL('../../../../plugins/unifi/manifest.json', import.meta.url),
      'utf8',
    );
    fixture.write('unifi', manifest);
    await catalog.rescan();
    expect(await catalog.get('unifi')).toMatchObject({
      pluginId: 'unifi',
      state: 'pending-approval',
      requestedPermissions: ['executor.invoke', 'resources.read', 'resources.write'],
      approvedPermissions: null,
      errors: [],
    });
  });

  it('ignores plain files and directories with unsupported names', async () => {
    writeFileSync(join(fixture.pluginsDir, 'README.md'), 'x');
    fixture.write('.hidden', providerManifest());
    fixture.write('has space', providerManifest());
    await catalog.rescan();
    expect(await catalog.list()).toEqual([]);
  });
});

describe('cross-plugin checks', () => {
  it('accepts a requires that another plugin provides (fake provider + consumer)', async () => {
    fixture.write('provider', providerManifest());
    fixture.write('consumer', consumerManifest());
    await catalog.rescan();
    expect((await catalog.list()).map((p) => p.state)).toEqual([
      'pending-approval',
      'pending-approval',
    ]);
  });

  it('marks the consumer invalid when nobody provides container.exec', async () => {
    fixture.write('consumer', consumerManifest());
    await catalog.rescan();
    const p = await catalog.get('consumer');
    expect(p.state).toBe('invalid');
    expect(p.errors.join()).toMatch(/container\.exec.*not provided/);
  });

  it('marks both plugins invalid when two claim the same resource kind', async () => {
    fixture.write('a', providerManifest({ id: 'plugin-a' }));
    fixture.write('b', providerManifest({ id: 'plugin-b' }));
    await catalog.rescan();
    for (const id of ['a', 'b']) {
      const p = await catalog.get(id);
      expect(p.state, id).toBe('invalid');
      expect(p.errors.join()).toMatch(/resource kind 'fake\.box' is declared by both/);
    }
  });

  it('marks both plugins invalid on duplicate plugin ids', async () => {
    fixture.write('a', providerManifest({ resources: [], provides: [] }));
    fixture.write('b', providerManifest({ resources: [], provides: [] }));
    await catalog.rescan();
    for (const id of ['a', 'b']) {
      const p = await catalog.get(id);
      expect(p.state, id).toBe('invalid');
      expect(p.errors.join()).toMatch(/duplicate plugin id 'fake-provider'/);
    }
  });

  it('does not blame an unrelated valid plugin', async () => {
    fixture.write('a', providerManifest({ id: 'plugin-a' }));
    fixture.write('b', providerManifest({ id: 'plugin-b' }));
    fixture.write('other', providerManifest({ id: 'other', resources: [], provides: [] }));
    await catalog.rescan();
    expect((await catalog.get('other')).state).toBe('pending-approval');
  });
});

describe('approval workflow', () => {
  beforeEach(async () => {
    fixture.write('provider', providerManifest());
    await catalog.rescan();
  });

  it('cannot enable a plugin that was not approved (409)', async () => {
    await expect(catalog.enable('provider')).rejects.toMatchObject({ status: 409 });
    expect((await catalog.get('provider')).state).toBe('pending-approval');
  });

  it('approve then enable then disable', async () => {
    expect(await catalog.approve('provider', ['resources.read'])).toMatchObject({
      state: 'approved',
      approvedPermissions: ['resources.read'],
    });
    expect((await catalog.enable('provider')).state).toBe('enabled');
    expect((await catalog.disable('provider')).state).toBe('disabled');
    expect((await catalog.enable('provider')).state).toBe('enabled');
  });

  it('only accepts exactly the requested permissions', async () => {
    await expect(catalog.approve('provider', [])).rejects.toMatchObject({ status: 409 });
    await expect(
      catalog.approve('provider', ['resources.read', 'resources.write']),
    ).rejects.toMatchObject({ status: 409 });
    expect((await catalog.get('provider')).state).toBe('pending-approval');
  });

  it('deny keeps the plugin disabled and it cannot be enabled', async () => {
    const denied = await catalog.deny('provider');
    expect(denied).toMatchObject({ state: 'disabled', approvedPermissions: null });
    expect(denied.note).toMatch(/denied/i);
    await expect(catalog.enable('provider')).rejects.toMatchObject({ status: 409 });
    // The admin may change their mind later.
    expect((await catalog.approve('provider', ['resources.read'])).state).toBe('approved');
  });

  it('answers 404 for unknown ids and 409 for invalid plugins', async () => {
    await expect(catalog.get('nope')).rejects.toMatchObject({ status: 404 });
    fixture.write('bad', '{');
    await catalog.rescan();
    await expect(catalog.approve('bad', [])).rejects.toMatchObject({ status: 409 });
    await expect(catalog.enable('bad')).rejects.toMatchObject({ status: 409 });
  });

  it('rejects state changes that do not fit (disable pending, approve twice)', async () => {
    await expect(catalog.disable('provider')).rejects.toMatchObject({ status: 409 });
    await catalog.approve('provider', ['resources.read']);
    await expect(catalog.approve('provider', ['resources.read'])).rejects.toMatchObject({
      status: 409,
    });
  });
});

describe('rescan of known plugins', () => {
  beforeEach(async () => {
    fixture.write('provider', providerManifest());
    await catalog.rescan();
    await catalog.approve('provider', ['resources.read']);
    await catalog.enable('provider');
  });

  it('keeps the state of unchanged plugins and writes no audit entry', async () => {
    const before = (await audit()).length;
    expect(await catalog.rescan()).toEqual([]);
    expect((await catalog.get('provider')).state).toBe('enabled');
    expect(await audit()).toHaveLength(before);
  });

  it('keeps the state when only non-permission fields change', async () => {
    fixture.write('provider', providerManifest({ version: '0.2.0', name: 'Renamed' }));
    await catalog.rescan();
    expect(await catalog.get('provider')).toMatchObject({
      state: 'enabled',
      version: '0.2.0',
      name: 'Renamed',
    });
  });

  it.each([
    ['widened', ['resources.read', 'resources.write']],
    ['narrowed', []],
    ['replaced', ['network.manage']],
  ])('resets the approval and disables the plugin when permissions are %s', async (_n, perms) => {
    fixture.write('provider', providerManifest({ permissions: perms }));
    const changes = await catalog.rescan();
    expect(changes).toEqual([{ id: 'provider', action: 'plugin.approval_reset' }]);
    const p = await catalog.get('provider');
    expect(p).toMatchObject({
      state: 'pending-approval',
      approvedPermissions: null,
      requestedPermissions: [...perms].sort(),
    });
    await expect(catalog.enable('provider')).rejects.toMatchObject({ status: 409 });
    const entry = (await audit()).find((e) => e.action === 'plugin.approval_reset');
    expect(entry).toMatchObject({ action: 'plugin.approval_reset', actorUserId: null });
    expect(entry?.details).toMatchObject({
      previousState: 'enabled',
      oldPermissions: ['resources.read'],
      newPermissions: [...perms].sort(),
    });
  });

  it('marks a vanished plugin missing instead of deleting it, and recovers it disabled', async () => {
    fixture.remove('provider');
    expect(await catalog.rescan()).toEqual([{ id: 'provider', action: 'plugin.missing' }]);
    expect(await catalog.get('provider')).toMatchObject({ state: 'invalid', missing: true });
    await expect(catalog.enable('provider')).rejects.toMatchObject({ status: 409 });
    expect(await catalog.rescan()).toEqual([]);

    fixture.write('provider', providerManifest());
    expect(await catalog.rescan()).toEqual([{ id: 'provider', action: 'plugin.recover' }]);
    expect(await catalog.get('provider')).toMatchObject({ state: 'disabled', missing: false });
    expect((await catalog.enable('provider')).state).toBe('enabled');
  });

  it('turns an enabled plugin invalid when its manifest breaks, and audits it', async () => {
    fixture.write('provider', '{ broken');
    await catalog.rescan();
    expect((await catalog.get('provider')).state).toBe('invalid');
    expect(await actions()).toContain('plugin.invalid');
  });
});
