import 'reflect-metadata';
import { afterEach, beforeEach, describe, expect, it } from 'vitest';
import { consumerManifest, PluginStack, providerManifest } from './test-support.js';

let s: PluginStack;

beforeEach(async () => {
  s = await new PluginStack().start({
    provider: providerManifest(),
    consumer: consumerManifest(),
  });
});
afterEach(() => s.stop());

const ids = async (kind = 'fake.box'): Promise<string[]> =>
  (await s.registry.actionsFor(kind)).map((a) => `${a.pluginId}/${a.id}`);

describe('availability of actions', () => {
  it('offers nothing while no plugin is enabled', async () => {
    expect(await ids()).toEqual([]);
    expect(await s.registry.listPlugins()).toEqual([]);
  });

  it("offers B's actions that need container.exec only if A and B are enabled and running", async () => {
    await s.enable('consumer');
    // B alone: the action that needs nothing is there, the ones that need container.exec are not.
    expect(await ids()).toEqual(['consumer/always']);
    await s.enable('provider');
    expect(await ids()).toEqual(['consumer/inspect', 'consumer/wipe', 'consumer/always']);
  });

  it('removes the actions when A is disabled and brings them back when A is enabled again', async () => {
    await s.enable('provider');
    await s.enable('consumer');
    expect(await ids()).toContain('consumer/inspect');
    await s.catalog.disable('provider');
    await s.time.flush();
    await s.registry.settled();
    expect(await ids()).toEqual(['consumer/always']);
    await s.catalog.enable('provider');
    await s.time.flush();
    expect(await ids()).toContain('consumer/inspect');
  });

  it('removes the actions as soon as A crashes and restores them after the restart', async () => {
    await s.enable('provider');
    await s.enable('consumer');
    let changes = 0;
    s.registry.onChange(() => changes++);
    await s.crash('provider');
    expect(s.supervisor.status('provider').status).toBe('backoff');
    expect(await ids()).toEqual(['consumer/always']);
    expect(changes).toBeGreaterThan(0);
    await s.time.advance(150);
    expect(s.supervisor.status('provider').status).toBe('running');
    expect(await ids()).toContain('consumer/inspect');
  });

  it('removes the actions when A has failed for good', async () => {
    await s.enable('provider');
    await s.enable('consumer');
    for (let i = 0; i < 5; i++) {
      await s.crash('provider');
      await s.time.advance(1000);
    }
    expect(s.supervisor.status('provider').status).toBe('failed');
    expect(await ids()).toEqual(['consumer/always']);
  });

  it('ignores plugins that are not approved or whose approval is outdated', async () => {
    await s.enable('consumer');
    // A is approved with fewer permissions than it now requests: never counts.
    await s.catalog.approve('provider', ['resources.read']);
    expect(await ids()).toEqual(['consumer/always']);
    s.fixture.write(
      'provider',
      providerManifest({ permissions: ['resources.read', 'network.manage'] }),
    );
    await s.catalog.enable('provider');
    await s.catalog.rescan();
    await s.time.flush();
    await s.registry.settled();
    expect(await ids()).toEqual(['consumer/always']);
  });

  it('does not apply an action to other resource kinds', async () => {
    await s.enable('provider');
    await s.enable('consumer');
    expect(await ids('docker.container')).toEqual([]);
  });

  it('lists enabled plugins with live status and navigation', async () => {
    await s.enable('provider');
    await s.enable('consumer');
    const list = await s.registry.listPlugins();
    expect(list.map((e) => [e.plugin.id, e.runtime.status])).toEqual([
      ['consumer', 'running'],
      ['provider', 'running'],
    ]);
    expect(list[0]?.plugin.navigation).toEqual([
      { id: 'boxes', label: 'Boxes', icon: 'box', view: 'boxes' },
    ]);
    await s.crash('consumer');
    expect((await s.registry.listPlugins())[0]?.runtime.status).toBe('backoff');
  });

  it('rejects an action at build time whose input schema cannot be validated', async () => {
    await s.stop();
    s = await new PluginStack().start({
      provider: providerManifest(),
      consumer: consumerManifest({
        actions: [
          {
            id: 'broken',
            label: 'Broken',
            targets: ['fake.box'],
            input: { fields: [{ name: 'n', type: 'number', label: 'N', min: 5, max: 1 }] },
          },
          { id: 'fine', label: 'Fine', targets: ['fake.box'] },
        ],
      }),
    });
    await s.enable('provider');
    await s.enable('consumer');
    expect(await ids()).toEqual(['consumer/fine']);
  });
});
