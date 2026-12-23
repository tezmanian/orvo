import 'reflect-metadata';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { AuditService } from '../audit/audit.service.js';
import { type AppConfig } from '../config/config.js';
import { SqliteAuditLogRepository, SqlitePluginRepository } from '../db/repositories/sqlite.js';
import { createTempDb, type TempDb } from '../db/test-helpers.js';
import { PluginCatalogService } from './plugin-catalog.service.js';
import { PluginStartRefused } from './plugin-process.js';
import {
  DEFAULT_SUPERVISOR_CONFIG,
  PluginSupervisorService,
  type SupervisorConfig,
} from './plugin-supervisor.service.js';
import {
  consumerManifest,
  FakeSpawner,
  FakeTime,
  PluginFixture,
  providerManifest,
} from './test-support.js';

const CONFIG: SupervisorConfig = {
  ...DEFAULT_SUPERVISOR_CONFIG,
  healthIntervalMs: 1000,
  healthTimeoutMs: 500,
  healthMissesBeforeRestart: 2,
  handshakeTimeoutMs: 1000,
  backoffBaseMs: 100,
  backoffMaxMs: 800,
  maxFailures: 4,
  stableAfterMs: 5000,
  shutdownTimeoutMs: 500,
  killGraceMs: 200,
  jitter: () => 0,
};

let fixture: PluginFixture;
let db: TempDb;
let time: FakeTime;
let spawner: FakeSpawner;
let auditRepo: SqliteAuditLogRepository;
let audit: AuditService;
let catalog: PluginCatalogService;
let supervisor: PluginSupervisorService;

function build(config: Partial<SupervisorConfig> = {}): void {
  supervisor = new PluginSupervisorService(
    { pluginsDir: fixture.pluginsDir } as AppConfig,
    catalog,
    spawner,
    time,
    time,
    audit,
    { ...CONFIG, ...config },
  );
}

beforeEach(async () => {
  fixture = new PluginFixture();
  fixture.write('provider', providerManifest());
  fixture.write('consumer', consumerManifest());
  db = createTempDb();
  time = new FakeTime();
  spawner = new FakeSpawner();
  auditRepo = new SqliteAuditLogRepository(db.handle);
  audit = new AuditService(auditRepo, time);
  catalog = new PluginCatalogService(
    { pluginsDir: fixture.pluginsDir } as AppConfig,
    new SqlitePluginRepository(db.handle),
    time,
    audit,
  );
  build();
  await catalog.rescan();
});
afterEach(async () => {
  await supervisor.onApplicationShutdown();
  db.cleanup();
  fixture.cleanup();
});

async function enable(id: 'provider' | 'consumer'): Promise<void> {
  await catalog.approve(
    id,
    id === 'provider' ? ['resources.read'] : ['executor.invoke', 'resources.read'],
  );
  await catalog.enable(id);
  await time.flush();
}

const actions = async (): Promise<string[]> =>
  (await auditRepo.list()).reverse().map((e) => `${e.action}:${e.targetId}`);

async function crash(id: string, code = 1): Promise<void> {
  spawner.last(id).exit(code);
  await time.flush();
}

describe('start and health', () => {
  it('starts an enabled plugin, completes the handshake and reports running', async () => {
    await supervisor.onModuleInit();
    expect(supervisor.status('provider').status).toBe('stopped');
    await enable('provider');
    expect(spawner.specs).toEqual([
      { id: 'provider', pluginId: 'fake-provider', pluginsDir: fixture.pluginsDir },
    ]);
    expect(spawner.last('provider').requests).toEqual(['core.handshake']);
    expect(supervisor.status('provider')).toMatchObject({ status: 'running', restartCount: 0 });
    expect(await actions()).toContain('plugin.start:provider');
  });

  it('polls health at the interval', async () => {
    await supervisor.onModuleInit();
    await enable('provider');
    await time.advance(3000);
    expect(spawner.last('provider').requests).toEqual([
      'core.handshake',
      'core.health',
      'core.health',
      'core.health',
    ]);
    expect(supervisor.status('provider').status).toBe('running');
  });

  it('starts already enabled plugins at boot', async () => {
    await enable('provider');
    expect(spawner.specs).toHaveLength(0); // supervisor not initialised yet
    await supervisor.onModuleInit();
    await time.flush();
    expect(supervisor.status('provider').status).toBe('running');
  });

  it('does not start plugins that are pending, approved only or disabled', async () => {
    await supervisor.onModuleInit();
    await catalog.approve('consumer', ['executor.invoke', 'resources.read']);
    await time.flush();
    await catalog.enable('consumer');
    await catalog.disable('consumer');
    await time.flush();
    expect(spawner.specs.filter((s) => s.id === 'consumer')).toHaveLength(1);
    expect(supervisor.status('consumer').status).toBe('stopped');
    expect(spawner.specs.filter((s) => s.id === 'provider')).toHaveLength(0);
    expect(await supervisor.start('provider')).toBe(false);
    expect(await supervisor.start('does-not-exist')).toBe(false);
  });

  it('stops the process when the approval is reset by a changed manifest', async () => {
    await supervisor.onModuleInit();
    await enable('provider');
    const proc = spawner.last('provider');
    fixture.write(
      'provider',
      providerManifest({ permissions: ['resources.read', 'executor.invoke'] }),
    );
    await catalog.rescan();
    await time.flush();
    expect(proc.running).toBe(false);
    expect(supervisor.status('provider').status).toBe('stopped');
    expect(spawner.processes['provider']).toHaveLength(1);
  });
});

describe('failures', () => {
  it('restarts after a crash with rising backoff up to the cap', async () => {
    build({ maxFailures: 10 });
    await supervisor.onModuleInit();
    await enable('provider');
    const delays: number[] = [];
    for (let i = 0; i < 6; i++) {
      await crash('provider');
      const status = supervisor.status('provider');
      expect(status.status).toBe('backoff');
      expect(status.lastError).toBe('exit');
      const delay = new Date(status.nextRetryAt as string).getTime() - time.now().getTime();
      delays.push(delay);
      await time.advance(delay - 1);
      expect(supervisor.status('provider').status).toBe('backoff');
      await time.advance(1);
      expect(supervisor.status('provider').status).toBe('running');
    }
    expect(delays).toEqual([100, 200, 400, 800, 800, 800]);
    expect(supervisor.status('provider').restartCount).toBe(6);
    const log = await actions();
    expect(log.filter((a) => a === 'plugin.failure:provider')).toHaveLength(6);
    expect(log.filter((a) => a === 'plugin.restart:provider')).toHaveLength(6);
  });

  it('resets the failure counter after a stable run', async () => {
    await supervisor.onModuleInit();
    await enable('provider');
    await crash('provider');
    await time.advance(100);
    await crash('provider'); // second consecutive failure: 200 ms
    expect(
      new Date(supervisor.status('provider').nextRetryAt as string).getTime() -
        time.now().getTime(),
    ).toBe(200);
    await time.advance(200);
    await time.advance(6000); // stable
    await crash('provider');
    expect(
      new Date(supervisor.status('provider').nextRetryAt as string).getTime() -
        time.now().getTime(),
    ).toBe(100);
  });

  it('gives up after maxFailures consecutive failures and stays failed', async () => {
    await supervisor.onModuleInit();
    await enable('provider');
    for (let i = 0; i < CONFIG.maxFailures - 1; i++) {
      await crash('provider');
      await time.advance(1000);
    }
    await crash('provider');
    expect(supervisor.status('provider')).toMatchObject({
      status: 'failed',
      nextRetryAt: null,
      lastError: 'exit',
    });
    const spawned = spawner.processes['provider']?.length;
    await time.advance(10 * 60_000);
    expect(spawner.processes['provider']).toHaveLength(spawned as number);
    expect(time.pendingTimers).toBe(0);
    const log = await actions();
    expect(log).toContain('plugin.failed:provider');
    expect(log.filter((a) => a === 'plugin.failure:provider')).toHaveLength(CONFIG.maxFailures);
    // A reconcile does not revive a failed plugin; an explicit start does.
    await supervisor.reconcile();
    expect(supervisor.status('provider').status).toBe('failed');
    expect(await supervisor.start('provider')).toBe(true);
    await time.flush();
    expect(supervisor.status('provider')).toMatchObject({ status: 'running', lastError: null });
  });

  it('restarts after missed health checks and kills the hung process', async () => {
    await supervisor.onModuleInit();
    await enable('provider');
    const first = spawner.last('provider');
    first.behavior.health = 'hang';
    await time.advance(1000); // check 1 sent
    await time.advance(500); // timeout -> miss 1
    expect(supervisor.status('provider').status).toBe('unhealthy');
    await time.advance(1000); // check 2 sent
    await time.advance(500); // miss 2 -> restart
    expect(supervisor.status('provider')).toMatchObject({
      status: 'backoff',
      lastError: 'health_timeout',
    });
    expect(first.kills).toContain('SIGTERM');
    expect(first.running).toBe(false);
    await time.advance(100);
    expect(spawner.processes['provider']).toHaveLength(2);
    expect(supervisor.status('provider').status).toBe('running');
  });

  it('recovers from one missed health check', async () => {
    await supervisor.onModuleInit();
    await enable('provider');
    const proc = spawner.last('provider');
    proc.behavior.health = 'hang';
    await time.advance(1500);
    expect(supervisor.status('provider').status).toBe('unhealthy');
    proc.behavior.health = 'ok';
    await time.advance(1000);
    expect(supervisor.status('provider').status).toBe('running');
    expect(proc.kills).toEqual([]);
  });

  it('treats an invalid health answer as a miss', async () => {
    await supervisor.onModuleInit();
    await enable('provider');
    spawner.last('provider').behavior.health = 'garbage';
    await time.advance(1000);
    expect(supervisor.status('provider').status).toBe('unhealthy');
    await time.advance(1000);
    expect(supervisor.status('provider')).toMatchObject({
      status: 'backoff',
      lastError: 'health_failed',
    });
  });

  it('fails the start on a wrong protocol version in the handshake', async () => {
    spawner.script['provider'] = () => ({
      handshake: { protocolVersion: 99, manifestVersion: 1, pluginId: 'fake-provider' },
    });
    await supervisor.onModuleInit();
    await enable('provider');
    expect(supervisor.status('provider')).toMatchObject({
      status: 'backoff',
      lastError: 'handshake_failed',
    });
    expect(spawner.last('provider').running).toBe(false);
    expect(await actions()).not.toContain('plugin.start:provider');
  });

  it('fails the start when the handshake never answers', async () => {
    spawner.script['provider'] = () => ({ handshake: 'hang' });
    await supervisor.onModuleInit();
    await enable('provider');
    expect(supervisor.status('provider').status).toBe('starting');
    await time.advance(1000);
    expect(supervisor.status('provider')).toMatchObject({
      status: 'backoff',
      lastError: 'handshake_failed',
    });
  });

  it('restarts a plugin that sends an oversized message', async () => {
    build({ maxMessageBytes: 200 });
    await supervisor.onModuleInit();
    await enable('provider');
    const proc = spawner.last('provider');
    proc.channel.fromPlugin('z'.repeat(500));
    await time.flush();
    expect(supervisor.status('provider')).toMatchObject({
      status: 'backoff',
      lastError: 'protocol_message_too_large',
    });
    expect(proc.running).toBe(false);
  });

  it('does not retry a refused start and ends in failed at once', async () => {
    spawner.script['provider'] = () => new PluginStartRefused('plugin entry is a symlink');
    await supervisor.onModuleInit();
    await enable('provider');
    expect(supervisor.status('provider')).toMatchObject({
      status: 'failed',
      lastError: 'start_refused',
    });
    await time.advance(60_000);
    expect(spawner.specs).toHaveLength(1);
  });

  it('keeps retrying when the spawn itself fails', async () => {
    let calls = 0;
    spawner.script['provider'] = () => (calls++ < 1 ? new Error('EAGAIN') : {});
    await supervisor.onModuleInit();
    await enable('provider');
    expect(supervisor.status('provider')).toMatchObject({
      status: 'backoff',
      lastError: 'spawn_failed',
    });
    await time.advance(100);
    expect(supervisor.status('provider').status).toBe('running');
  });

  it('does not restart a plugin that was disabled while waiting for the retry', async () => {
    await supervisor.onModuleInit();
    await enable('provider');
    await crash('provider');
    await catalog.disable('provider');
    await time.flush();
    expect(supervisor.status('provider').status).toBe('stopped');
    await time.advance(5000);
    expect(spawner.processes['provider']).toHaveLength(1);
    expect(time.pendingTimers).toBe(0);
  });
});

describe('isolation of the core', () => {
  it('keeps other plugins running when one crashes', async () => {
    await supervisor.onModuleInit();
    await enable('provider');
    await enable('consumer');
    await crash('provider');
    expect(supervisor.status('provider').status).toBe('backoff');
    expect(supervisor.status('consumer').status).toBe('running');
    expect(spawner.last('consumer').running).toBe(true);
    await time.advance(3000);
    expect(supervisor.status('consumer').status).toBe('running');
    expect(Object.keys(supervisor.statuses()).sort()).toEqual(['consumer', 'provider']);
  });

  it('survives a failing audit write', async () => {
    vi.spyOn(audit, 'record').mockRejectedValue(new Error('disk full'));
    await supervisor.onModuleInit();
    await enable('provider');
    expect(supervisor.status('provider').status).toBe('running');
    await crash('provider');
    await time.advance(100);
    expect(supervisor.status('provider').status).toBe('running');
    await expect(supervisor.stop('provider')).resolves.toBeUndefined();
    expect(supervisor.status('provider').status).toBe('stopped');
  });

  it('never throws out of start() when the catalog fails', async () => {
    vi.spyOn(catalog, 'get').mockRejectedValue(new Error('db gone'));
    await expect(supervisor.start('provider')).resolves.toBe(false);
  });
});

describe('stop', () => {
  it('sends core.shutdown and lets the plugin exit by itself', async () => {
    await supervisor.onModuleInit();
    await enable('provider');
    const proc = spawner.last('provider');
    await supervisor.stop('provider');
    expect(proc.requests).toContain('core.shutdown');
    expect(proc.kills).toEqual([]);
    expect(proc.running).toBe(false);
    expect(supervisor.status('provider').status).toBe('stopped');
    expect(await actions()).toContain('plugin.stop:provider');
    expect(time.pendingTimers).toBe(0);
  });

  it('escalates to SIGTERM and SIGKILL for a plugin that ignores shutdown', async () => {
    await supervisor.onModuleInit();
    await enable('provider');
    const proc = spawner.last('provider');
    proc.behavior.ignoreShutdown = true;
    proc.behavior.ignoreTerm = true;
    const done = supervisor.stop('provider');
    await time.advance(500); // shutdown request times out
    await time.advance(500); // exit wait after shutdown
    expect(proc.kills).toEqual(['SIGTERM']);
    await time.advance(200);
    await done;
    expect(proc.kills).toEqual(['SIGTERM', 'SIGKILL']);
    expect(proc.running).toBe(false);
    expect(time.pendingTimers).toBe(0);
  });

  it('does not treat the exit caused by stop as a failure', async () => {
    await supervisor.onModuleInit();
    await enable('provider');
    await supervisor.stop('provider');
    await time.advance(10_000);
    expect(await actions()).not.toContain('plugin.failure:provider');
    expect(spawner.processes['provider']).toHaveLength(1);
  });

  it('cancels a start that is still in the handshake', async () => {
    spawner.script['provider'] = () => ({ handshake: 'hang', ignoreShutdown: true });
    await supervisor.onModuleInit();
    await enable('provider');
    const proc = spawner.last('provider');
    const done = supervisor.stop('provider');
    await time.advance(1000);
    await done;
    expect(proc.running).toBe(false);
    expect(supervisor.status('provider').status).toBe('stopped');
  });

  it('stops every plugin at application shutdown and starts nothing afterwards', async () => {
    await supervisor.onModuleInit();
    await enable('provider');
    await enable('consumer');
    const procs = [spawner.last('provider'), spawner.last('consumer')];
    await supervisor.onApplicationShutdown();
    expect(procs.every((p) => !p.running)).toBe(true);
    expect(supervisor.status('provider').status).toBe('stopped');
    expect(supervisor.status('consumer').status).toBe('stopped');
    expect(time.pendingTimers).toBe(0);
    expect(await supervisor.start('provider')).toBe(false);
  });
});

describe('invoke and status events', () => {
  const params = {
    invokeId: 'i-1',
    action: 'inspect',
    resourceKind: 'fake.box',
    resourceId: 'box1',
    input: {},
  };

  it('invokes only a running plugin, otherwise fails with plugin_unavailable', async () => {
    await supervisor.onModuleInit();
    await expect(supervisor.invoke('provider', params, 500)).rejects.toMatchObject({
      kind: 'plugin_unavailable',
    });
    await enable('provider');
    await expect(supervisor.invoke('provider', params, 500)).resolves.toEqual({
      data: { ok: true },
    });
    expect(spawner.last('provider').requests).toContain('plugin.invoke');
    await crash('provider');
    expect(supervisor.status('provider').status).toBe('backoff');
    await expect(supervisor.invoke('provider', params, 500)).rejects.toMatchObject({
      kind: 'plugin_unavailable',
    });
  });

  it('maps plugin failures, timeouts and invalid results to fixed kinds', async () => {
    await supervisor.onModuleInit();
    await enable('provider');
    const proc = spawner.last('provider');
    proc.behavior.invoke = () => Promise.reject(new Error('secret'));
    await expect(supervisor.invoke('provider', params, 500)).rejects.toMatchObject({
      kind: 'plugin_error',
      message: 'plugin_error',
    });
    proc.behavior.invoke = () => Promise.resolve({ unexpected: true });
    await expect(supervisor.invoke('provider', params, 500)).rejects.toMatchObject({
      kind: 'plugin_error',
    });
    proc.behavior.invoke = 'hang';
    const pending = expect(supervisor.invoke('provider', params, 500)).rejects.toMatchObject({
      kind: 'plugin_timeout',
    });
    await time.advance(600);
    await pending;
  });

  it('notifies listeners on start, crash, failure and stop', async () => {
    const seen: string[] = [];
    await supervisor.onModuleInit();
    const off = supervisor.onStatusChange(() => seen.push(supervisor.status('provider').status));
    await enable('provider');
    await crash('provider');
    await supervisor.stop('provider');
    off();
    expect(seen).toEqual(expect.arrayContaining(['starting', 'running', 'backoff', 'stopped']));
    const count = seen.length;
    await supervisor.start('provider');
    expect(seen).toHaveLength(count);
  });

  it('routes core.executor.invoke of a plugin to the request handler with the plugin id', async () => {
    const calls: unknown[] = [];
    supervisor.setPluginRequestHandler((pluginId, method, p) => {
      calls.push([pluginId, method, p]);
      return Promise.resolve({ fine: true });
    });
    await supervisor.onModuleInit();
    await enable('provider');
    const reply = await spawner.last('provider').callCore('core.executor.invoke', { a: 1 });
    expect(reply.result).toEqual({ fine: true });
    expect(calls).toEqual([['provider', 'core.executor.invoke', { a: 1 }]]);
  });
});

describe('listResources (plugin.resources.list)', () => {
  const params = { invokeId: 'i-1', kind: 'fake.box' };

  it('lists only on a running plugin and maps failures to fixed kinds', async () => {
    await supervisor.onModuleInit();
    await expect(supervisor.listResources('provider', params, 500)).rejects.toMatchObject({
      kind: 'plugin_unavailable',
    });
    await enable('provider');
    const proc = spawner.last('provider');
    await expect(supervisor.listResources('provider', params, 500)).resolves.toEqual({ items: [] });
    expect(proc.requests).toContain('plugin.resources.list');
    proc.behavior.list = () => Promise.reject(new Error('secret'));
    await expect(supervisor.listResources('provider', params, 500)).rejects.toMatchObject({
      kind: 'plugin_error',
      message: 'plugin_error',
    });
    proc.behavior.list = () => Promise.resolve({ items: [{ name: 'no id' }] });
    await expect(supervisor.listResources('provider', params, 500)).rejects.toMatchObject({
      kind: 'plugin_error',
    });
  });
});
