import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { vi } from 'vitest';
import { AuditService } from '../audit/audit.service.js';
import { type Clock } from '../auth/clock.js';
import { type AppConfig } from '../config/config.js';
import { SqliteAuditLogRepository, SqlitePluginRepository } from '../db/repositories/sqlite.js';
import { type TempDb, createTempDb } from '../db/test-helpers.js';
import { type ExecutorClient } from '../executor/executor.client.js';
import { CapabilityRegistryService } from './capability-registry.service.js';
import { ExecutorBroker } from './executor-broker.js';
import { PluginActionsService } from './plugin-actions.service.js';
import { ResourceListService } from './resource-list.service.js';
import { PluginCatalogService } from './plugin-catalog.service.js';
import { DEFAULT_SUPERVISOR_CONFIG, PluginSupervisorService } from './plugin-supervisor.service.js';
import {
  type ExitInfo,
  type PluginProcess,
  type PluginSpawner,
  type PluginSpawnSpec,
} from './plugin-process.js';
import { type InvokeParams, type ListParams, PROTOCOL_VERSION } from './rpc/protocol.js';
import { type RpcChannel } from './rpc/transport.js';
import { type Scheduler, type TimerHandle } from './scheduler.js';

/** Fake plugin that provides `container.exec` on its own resource kind. */
export const providerManifest = (over: Record<string, unknown> = {}): Record<string, unknown> => ({
  manifestVersion: 1,
  id: 'fake-provider',
  name: 'Fake provider',
  version: '0.1.0',
  resources: [{ kind: 'fake.box', label: 'Box' }],
  provides: [{ capability: 'container.exec', resources: ['fake.box'] }],
  permissions: ['resources.read'],
  ...over,
});

/**
 * Fake plugin that requires `container.exec` on the provider's resource kind.
 * Its actions: `inspect` (harmless, with an input schema) and `wipe`
 * (destructive); both need `container.exec`. `always` needs nothing.
 */
export const consumerManifest = (over: Record<string, unknown> = {}): Record<string, unknown> => ({
  manifestVersion: 1,
  id: 'fake-consumer',
  name: 'Fake consumer',
  version: '0.1.0',
  requires: [{ capability: 'container.exec', on: ['fake.box'] }],
  permissions: ['resources.read', 'executor.invoke'],
  actions: [
    {
      id: 'inspect',
      label: 'Inspect',
      targets: ['fake.box'],
      requires: ['container.exec'],
      input: {
        fields: [
          { name: 'note', type: 'string', label: 'Note', required: true, maxLength: 20 },
          { name: 'level', type: 'number', label: 'Level', min: 1, max: 5, integer: true },
          {
            name: 'mode',
            type: 'select',
            label: 'Mode',
            options: [{ value: 'fast', label: 'Fast' }],
          },
        ],
      },
    },
    {
      id: 'wipe',
      label: 'Wipe',
      targets: ['fake.box'],
      destructive: true,
      confirm: 'Really wipe?',
      requires: ['container.exec'],
    },
    { id: 'always', label: 'Always', targets: ['fake.box'] },
  ],
  ui: {
    navigation: [{ id: 'boxes', label: 'Boxes', icon: 'box', view: 'boxes' }],
    views: [
      {
        type: 'table',
        id: 'boxes',
        title: 'Boxes',
        resource: 'fake.box',
        columns: [{ field: 'name', label: 'Name' }],
      },
    ],
  },
  ...over,
});

/** Temporary plugin base directory with fake plugin packages; no network, no real infrastructure. */
export class PluginFixture {
  readonly root = mkdtempSync(join(tmpdir(), 'orvo-plugins-'));
  /** The plugin base directory handed to the config. */
  readonly pluginsDir = join(this.root, 'plugins');

  constructor() {
    mkdirSync(this.pluginsDir);
  }

  /** Writes `<pluginsDir>/<dir>/manifest.json` (objects are serialised, strings written as is). */
  write(dir: string, manifest: unknown): string {
    const path = join(this.pluginsDir, dir);
    mkdirSync(path, { recursive: true });
    writeFileSync(
      join(path, 'manifest.json'),
      typeof manifest === 'string' ? manifest : JSON.stringify(manifest),
    );
    return path;
  }

  remove(dir: string): void {
    rmSync(join(this.pluginsDir, dir), { recursive: true, force: true });
  }

  cleanup(): void {
    rmSync(this.root, { recursive: true, force: true });
  }
}

// --- Fakes for the plugin host: no real processes, no real time, no network. ---

/** One fake clock that is both the `Clock` and the timer `Scheduler`; time moves only via `advance`. */
export class FakeTime implements Clock, Scheduler {
  private current = Date.UTC(2026, 5, 1, 12, 0, 0);
  private nextHandle = 1;
  private readonly timers = new Map<number, { at: number; fn: () => void }>();

  now(): Date {
    return new Date(this.current);
  }

  setTimeout(fn: () => void, ms: number): TimerHandle {
    const handle = this.nextHandle++;
    this.timers.set(handle, { at: this.current + ms, fn });
    return handle;
  }

  clearTimeout(handle: TimerHandle): void {
    this.timers.delete(handle as number);
  }

  get pendingTimers(): number {
    return this.timers.size;
  }

  /** Lets queued promise continuations run (no timers involved). */
  async flush(): Promise<void> {
    for (let i = 0; i < 4; i++) await new Promise<void>((resolve) => setImmediate(resolve));
  }

  /** Moves time forward, firing due timers in order and letting async work settle after each. */
  async advance(ms: number): Promise<void> {
    const target = this.current + ms;
    await this.flush();
    for (;;) {
      let due: [number, { at: number; fn: () => void }] | undefined;
      for (const entry of this.timers) {
        if (entry[1].at <= target && (!due || entry[1].at < due[1].at)) due = entry;
      }
      if (!due) break;
      this.timers.delete(due[0]);
      this.current = Math.max(this.current, due[1].at);
      due[1].fn();
      await this.flush();
    }
    this.current = target;
    await this.flush();
  }
}

/** How a fake plugin reacts; mutate while a test runs. */
export interface FakeBehavior {
  /** Answer to `core.handshake`; `'hang'` never answers. */
  handshake: 'hang' | Record<string, unknown>;
  health: 'ok' | 'hang' | 'garbage';
  /** Keep running after `core.shutdown`. */
  ignoreShutdown: boolean;
  /** Keep running after SIGTERM (only SIGKILL ends it). */
  ignoreTerm: boolean;
  /**
   * Answer to `plugin.invoke`. May call `core` (`core.executor.invoke`) like a
   * real plugin; a rejection answers with a JSON-RPC error, `'hang'` never answers.
   */
  invoke: 'hang' | ((params: InvokeParams, core: CoreCall) => Promise<unknown>);
  /** Answer to `plugin.resources.list`; same rules as `invoke`. */
  list: 'hang' | ((params: ListParams, core: CoreCall) => Promise<unknown>);
}

/** What a fake plugin sees when it calls the core: the result or the JSON-RPC error. */
export type CoreCall = (
  method: string,
  params: unknown,
) => Promise<{ result?: unknown; error?: { code: number; message: string } }>;

export const healthyBehavior = (
  pluginId: string,
  over: Partial<FakeBehavior> = {},
): FakeBehavior => ({
  handshake: { protocolVersion: PROTOCOL_VERSION, manifestVersion: 1, pluginId },
  health: 'ok',
  ignoreShutdown: false,
  ignoreTerm: false,
  invoke: () => Promise.resolve({ data: { ok: true } }),
  list: () => Promise.resolve({ items: [] }),
  ...over,
});

/** In-memory channel; `fromPlugin` pushes bytes to the core, `sent` records what the core wrote. */
export class FakeChannel implements RpcChannel {
  readonly sent: string[] = [];
  closed = false;
  private data: ((chunk: Uint8Array) => void) | undefined;
  private closeHandlers: (() => void)[] = [];
  /** Called with every line the core sends. */
  onSend: (line: string) => void = () => undefined;

  send(line: string): void {
    if (this.closed) return;
    this.sent.push(line);
    this.onSend(line);
  }
  onData(handler: (chunk: Uint8Array) => void): void {
    this.data = handler;
  }
  onClose(handler: () => void): void {
    if (this.closed) handler();
    else this.closeHandlers.push(handler);
  }
  close(): void {
    this.end();
  }

  /** Bytes arriving from the plugin. */
  fromPlugin(text: string | Uint8Array): void {
    if (this.closed) return;
    this.data?.(typeof text === 'string' ? Buffer.from(text) : text);
  }

  /** The plugin side hangs up. */
  end(): void {
    if (this.closed) return;
    this.closed = true;
    for (const handler of this.closeHandlers.splice(0)) handler();
  }
}

/** Fake plugin process that answers the core protocol according to `behavior`. */
export class FakePluginProcess implements PluginProcess {
  readonly channel = new FakeChannel();
  readonly kills: string[] = [];
  readonly requests: string[] = [];
  exitInfo: ExitInfo | undefined;
  stderr = '';
  private exitHandlers: ((info: ExitInfo) => void)[] = [];
  private nextCoreId = 1;
  private readonly coreCalls = new Map<string, (message: unknown) => void>();

  constructor(public behavior: FakeBehavior) {
    this.channel.onSend = (line) => this.respond(line);
  }

  get running(): boolean {
    return this.exitInfo === undefined;
  }

  onExit(handler: (info: ExitInfo) => void): void {
    if (this.exitInfo) handler(this.exitInfo);
    else this.exitHandlers.push(handler);
  }

  kill(signal: 'SIGTERM' | 'SIGKILL'): void {
    this.kills.push(signal);
    if (signal === 'SIGKILL' || !this.behavior.ignoreTerm) this.exit(null, signal);
  }

  stderrExcerpt(): string {
    return this.stderr;
  }

  /** The process ends on its own (crash or clean exit). */
  exit(code: number | null, signal: string | null = null): void {
    if (this.exitInfo) return;
    this.exitInfo = { code, signal };
    this.channel.end();
    for (const handler of this.exitHandlers.splice(0)) handler(this.exitInfo);
  }

  /** The plugin calls a core method (plugin -> core request). */
  callCore: CoreCall = (method, params) =>
    new Promise((resolve) => {
      const id = `p${this.nextCoreId++}`;
      this.coreCalls.set(id, (m) => resolve(m as never));
      this.channel.fromPlugin(JSON.stringify({ jsonrpc: '2.0', id, method, params }) + '\n');
    });

  private respond(line: string): void {
    const message = JSON.parse(line) as { id?: number | string; method?: string };
    if (message.method === undefined) {
      // An answer of the core to a request this fake plugin made.
      this.coreCalls.get(String(message.id))?.(message);
      return;
    }
    this.requests.push(message.method);
    const reply = (result: unknown): void =>
      this.channel.fromPlugin(JSON.stringify({ jsonrpc: '2.0', id: message.id, result }) + '\n');
    const b = this.behavior;
    if (message.method === 'core.handshake') {
      if (b.handshake !== 'hang') reply(b.handshake);
    } else if (message.method === 'core.health') {
      if (b.health === 'ok') reply({ status: 'ok' });
      else if (b.health === 'garbage') reply({ status: 'melting' });
    } else if (message.method === 'plugin.invoke') {
      const run = b.invoke;
      if (run === 'hang') return;
      const params = (message as unknown as { params: InvokeParams }).params;
      run(params, (method, p) => this.callCore(method, p)).then(reply, (error: unknown) =>
        this.channel.fromPlugin(
          JSON.stringify({
            jsonrpc: '2.0',
            id: message.id,
            error: { code: -32000, message: error instanceof Error ? error.message : 'failed' },
          }) + '\n',
        ),
      );
    } else if (message.method === 'plugin.resources.list') {
      const run = b.list;
      if (run === 'hang') return;
      const params = (message as unknown as { params: ListParams }).params;
      run(params, (method, p) => this.callCore(method, p)).then(reply, (error: unknown) =>
        this.channel.fromPlugin(
          JSON.stringify({
            jsonrpc: '2.0',
            id: message.id,
            error: { code: -32000, message: error instanceof Error ? error.message : 'failed' },
          }) + '\n',
        ),
      );
    } else if (message.method === 'core.shutdown') {
      if (!b.ignoreShutdown) {
        reply({});
        this.exit(0);
      }
    }
  }
}

/** Records spawn requests and hands out fake processes; per-plugin behaviour can be scripted. */
export class FakeSpawner implements PluginSpawner {
  readonly specs: PluginSpawnSpec[] = [];
  readonly processes: Record<string, FakePluginProcess[]> = {};
  /** Behaviour of the n-th (0-based) process of a plugin; default healthy. */
  script: Record<string, (attempt: number) => Partial<FakeBehavior> | Error> = {};

  async spawn(spec: PluginSpawnSpec): Promise<PluginProcess> {
    this.specs.push(spec);
    const list = (this.processes[spec.id] ??= []);
    const scripted = this.script[spec.id]?.(list.length);
    if (scripted instanceof Error) throw scripted;
    const process = new FakePluginProcess(healthyBehavior(spec.pluginId, scripted));
    list.push(process);
    return process;
  }

  last(id: string): FakePluginProcess {
    const list = this.processes[id] ?? [];
    const process = list[list.length - 1];
    if (!process) throw new Error(`no process spawned for ${id}`);
    return process;
  }
}

/** Fake plugin that acts on Docker containers through the executor (no capabilities needed). */
export const dockerManifest = (over: Record<string, unknown> = {}): Record<string, unknown> => ({
  manifestVersion: 1,
  id: 'fake-docker',
  name: 'Fake docker',
  version: '0.1.0',
  resources: [{ kind: 'docker.container', label: 'Container' }],
  permissions: ['resources.read', 'executor.invoke'],
  actions: [
    { id: 'start', label: 'Start', targets: ['docker.container'] },
    {
      id: 'stop',
      label: 'Stop',
      targets: ['docker.container'],
      destructive: true,
      confirm: 'Stop this container?',
    },
  ],
  ...over,
});

/** Fake plugin that acts on UniFi devices through the executor. */
export const unifiManifest = (over: Record<string, unknown> = {}): Record<string, unknown> => ({
  manifestVersion: 1,
  id: 'fake-unifi',
  name: 'Fake unifi',
  version: '0.1.0',
  resources: [{ kind: 'unifi.device', label: 'Device' }],
  permissions: ['resources.read', 'executor.invoke'],
  actions: [
    { id: 'info', label: 'Info', targets: ['unifi.device'] },
    {
      id: 'restart',
      label: 'Restart',
      targets: ['unifi.device'],
      destructive: true,
      confirm: 'Restart this device?',
    },
  ],
  ...over,
});

/** Fake plugin that acts on Proxmox guests through the executor. */
export const proxmoxManifest = (over: Record<string, unknown> = {}): Record<string, unknown> => ({
  manifestVersion: 1,
  id: 'fake-proxmox',
  name: 'Fake proxmox',
  version: '0.1.0',
  resources: [{ kind: 'proxmox.guest', label: 'Guest' }],
  permissions: ['resources.read', 'executor.invoke'],
  actions: [
    { id: 'info', label: 'Info', targets: ['proxmox.guest'] },
    { id: 'start', label: 'Start', targets: ['proxmox.guest'] },
    ...['shutdown', 'reboot', 'stop'].map((id) => ({
      id,
      label: id,
      targets: ['proxmox.guest'],
      destructive: true,
      confirm: `${id} this guest?`,
    })),
  ],
  ...over,
});

/** Fake plugin that acts on doco-cd projects through the executor. */
export const dococdManifest = (over: Record<string, unknown> = {}): Record<string, unknown> => ({
  manifestVersion: 1,
  id: 'fake-dococd',
  name: 'Fake dococd',
  version: '0.1.0',
  resources: [{ kind: 'dococd.project', label: 'Project' }],
  permissions: ['resources.read', 'executor.invoke'],
  actions: [
    { id: 'info', label: 'Info', targets: ['dococd.project'] },
    { id: 'start', label: 'Start', targets: ['dococd.project'] },
    ...['stop', 'restart', 'recreate', 'run-job'].map((id) => ({
      id,
      label: id,
      targets: ['dococd.project'],
      destructive: true,
      confirm: `${id} this project?`,
    })),
  ],
  ...over,
});

/** Fake plugin that acts on Kubernetes workloads and pods through the executor. */
export const kubernetesManifest = (
  over: Record<string, unknown> = {},
): Record<string, unknown> => ({
  manifestVersion: 1,
  id: 'fake-kubernetes',
  name: 'Fake kubernetes',
  version: '0.1.0',
  resources: [
    { kind: 'kubernetes.workload', label: 'Workload' },
    { kind: 'kubernetes.pod', label: 'Pod' },
  ],
  permissions: ['resources.read', 'executor.invoke'],
  actions: [
    { id: 'info', label: 'Info', targets: ['kubernetes.workload', 'kubernetes.pod'] },
    ...['restart', 'scale'].map((id) => ({
      id,
      label: id,
      targets: ['kubernetes.workload'],
      destructive: true,
      confirm: `${id} this workload?`,
    })),
  ],
  ...over,
});

/** Fake plugin that manages WireGuard peers through the executor. */
export const wireguardManifest = (over: Record<string, unknown> = {}): Record<string, unknown> => ({
  manifestVersion: 1,
  id: 'fake-wireguard',
  name: 'Fake wireguard',
  version: '0.1.0',
  resources: [
    { kind: 'wireguard.interface', label: 'Interface' },
    { kind: 'wireguard.peer', label: 'Peer' },
  ],
  permissions: ['resources.read', 'executor.invoke'],
  actions: [
    { id: 'info', label: 'Info', targets: ['wireguard.interface', 'wireguard.peer'] },
    { id: 'add', label: 'Add peer', targets: ['wireguard.interface'] },
    {
      id: 'remove',
      label: 'Remove peer',
      targets: ['wireguard.peer'],
      destructive: true,
      confirm: 'Remove this peer?',
    },
  ],
  ...over,
});

/** Sentinels of the fake `wireguard.peer.add` result; tests look for them in logs and audit. */
export const FAKE_WG_PRIVATE_KEY = 'SENTINELPRIVATEKEYSENTINELPRIVATEKEYSENT=';
export const FAKE_WG_CONFIG = `[Interface]\nPrivateKey = ${FAKE_WG_PRIVATE_KEY}\nAddress = 10.8.0.2/32\n`;
/** Public key of the fake add result (32 bytes of 0x01). */
export const FAKE_WG_PUBLIC_KEY = Buffer.alloc(32, 1).toString('base64');

const proxmoxPowerResult = (action: string) => ({
  vmid: 101,
  node: 'pve1',
  type: 'qemu',
  action,
  status: 'completed',
});

/** Mocked executor client: every method is a spy; nothing leaves the process. */
export function mockExecutor() {
  const container = { id: 'c1', name: 'web', state: 'running' };
  return {
    listContainers: vi.fn().mockResolvedValue({ containers: [container] }),
    inspectContainer: vi.fn().mockResolvedValue({ id: 'c1' }),
    startContainer: vi.fn().mockResolvedValue({ id: 'c1', action: 'start' }),
    stopContainer: vi.fn().mockResolvedValue({ id: 'c1', action: 'stop' }),
    restartContainer: vi.fn().mockResolvedValue({ id: 'c1', action: 'restart' }),
    requestConfirmation: vi.fn().mockResolvedValue({ token: 'tok-secret', expiresAt: 'later' }),
    listUnifiSites: vi.fn().mockResolvedValue({ sites: [{ id: 's1', name: 'default' }] }),
    listUnifiDevices: vi.fn().mockResolvedValue({ site: 'default', devices: [] }),
    listUnifiClients: vi.fn().mockResolvedValue({ site: 'default', clients: [] }),
    requestUnifiRestartConfirmation: vi
      .fn()
      .mockResolvedValue({ token: 'tok-secret', expiresAt: 'later' }),
    restartUnifiDevice: vi.fn().mockResolvedValue({
      site: 'default',
      mac: 'aa:bb:cc:dd:ee:01',
      action: 'restart',
      state: 'restarting',
    }),
    getProxmoxClusterStatus: vi
      .fn()
      .mockResolvedValue({ name: 'lab', clustered: true, quorate: true, nodes: [] }),
    listProxmoxNodes: vi.fn().mockResolvedValue({ nodes: [] }),
    listProxmoxGuests: vi.fn().mockResolvedValue({ guests: [] }),
    getProxmoxGuestStatus: vi.fn().mockResolvedValue({ vmid: 101, status: 'running' }),
    requestProxmoxPowerConfirmation: vi
      .fn()
      .mockResolvedValue({ token: 'tok-secret', expiresAt: 'later' }),
    startProxmoxGuest: vi.fn().mockResolvedValue(proxmoxPowerResult('start')),
    shutdownProxmoxGuest: vi.fn().mockResolvedValue(proxmoxPowerResult('shutdown')),
    rebootProxmoxGuest: vi.fn().mockResolvedValue(proxmoxPowerResult('reboot')),
    stopProxmoxGuest: vi.fn().mockResolvedValue(proxmoxPowerResult('stop')),
    getDococdHealth: vi.fn().mockResolvedValue({ status: 'ok' }),
    listDococdRuns: vi.fn().mockResolvedValue({ runs: [] }),
    getDococdRun: vi.fn().mockResolvedValue({ id: 'r1', status: 'succeeded', deployments: [] }),
    listDococdProjects: vi.fn().mockResolvedValue({ projects: [] }),
    getDococdProject: vi.fn().mockResolvedValue({ name: 'web', containers: [] }),
    listDococdJobs: vi.fn().mockResolvedValue({ jobs: [] }),
    listDococdSyncWindows: vi.fn().mockResolvedValue({ syncWindows: [] }),
    startDococdProject: vi.fn().mockResolvedValue({ status: 'done', name: 'web' }),
    triggerDococdPoll: vi.fn().mockResolvedValue({ status: 'accepted', repository: 'org/repo' }),
    requestDococdConfirmation: vi
      .fn()
      .mockResolvedValue({ token: 'tok-secret', expiresAt: 'later' }),
    runDococdDestructive: vi.fn().mockResolvedValue({ status: 'done', name: 'web' }),
    listKubernetesClusters: vi.fn().mockResolvedValue({ clusters: [{ name: 'prod' }] }),
    listKubernetesNamespaces: vi.fn().mockResolvedValue({ namespaces: [], truncated: false }),
    listKubernetesWorkloads: vi.fn().mockResolvedValue({ workloads: [], truncated: false }),
    listKubernetesPods: vi.fn().mockResolvedValue({ pods: [], truncated: false }),
    requestKubernetesRestartConfirmation: vi
      .fn()
      .mockResolvedValue({ token: 'tok-secret', expiresAt: 'later' }),
    restartKubernetesWorkload: vi.fn().mockResolvedValue({
      kind: 'deployment',
      namespace: 'shop',
      name: 'web',
      restartedAt: '2026-01-01T00:00:00Z',
    }),
    requestKubernetesScaleConfirmation: vi
      .fn()
      .mockResolvedValue({ token: 'tok-secret', expiresAt: 'later' }),
    scaleKubernetesWorkload: vi
      .fn()
      .mockResolvedValue({ kind: 'deployment', namespace: 'shop', name: 'web', replicas: 3 }),
    listWireGuardInterfaces: vi.fn().mockResolvedValue({ interfaces: [] }),
    listWireGuardPeers: vi.fn().mockResolvedValue({ interface: 'wg0', peers: [] }),
    addWireGuardPeer: vi.fn().mockResolvedValue({
      interface: 'wg0',
      publicKey: FAKE_WG_PUBLIC_KEY,
      allowedIps: ['10.8.0.2/32'],
      privateKey: FAKE_WG_PRIVATE_KEY,
      config: FAKE_WG_CONFIG,
    }),
    requestWireGuardPeerRemoveConfirmation: vi
      .fn()
      .mockResolvedValue({ token: 'tok-secret', expiresAt: 'later' }),
    removeWireGuardPeer: vi.fn().mockResolvedValue({ removed: true }),
  };
}

/**
 * The plugin host without HTTP: temp database, real catalog, supervisor,
 * registry, broker and actions service, fake processes, a mocked executor and
 * a fake clock. Plugin ids are the directory names (`provider`, `consumer`, `docker`).
 */
export class PluginStack {
  readonly fixture = new PluginFixture();
  readonly time = new FakeTime();
  readonly spawner = new FakeSpawner();
  readonly executor = mockExecutor();
  readonly db: TempDb = createTempDb();
  readonly auditRepo = new SqliteAuditLogRepository(this.db.handle);
  readonly audit = new AuditService(this.auditRepo, this.time);
  readonly config = { pluginsDir: this.fixture.pluginsDir } as AppConfig;
  readonly catalog = new PluginCatalogService(
    this.config,
    new SqlitePluginRepository(this.db.handle),
    this.time,
    this.audit,
  );
  readonly supervisor = new PluginSupervisorService(
    this.config,
    this.catalog,
    this.spawner,
    this.time,
    this.time,
    this.audit,
    {
      ...DEFAULT_SUPERVISOR_CONFIG,
      healthIntervalMs: 1000,
      healthTimeoutMs: 500,
      handshakeTimeoutMs: 1000,
      backoffBaseMs: 100,
      backoffMaxMs: 800,
      shutdownTimeoutMs: 500,
      killGraceMs: 200,
      jitter: () => 0,
    },
  );
  readonly registry = new CapabilityRegistryService(this.catalog, this.supervisor);
  readonly broker = new ExecutorBroker(
    this.catalog,
    this.executor as unknown as ExecutorClient,
    this.audit,
    this.time,
    this.supervisor,
  );
  readonly actions = new PluginActionsService(
    this.registry,
    this.catalog,
    this.supervisor,
    this.broker,
    this.audit,
    this.time,
  );

  readonly resources = new ResourceListService(
    this.registry,
    this.catalog,
    this.supervisor,
    this.broker,
    this.time,
  );

  /** Writes manifests, scans and starts the services (like module init). */
  async start(manifests: Record<string, unknown>): Promise<this> {
    for (const [dir, manifest] of Object.entries(manifests)) this.fixture.write(dir, manifest);
    await this.catalog.rescan();
    await this.supervisor.onModuleInit();
    await this.registry.onModuleInit();
    return this;
  }

  /** Approves exactly what the manifest requests, then enables the plugin. */
  async enable(id: string): Promise<void> {
    const record = await this.catalog.get(id);
    await this.catalog.approve(id, record.requestedPermissions);
    await this.catalog.enable(id);
    await this.time.flush();
    await this.registry.settled();
  }

  async crash(id: string): Promise<void> {
    this.spawner.last(id).exit(1);
    await this.time.flush();
  }

  /** Audit entries as `action:targetId:outcome`, oldest first. */
  async auditLog(prefix = 'plugin.'): Promise<
    {
      action: string;
      actor: string | null;
      outcome: string;
      details: Record<string, unknown> | null;
    }[]
  > {
    return (await this.auditRepo.list())
      .reverse()
      .filter((e) => e.action.startsWith(prefix))
      .map((e) => ({
        action: e.action,
        actor: e.actorUserId,
        outcome: e.outcome,
        details: e.details as Record<string, unknown> | null,
      }));
  }

  async stop(): Promise<void> {
    this.registry.onModuleDestroy();
    await this.supervisor.onApplicationShutdown();
    this.db.cleanup();
    this.fixture.cleanup();
  }
}

/**
 * Fake plugin that lists `fake.item` resources (table columns name, state) and
 * provides `container.logs` on a kind the core can stream (`docker.container`).
 */
export const listerManifest = (over: Record<string, unknown> = {}): Record<string, unknown> => ({
  manifestVersion: 1,
  id: 'fake-lister',
  name: 'Fake lister',
  version: '0.1.0',
  resources: [
    { kind: 'fake.item', label: 'Item' },
    { kind: 'docker.container', label: 'Container' },
  ],
  provides: [{ capability: 'container.logs', resources: ['docker.container'] }],
  permissions: ['resources.read', 'executor.invoke'],
  ui: {
    navigation: [{ id: 'items', label: 'Items', icon: 'box', view: 'items' }],
    views: [
      {
        type: 'table',
        id: 'items',
        title: 'Items',
        resource: 'fake.item',
        columns: [
          { field: 'name', label: 'Name' },
          { field: 'state', label: 'State' },
        ],
      },
      {
        type: 'table',
        id: 'containers',
        title: 'Containers',
        resource: 'docker.container',
        columns: [{ field: 'name', label: 'Name' }],
      },
    ],
  },
  ...over,
});
