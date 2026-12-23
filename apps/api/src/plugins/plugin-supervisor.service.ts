import {
  Inject,
  Injectable,
  Logger,
  type OnApplicationShutdown,
  type OnModuleInit,
} from '@nestjs/common';
import { type PluginManifest, parseManifest } from '@orvo/plugin-sdk';
import { AuditService } from '../audit/audit.service.js';
import { CLOCK, type Clock } from '../auth/clock.js';
import { type AppConfig } from '../config/config.js';
import { APP_CONFIG } from '../config/config.module.js';
import { type PluginRecord } from '../db/repositories/types.js';
import { PluginCatalogService } from './plugin-catalog.service.js';
import {
  PLUGIN_SPAWNER,
  type PluginProcess,
  PluginStartRefused,
  type PluginSpawner,
} from './plugin-process.js';
import {
  type InvokeParams,
  type InvokeResult,
  MAX_MESSAGE_BYTES,
  healthResultSchema,
  invokeResultSchema,
  type ListParams,
  type ListResult,
  listResultSchema,
} from './rpc/protocol.js';
import { RpcError, RpcTransport, performHandshake } from './rpc/transport.js';
import { SCHEDULER, type Scheduler, type TimerHandle } from './scheduler.js';

export type PluginRuntimeState =
  'stopped' | 'starting' | 'running' | 'unhealthy' | 'backoff' | 'failed';

/** In-memory process status of one plugin; reset by a core restart. */
export interface PluginRuntimeStatus {
  status: PluginRuntimeState;
  /** Automatic restarts since the plugin was last started by an admin action or at boot. */
  restartCount: number;
  /** Failure class of the last failure (e.g. `exit`, `health_timeout`), never plugin output. */
  lastError: string | null;
  nextRetryAt: string | null;
}

export interface SupervisorConfig {
  healthIntervalMs: number;
  healthTimeoutMs: number;
  /** Consecutive missed health checks that cause a restart. */
  healthMissesBeforeRestart: number;
  handshakeTimeoutMs: number;
  backoffBaseMs: number;
  backoffMaxMs: number;
  /** Consecutive failures after which a plugin becomes `failed` and is not restarted. */
  maxFailures: number;
  /** A run at least this long resets the failure counter. */
  stableAfterMs: number;
  /** How long a plugin gets to exit after `core.shutdown`. */
  shutdownTimeoutMs: number;
  /** Wait after SIGTERM before SIGKILL. */
  killGraceMs: number;
  maxMessageBytes: number;
  /** Extra delay added to a backoff delay (spreads restarts); tests use 0. */
  jitter: (delayMs: number) => number;
}

export const SUPERVISOR_CONFIG = Symbol('PLUGIN_SUPERVISOR_CONFIG');

export const DEFAULT_SUPERVISOR_CONFIG: SupervisorConfig = {
  healthIntervalMs: 10_000,
  healthTimeoutMs: 5_000,
  healthMissesBeforeRestart: 2,
  handshakeTimeoutMs: 10_000,
  backoffBaseMs: 1_000,
  backoffMaxMs: 60_000,
  maxFailures: 5,
  stableAfterMs: 60_000,
  shutdownTimeoutMs: 5_000,
  killGraceMs: 3_000,
  maxMessageBytes: MAX_MESSAGE_BYTES,
  jitter: (delayMs) => Math.floor(Math.random() * delayMs * 0.2),
};

interface Runner {
  id: string;
  /** Bumped on every start, stop and failure; stale callbacks compare it and do nothing. */
  gen: number;
  status: PluginRuntimeState;
  proc?: PluginProcess;
  transport?: RpcTransport;
  timer?: TimerHandle;
  /** Fires if the connection closed but no exit event followed. */
  closeTimer?: TimerHandle;
  failures: number;
  restartCount: number;
  lastError: string | null;
  nextRetryAt: Date | null;
  startedAt: number | null;
  misses: number;
  pendingStop?: Promise<void>;
}

/** Why `PluginSupervisorService.invoke` failed; never carries plugin-supplied text. */
export type PluginInvokeFailure = 'plugin_unavailable' | 'plugin_error' | 'plugin_timeout';

export class PluginInvokeError extends Error {
  constructor(readonly kind: PluginInvokeFailure) {
    super(kind);
    this.name = 'PluginInvokeError';
  }
}

/** Answers `core.executor.invoke` and friends; `pluginId` is the connection's identity. */
export type PluginRequestHandler = (
  pluginId: string,
  method: string,
  params: unknown,
) => Promise<unknown>;

const ACTIVE: readonly PluginRuntimeState[] = ['starting', 'running', 'unhealthy', 'backoff'];

function samePermissions(a: readonly string[], b: readonly string[]): boolean {
  const x = [...a].sort();
  const y = [...b].sort();
  return x.length === y.length && x.every((p, i) => p === y[i]);
}

/** A plugin may run only if it is enabled with a current approval; returns its validated manifest. */
function runnableManifest(record: PluginRecord): PluginManifest | undefined {
  if (record.state !== 'enabled' || record.missing || record.approvedPermissions === null) {
    return undefined;
  }
  if (!samePermissions(record.approvedPermissions, record.requestedPermissions)) return undefined;
  const parsed = parseManifest(record.manifest);
  return parsed.ok ? parsed.manifest : undefined;
}

const errorName = (error: unknown): string => (error instanceof Error ? error.name : 'unknown');

/**
 * Runs enabled, approved plugins as own processes and keeps them healthy
 * (ADR 0003): spawn, version handshake, health polling, restart with
 * exponential backoff, `failed` after too many consecutive failures, stop on
 * disable and at shutdown. Nothing a plugin does can throw into the core:
 * every failure is caught per plugin, logged by class only and audited
 * (`plugin.start`, `plugin.stop`, `plugin.failure`, `plugin.restart`,
 * `plugin.failed`; actor null). The runtime status lives in memory only.
 *
 * Every asynchronous step re-checks the runner's generation, so a stop or a
 * failure cancels everything that was in flight for the older run.
 */
@Injectable()
export class PluginSupervisorService implements OnModuleInit, OnApplicationShutdown {
  private readonly logger = new Logger(PluginSupervisorService.name);
  private readonly runners = new Map<string, Runner>();
  private readonly background = new Set<Promise<void>>();
  private reconcileChain: Promise<void> = Promise.resolve();
  private unsubscribe: (() => void) | undefined;
  private shuttingDown = false;
  private readonly statusListeners = new Set<() => void>();
  private requestHandler: PluginRequestHandler | undefined;

  constructor(
    @Inject(APP_CONFIG) private readonly appConfig: AppConfig,
    private readonly catalog: PluginCatalogService,
    @Inject(PLUGIN_SPAWNER) private readonly spawner: PluginSpawner,
    @Inject(SCHEDULER) private readonly scheduler: Scheduler,
    @Inject(CLOCK) private readonly clock: Clock,
    private readonly audit: AuditService,
    @Inject(SUPERVISOR_CONFIG) private readonly config: SupervisorConfig,
  ) {}

  async onModuleInit(): Promise<void> {
    this.unsubscribe = this.catalog.onChange(() => void this.reconcile());
    await this.reconcile();
  }

  async onApplicationShutdown(): Promise<void> {
    this.shuttingDown = true;
    this.unsubscribe?.();
    await this.reconcileChain;
    await Promise.all([...this.runners.keys()].map((id) => this.stop(id, 'shutdown')));
    await Promise.all([...this.background]);
  }

  /**
   * Called after every runtime status change (start, stop, unhealthy, backoff,
   * failed), so the capability registry can follow. Listener errors are swallowed.
   */
  onStatusChange(listener: () => void): () => void {
    this.statusListeners.add(listener);
    return () => this.statusListeners.delete(listener);
  }

  /** Sets the handler for requests plugins send to the core (the executor broker). */
  setPluginRequestHandler(handler: PluginRequestHandler | undefined): void {
    this.requestHandler = handler;
  }

  /**
   * Sends `plugin.invoke` to a running plugin. Fails with `plugin_unavailable`
   * in any other status; failures never carry plugin-supplied text.
   */
  async invoke(id: string, params: InvokeParams, timeoutMs: number): Promise<InvokeResult> {
    const runner = this.runners.get(id);
    const transport = runner?.transport;
    if (!runner || runner.status !== 'running' || !transport) {
      throw new PluginInvokeError('plugin_unavailable');
    }
    let raw: unknown;
    try {
      raw = await transport.request('plugin.invoke', params, timeoutMs);
    } catch (error) {
      if (error instanceof RpcError && error.kind === 'timeout') {
        throw new PluginInvokeError('plugin_timeout');
      }
      if (error instanceof RpcError && error.kind === 'closed') {
        throw new PluginInvokeError('plugin_unavailable');
      }
      throw new PluginInvokeError('plugin_error');
    }
    const parsed = invokeResultSchema.safeParse(raw);
    if (!parsed.success) throw new PluginInvokeError('plugin_error');
    return parsed.data;
  }

  /**
   * Sends `plugin.resources.list` to a running plugin. Same failure rules as
   * {@link invoke}; the result is checked against the generic list schema only.
   */
  async listResources(id: string, params: ListParams, timeoutMs: number): Promise<ListResult> {
    const runner = this.runners.get(id);
    const transport = runner?.transport;
    if (!runner || runner.status !== 'running' || !transport) {
      throw new PluginInvokeError('plugin_unavailable');
    }
    let raw: unknown;
    try {
      raw = await transport.request('plugin.resources.list', params, timeoutMs);
    } catch (error) {
      if (error instanceof RpcError && error.kind === 'timeout') {
        throw new PluginInvokeError('plugin_timeout');
      }
      if (error instanceof RpcError && error.kind === 'closed') {
        throw new PluginInvokeError('plugin_unavailable');
      }
      throw new PluginInvokeError('plugin_error');
    }
    const parsed = listResultSchema.safeParse(raw);
    if (!parsed.success) throw new PluginInvokeError('plugin_error');
    return parsed.data;
  }

  private setStatus(runner: Runner, status: PluginRuntimeState): void {
    if (runner.status === status) return;
    runner.status = status;
    for (const listener of this.statusListeners) {
      try {
        listener();
      } catch {
        // Listeners must not influence the supervisor.
      }
    }
  }

  /** Runtime status of one plugin (`stopped` if it never ran). */
  status(id: string): PluginRuntimeStatus {
    const runner = this.runners.get(id);
    if (!runner) return { status: 'stopped', restartCount: 0, lastError: null, nextRetryAt: null };
    return {
      status: runner.status,
      restartCount: runner.restartCount,
      lastError: runner.lastError,
      nextRetryAt: runner.nextRetryAt?.toISOString() ?? null,
    };
  }

  statuses(): Record<string, PluginRuntimeStatus> {
    return Object.fromEntries([...this.runners.keys()].map((id) => [id, this.status(id)]));
  }

  /**
   * Starts a plugin if it is runnable; a `failed` plugin is started afresh.
   * Returns whether the plugin is running or on its way. Never throws.
   */
  async start(id: string): Promise<boolean> {
    try {
      const record = await this.catalog.get(id);
      const manifest = runnableManifest(record);
      return manifest ? await this.startWith(record, manifest) : false;
    } catch (error) {
      this.logger.warn(`Plugin start failed: ${errorName(error)}`);
      return false;
    }
  }

  /** Stops a plugin: `core.shutdown`, then SIGTERM, then SIGKILL. Never throws. */
  async stop(id: string, reason = 'stop'): Promise<void> {
    const runner = this.runners.get(id);
    if (!runner) return;
    if (runner.pendingStop) return runner.pendingStop;
    if (runner.status === 'stopped') return;
    const wasActive = ACTIVE.includes(runner.status);
    runner.gen++;
    this.clearTimer(runner);
    const { proc, transport } = runner;
    runner.proc = undefined;
    runner.transport = undefined;
    runner.nextRetryAt = null;
    const done = (async () => {
      try {
        if (proc && transport) await this.shutdownGracefully(proc, transport);
        else if (proc) await this.killProcess(proc);
      } catch (error) {
        this.logger.warn(`Plugin stop failed: ${errorName(error)}`);
      }
      this.setStatus(runner, 'stopped');
      runner.pendingStop = undefined;
      if (wasActive) await this.record('plugin.stop', id, 'success', { reason });
    })();
    runner.pendingStop = done;
    await done;
  }

  /** Aligns running processes with the catalog; called at boot and after every catalog change. */
  reconcile(): Promise<void> {
    const run = this.reconcileChain.then(() => this.doReconcile());
    this.reconcileChain = run;
    return run;
  }

  private async doReconcile(): Promise<void> {
    if (this.shuttingDown) return;
    try {
      const records = await this.catalog.list();
      const known = new Set<string>();
      for (const record of records) {
        known.add(record.id);
        const manifest = runnableManifest(record);
        const runner = this.runners.get(record.id);
        if (manifest) {
          if (!runner || runner.status === 'stopped') await this.startWith(record, manifest);
        } else if (runner && runner.status !== 'stopped') {
          await this.stop(record.id, 'not_runnable');
        }
      }
      for (const id of this.runners.keys()) {
        if (!known.has(id)) await this.stop(id, 'removed');
      }
    } catch (error) {
      this.logger.error(`Plugin reconcile failed: ${errorName(error)}`);
    }
  }

  private async startWith(record: PluginRecord, manifest: PluginManifest): Promise<boolean> {
    if (this.shuttingDown) return false;
    let runner = this.runners.get(record.id);
    if (!runner) {
      runner = {
        id: record.id,
        gen: 0,
        status: 'stopped',
        failures: 0,
        restartCount: 0,
        lastError: null,
        nextRetryAt: null,
        startedAt: null,
        misses: 0,
      };
      this.runners.set(record.id, runner);
    }
    await runner.pendingStop;
    if (this.shuttingDown) return false;
    if (ACTIVE.includes(runner.status)) return true;
    runner.failures = 0;
    runner.restartCount = 0;
    runner.lastError = null;
    runner.nextRetryAt = null;
    this.launchNew(runner, manifest);
    return true;
  }

  private launchNew(runner: Runner, manifest: PluginManifest): void {
    const gen = ++runner.gen;
    this.setStatus(runner, 'starting');
    runner.misses = 0;
    this.track(this.launch(runner, gen, manifest));
  }

  private async launch(runner: Runner, gen: number, manifest: PluginManifest): Promise<void> {
    let proc: PluginProcess;
    try {
      proc = await this.spawner.spawn({
        id: runner.id,
        pluginId: manifest.id,
        pluginsDir: this.appConfig.pluginsDir,
      });
    } catch (error) {
      const refused = error instanceof PluginStartRefused;
      this.fail(
        runner,
        gen,
        refused ? 'start_refused' : 'spawn_failed',
        {},
        { permanent: refused },
      );
      return;
    }
    if (runner.gen !== gen) {
      this.track(this.killProcess(proc));
      return;
    }
    const transport = new RpcTransport(proc.channel, this.scheduler, {
      maxMessageBytes: this.config.maxMessageBytes,
      requestTimeoutMs: this.config.healthTimeoutMs,
    });
    runner.proc = proc;
    runner.transport = transport;
    transport.setRequestHandler((method, params) => {
      const handler = this.requestHandler;
      if (!handler || runner.gen !== gen) return Promise.reject(new Error('unavailable'));
      return handler(runner.id, method, params);
    });
    proc.onExit((info) =>
      this.fail(
        runner,
        gen,
        'exit',
        { exitCode: info.code, signal: info.signal },
        { exited: true },
      ),
    );
    transport.onClose((reason) => {
      if (runner.gen !== gen) return;
      if (reason) return this.fail(runner, gen, `protocol_${reason.kind}`, {});
      // Usually the exit event follows right away and carries the exit code; wait for it.
      runner.closeTimer = this.scheduler.setTimeout(
        () => this.fail(runner, gen, 'connection_closed', {}),
        this.config.killGraceMs,
      );
    });

    try {
      await performHandshake(transport, manifest, this.config.handshakeTimeoutMs);
    } catch (error) {
      this.fail(runner, gen, 'handshake_failed', {
        reason: error instanceof RpcError ? error.kind : errorName(error),
      });
      return;
    }
    if (runner.gen !== gen) return;
    this.setStatus(runner, 'running');
    runner.startedAt = this.clock.now().getTime();
    runner.misses = 0;
    await this.record('plugin.start', runner.id, 'success', { restarts: runner.restartCount });
    this.scheduleHealth(runner, gen);
  }

  private scheduleHealth(runner: Runner, gen: number): void {
    if (runner.gen !== gen) return;
    runner.timer = this.scheduler.setTimeout(
      () => this.track(this.healthCheck(runner, gen)),
      this.config.healthIntervalMs,
    );
  }

  private async healthCheck(runner: Runner, gen: number): Promise<void> {
    if (runner.gen !== gen || !runner.transport) return;
    runner.timer = undefined;
    try {
      const result = await runner.transport.request(
        'core.health',
        undefined,
        this.config.healthTimeoutMs,
      );
      if (!healthResultSchema.safeParse(result).success) throw new RpcError('invalid_message');
    } catch (error) {
      if (runner.gen !== gen) return;
      runner.misses++;
      this.setStatus(runner, 'unhealthy');
      if (runner.misses >= this.config.healthMissesBeforeRestart) {
        const kind =
          error instanceof RpcError && error.kind === 'timeout'
            ? 'health_timeout'
            : 'health_failed';
        this.fail(runner, gen, kind, { misses: runner.misses });
      } else {
        this.scheduleHealth(runner, gen);
      }
      return;
    }
    if (runner.gen !== gen) return;
    runner.misses = 0;
    this.setStatus(runner, 'running');
    if (this.isStable(runner)) runner.failures = 0;
    this.scheduleHealth(runner, gen);
  }

  private isStable(runner: Runner): boolean {
    return (
      runner.startedAt !== null &&
      this.clock.now().getTime() - runner.startedAt >= this.config.stableAfterMs
    );
  }

  /**
   * One failed run: tears the process down, audits, and either schedules a
   * restart with exponential backoff or gives up (`failed`). Stale callbacks
   * (older generation) are ignored.
   */
  private fail(
    runner: Runner,
    gen: number,
    kind: string,
    details: Record<string, unknown>,
    options: { exited?: boolean; permanent?: boolean } = {},
  ): void {
    if (runner.gen !== gen) return;
    const next = ++runner.gen;
    if (this.isStable(runner)) runner.failures = 0;
    runner.startedAt = null;
    const excerpt = runner.proc?.stderrExcerpt();
    this.teardown(runner, options.exited === true);
    runner.failures++;
    runner.lastError = kind;
    const attempt = runner.failures;
    this.logger.warn(
      `Plugin ${runner.id} failed: ${kind} (attempt ${attempt})${excerpt ? ` stderr: ${excerpt}` : ''}`,
    );
    this.track(this.record('plugin.failure', runner.id, 'failure', { kind, attempt, ...details }));

    if (options.permanent || attempt >= this.config.maxFailures) {
      this.setStatus(runner, 'failed');
      runner.nextRetryAt = null;
      this.track(this.record('plugin.failed', runner.id, 'failure', { kind, attempts: attempt }));
      return;
    }
    const base = Math.min(this.config.backoffBaseMs * 2 ** (attempt - 1), this.config.backoffMaxMs);
    const delay = base + Math.max(0, this.config.jitter(base));
    this.setStatus(runner, 'backoff');
    runner.nextRetryAt = new Date(this.clock.now().getTime() + delay);
    runner.timer = this.scheduler.setTimeout(() => this.track(this.retry(runner, next)), delay);
  }

  private async retry(runner: Runner, gen: number): Promise<void> {
    if (runner.gen !== gen) return;
    runner.timer = undefined;
    let manifest: PluginManifest | undefined;
    try {
      manifest = runnableManifest(await this.catalog.get(runner.id));
    } catch (error) {
      this.logger.warn(`Plugin restart check failed: ${errorName(error)}`);
    }
    if (runner.gen !== gen) return;
    if (!manifest) {
      // Disabled or no longer approved while waiting.
      this.setStatus(runner, 'stopped');
      runner.nextRetryAt = null;
      return;
    }
    runner.restartCount++;
    runner.nextRetryAt = null;
    await this.record('plugin.restart', runner.id, 'success', {
      attempt: runner.failures,
      restarts: runner.restartCount,
    });
    if (runner.gen !== gen) return;
    this.launchNew(runner, manifest);
  }

  private clearTimer(runner: Runner): void {
    if (runner.timer !== undefined) this.scheduler.clearTimeout(runner.timer);
    runner.timer = undefined;
    if (runner.closeTimer !== undefined) this.scheduler.clearTimeout(runner.closeTimer);
    runner.closeTimer = undefined;
  }

  /** Drops the connection and process of a run that ended (or must end). */
  private teardown(runner: Runner, exited: boolean): void {
    this.clearTimer(runner);
    const { proc, transport } = runner;
    runner.proc = undefined;
    runner.transport = undefined;
    transport?.close();
    if (proc && !exited) this.track(this.killProcess(proc));
  }

  /** `core.shutdown`, wait for exit, then SIGTERM/SIGKILL. */
  private async shutdownGracefully(proc: PluginProcess, transport: RpcTransport): Promise<void> {
    try {
      await transport.request('core.shutdown', undefined, this.config.shutdownTimeoutMs);
    } catch {
      // The plugin may have died or ignores the request; fall through to the signals.
    }
    if (!(await this.waitExit(proc, this.config.shutdownTimeoutMs))) {
      transport.close();
      await this.killProcess(proc);
    }
    transport.close();
  }

  private async killProcess(proc: PluginProcess): Promise<void> {
    proc.kill('SIGTERM');
    if (await this.waitExit(proc, this.config.killGraceMs)) return;
    proc.kill('SIGKILL');
    if (!(await this.waitExit(proc, this.config.killGraceMs))) {
      this.logger.error('Plugin process did not exit after SIGKILL');
    }
  }

  private waitExit(proc: PluginProcess, ms: number): Promise<boolean> {
    return new Promise((resolve) => {
      const timer = this.scheduler.setTimeout(() => resolve(false), ms);
      proc.onExit(() => {
        this.scheduler.clearTimeout(timer);
        resolve(true);
      });
    });
  }

  private track(promise: Promise<void>): void {
    const tracked: Promise<void> = promise
      .catch((error: unknown) => this.logger.error(`Plugin task failed: ${errorName(error)}`))
      .finally(() => this.background.delete(tracked));
    this.background.add(tracked);
  }

  /** Audit write that never fails the supervisor (fail open, like the catalog). */
  private async record(
    action: string,
    id: string,
    result: 'success' | 'failure',
    details: Record<string, unknown>,
  ): Promise<void> {
    try {
      await this.audit.record({
        actor: null,
        action,
        target: { type: 'plugin', id },
        result,
        details,
      });
    } catch (error) {
      this.logger.error(`AUDIT WRITE FAILED action=${action} error=${errorName(error)}`);
    }
  }
}
