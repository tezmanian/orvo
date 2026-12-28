import { Injectable, Logger, type OnModuleDestroy, type OnModuleInit } from '@nestjs/common';
import { type InputSchema, type PluginManifest, parseManifest } from '@orvo/plugin-sdk';
import { type z } from 'zod';
import { type PluginRecord } from '../db/repositories/types.js';
import { UnsupportedInputSchemaError, buildInputValidator } from './input-validator.js';
import { PluginCatalogService } from './plugin-catalog.service.js';
import { type PluginRuntimeStatus, PluginSupervisorService } from './plugin-supervisor.service.js';

/** An action of an enabled plugin with a ready-made input validator. */
export interface RegisteredAction {
  pluginId: string;
  id: string;
  label: string;
  description: string | null;
  destructive: boolean;
  confirm: string | null;
  targets: readonly string[];
  /** Capabilities that must be provided by a running plugin. */
  requires: readonly string[];
  input: InputSchema | null;
  validator: z.ZodType<Record<string, unknown>>;
  /** The plugin asked for `executor.invoke`; the approval is re-checked on every invoke. */
  usesExecutor: boolean;
}

export interface RegisteredPlugin {
  id: string;
  name: string;
  version: string;
  navigation: { id: string; label: string; icon: string; view: string }[];
  /** capability -> resource kinds the plugin provides it on. */
  provides: Map<string, Set<string>>;
  /** capability -> resource kinds the plugin declared it needs it on. */
  requires: Map<string, Set<string>>;
  /** Resource kinds the plugin declares under `resources`. */
  kinds: Set<string>;
  /** Permissions the admin approved (equal to the requested ones, see activeManifest). */
  permissions: Set<string>;
  /** Resource kind -> field names of the plugin's first table view of that kind. */
  columns: Map<string, string[]>;
  actions: RegisteredAction[];
}

/** The plugin that lists a resource kind, with the columns its table view declares. */
export interface ResourceProvider {
  pluginId: string;
  columns: readonly string[];
}

function samePermissions(a: readonly string[], b: readonly string[]): boolean {
  const x = [...a].sort();
  const y = [...b].sort();
  return x.length === y.length && x.every((p, i) => p === y[i]);
}

/** Enabled, current approval, valid manifest: the only plugins the registry knows. */
function activeManifest(record: PluginRecord): PluginManifest | undefined {
  if (record.state !== 'enabled' || record.missing || record.approvedPermissions === null) {
    return undefined;
  }
  if (!samePermissions(record.approvedPermissions, record.requestedPermissions)) return undefined;
  const parsed = parseManifest(record.manifest);
  return parsed.ok ? parsed.manifest : undefined;
}

function addAll(map: Map<string, Set<string>>, key: string, values: readonly string[]): void {
  const set = map.get(key) ?? new Set<string>();
  for (const v of values) set.add(v);
  map.set(key, set);
}

/**
 * Capability registry (ADR 0003). Built from the catalog (enabled plugins with
 * a current approval and a valid manifest) and queried together with the
 * supervisor's live status: an action is available for a resource kind only if
 * every capability it requires is provided, for that kind, by a plugin that is
 * enabled AND running right now. The static part is rebuilt after every
 * catalog change; the status is read at query time, so a crash or a disable
 * takes effect immediately. Nothing here talks to a plugin process.
 */
@Injectable()
export class CapabilityRegistryService implements OnModuleInit, OnModuleDestroy {
  private readonly logger = new Logger(CapabilityRegistryService.name);
  private plugins: RegisteredPlugin[] = [];
  private building: Promise<void> = Promise.resolve();
  private readonly listeners = new Set<() => void>();
  private readonly unsubscribe: (() => void)[] = [];

  constructor(
    private readonly catalog: PluginCatalogService,
    private readonly supervisor: PluginSupervisorService,
  ) {}

  async onModuleInit(): Promise<void> {
    this.unsubscribe.push(
      this.catalog.onChange(() => void this.rebuild()),
      this.supervisor.onStatusChange(() => this.emit()),
    );
    await this.rebuild();
  }

  onModuleDestroy(): void {
    for (const off of this.unsubscribe.splice(0)) off();
  }

  /** Called after a rebuild and after every supervisor status change. */
  onChange(listener: () => void): () => void {
    this.listeners.add(listener);
    return () => this.listeners.delete(listener);
  }

  /** Rebuilds the static index from the catalog; concurrent calls are serialised. */
  rebuild(): Promise<void> {
    const run = this.building.then(() => this.doRebuild());
    this.building = run;
    return run;
  }

  private async doRebuild(): Promise<void> {
    try {
      this.plugins = this.index(await this.catalog.list());
    } catch (error) {
      this.logger.error(`Registry rebuild failed: ${error instanceof Error ? error.name : '?'}`);
      this.plugins = [];
    }
    this.emit();
  }

  private emit(): void {
    for (const listener of this.listeners) {
      try {
        listener();
      } catch {
        // Listeners must not break the registry.
      }
    }
  }

  private index(records: PluginRecord[]): RegisteredPlugin[] {
    const result: RegisteredPlugin[] = [];
    for (const record of [...records].sort((a, b) => a.id.localeCompare(b.id))) {
      const manifest = activeManifest(record);
      if (!manifest) continue;
      const provides = new Map<string, Set<string>>();
      for (const p of manifest.provides) addAll(provides, p.capability, p.resources);
      const requires = new Map<string, Set<string>>();
      for (const r of manifest.requires) addAll(requires, r.capability, r.on);
      const columns = new Map<string, string[]>();
      for (const view of manifest.ui.views) {
        if (view.type === 'table' && !columns.has(view.resource)) {
          columns.set(
            view.resource,
            view.columns.map((c) => c.field),
          );
        }
      }
      const usesExecutor = record.requestedPermissions.includes('executor.invoke');
      const actions: RegisteredAction[] = [];
      for (const action of manifest.actions) {
        try {
          actions.push({
            pluginId: record.id,
            id: action.id,
            label: action.label,
            description: action.description ?? null,
            destructive: action.destructive,
            confirm: action.confirm ?? null,
            targets: action.targets,
            requires: action.requires,
            input: action.input ?? null,
            validator: buildInputValidator(action.input),
            usesExecutor,
          });
        } catch (error) {
          if (!(error instanceof UnsupportedInputSchemaError)) throw error;
          // Never offer an action whose input cannot be validated.
          this.logger.warn(`Action ${record.id}/${action.id} rejected: unsupported input schema`);
        }
      }
      result.push({
        id: record.id,
        name: manifest.name,
        version: manifest.version,
        navigation: manifest.ui.navigation.map((n) => ({
          id: n.id,
          label: n.label,
          icon: n.icon,
          view: n.view,
        })),
        provides,
        requires,
        kinds: new Set(manifest.resources.map((r) => r.kind)),
        permissions: new Set(record.approvedPermissions ?? []),
        columns,
        actions,
      });
    }
    return result;
  }

  /** Waits for a running rebuild, so reads right after an admin action see it. */
  settled(): Promise<void> {
    return this.building;
  }

  private isRunning(id: string): boolean {
    return this.supervisor.status(id).status === 'running';
  }

  /** Enabled plugins with their live runtime status, in a stable order. */
  async listPlugins(): Promise<{ plugin: RegisteredPlugin; runtime: PluginRuntimeStatus }[]> {
    await this.settled();
    return this.plugins.map((plugin) => ({ plugin, runtime: this.supervisor.status(plugin.id) }));
  }

  /** True if a running, enabled plugin provides `capability` for `kind` (see `requires`). */
  private provided(capability: string, kind: string, requirer: RegisteredPlugin): boolean {
    const declared = requirer.requires.get(capability);
    const foreign = new Set([...requirer.requires.values()].flatMap((s) => [...s]));
    // A foreign kind must be named in `on`; for an own kind any `on` kind may carry it.
    const kinds = new Set([kind, ...(foreign.has(kind) ? [] : (declared ?? []))]);
    return this.plugins.some(
      (p) =>
        this.isRunning(p.id) && [...(p.provides.get(capability) ?? [])].some((k) => kinds.has(k)),
    );
  }

  /**
   * The running, enabled plugin that lists `kind`: it declares the kind under
   * `resources`, holds the approved permission `resources.read` and has a
   * table view for it. Undefined if there is none (disabled, stopped, approval
   * outdated). With several candidates the first by plugin id wins.
   */
  async providerFor(kind: string): Promise<ResourceProvider | undefined> {
    await this.settled();
    for (const plugin of this.plugins) {
      if (!this.isRunning(plugin.id)) continue;
      if (!plugin.kinds.has(kind) || !plugin.permissions.has('resources.read')) continue;
      const columns = plugin.columns.get(kind);
      if (columns) return { pluginId: plugin.id, columns };
    }
    return undefined;
  }

  /** True if a running, enabled plugin declares `kind` and provides `capability` on it. */
  async hasCapability(kind: string, capability: string): Promise<boolean> {
    await this.settled();
    return this.plugins.some(
      (p) =>
        this.isRunning(p.id) &&
        p.kinds.has(kind) &&
        (p.provides.get(capability)?.has(kind) ?? false),
    );
  }

  /** Actions available for a resource kind; deterministic order (plugin id, then manifest order). */
  async actionsFor(kind: string): Promise<RegisteredAction[]> {
    await this.settled();
    const result: RegisteredAction[] = [];
    for (const plugin of this.plugins) {
      if (!this.isRunning(plugin.id)) continue;
      for (const action of plugin.actions) {
        if (!action.targets.includes(kind)) continue;
        if (!action.requires.every((c) => this.provided(c, kind, plugin))) continue;
        result.push(action);
      }
    }
    return result;
  }
}
