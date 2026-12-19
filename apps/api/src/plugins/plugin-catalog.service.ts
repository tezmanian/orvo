import { createHash } from 'node:crypto';
import { constants } from 'node:fs';
import { open, readdir, realpath } from 'node:fs/promises';
import { join, sep } from 'node:path';
import {
  ConflictException,
  Inject,
  Injectable,
  Logger,
  NotFoundException,
  type OnModuleInit,
} from '@nestjs/common';
import { type PluginManifest, checkCapabilityReferences, parseManifest } from '@orvo/plugin-sdk';
import { AuditService } from '../audit/audit.service.js';
import { CLOCK, type Clock } from '../auth/clock.js';
import { type AppConfig } from '../config/config.js';
import { APP_CONFIG } from '../config/config.module.js';
import {
  PLUGIN_REPOSITORY,
  type PluginRecord,
  type PluginRepository,
  type PluginState,
  type PluginUpsert,
} from '../db/repositories/types.js';

/** The manifest lives at `<plugin directory>/manifest.json`. */
export const MANIFEST_FILE = 'manifest.json';
/** Upper bound for the manifest file; larger files are rejected unread. */
export const MAX_MANIFEST_BYTES = 256 * 1024;
/** Directory names that are looked at; everything else is ignored. */
const DIR_NAME_PATTERN = /^[a-z0-9][a-z0-9._-]{0,63}$/i;

export interface ScanChange {
  id: string;
  action: string;
}

/** Rejection that carries a machine-readable code, mapped to HTTP 409 by the service. */
function conflict(code: string, message: string): ConflictException {
  return new ConflictException({ statusCode: 409, code, message });
}

function samePermissions(a: readonly string[], b: readonly string[]): boolean {
  return a.length === b.length && a.every((p, i) => p === b[i]);
}

/** Sorted, de-duplicated copy: permission sets are compared as sets. */
export function normalizePermissions(permissions: readonly string[]): string[] {
  return [...new Set(permissions)].sort();
}

interface Scanned {
  id: string;
  path: string;
  manifest: PluginManifest | null;
  manifestHash: string | null;
  errors: string[];
}

/**
 * Plugin catalog (ADR 0003): finds plugin packages below the configured base
 * directory, validates their manifests with the SDK and keeps the lifecycle
 * state (`invalid`, `pending-approval`, `approved`, `enabled`, `disabled`) in
 * the database. It never starts a process itself (the supervisor does, see
 * PluginSupervisorService, and is told about changes through `onChange`). `discovered` is the transient
 * state of a directory between "seen" and "validated"; it is not persisted.
 *
 * The base directory comes from configuration only. Every manifest is read
 * without following symlinks, must stay inside the base directory and is
 * capped at `MAX_MANIFEST_BYTES`.
 */
@Injectable()
export class PluginCatalogService implements OnModuleInit {
  private readonly logger = new Logger(PluginCatalogService.name);
  private queue: Promise<unknown> = Promise.resolve();
  private readonly listeners = new Set<() => void>();

  constructor(
    @Inject(APP_CONFIG) private readonly config: AppConfig,
    @Inject(PLUGIN_REPOSITORY) private readonly plugins: PluginRepository,
    @Inject(CLOCK) private readonly clock: Clock,
    private readonly audit: AuditService,
  ) {}

  async onModuleInit(): Promise<void> {
    try {
      await this.rescan();
    } catch (error) {
      // A broken plugin directory must not keep the core from starting.
      this.logger.error(
        `Initial plugin scan failed: ${error instanceof Error ? error.name : 'unknown error'}`,
      );
    }
  }

  /**
   * Registers a listener that is called after every successful scan or admin
   * action, so the process supervisor can start or stop plugins. Listener
   * errors are swallowed; the catalog never depends on them.
   */
  onChange(listener: () => void): () => void {
    this.listeners.add(listener);
    return () => this.listeners.delete(listener);
  }

  list(): Promise<PluginRecord[]> {
    return this.plugins.list();
  }

  async get(id: string): Promise<PluginRecord> {
    const record = await this.plugins.findById(id);
    if (!record) throw new NotFoundException({ statusCode: 404, code: 'plugin_not_found' });
    return record;
  }

  /**
   * Scans the base directory and reconciles the database. Changes that the
   * scan makes on its own (new plugins, approval resets, ...) are audited here
   * with actor null. Returns what changed.
   */
  rescan(): Promise<ScanChange[]> {
    return this.exclusive(() => this.scan());
  }

  /** Admin approves exactly the permissions the manifest requests. */
  approve(id: string, permissions: readonly string[]): Promise<PluginRecord> {
    return this.exclusive(async () => {
      const record = await this.get(id);
      const approvable =
        record.state === 'pending-approval' ||
        (record.state === 'disabled' && record.approvedPermissions === null && !record.missing);
      if (!approvable) {
        throw conflict('invalid_state', `Plugin cannot be approved in state '${record.state}'`);
      }
      if (!samePermissions(normalizePermissions(permissions), record.requestedPermissions)) {
        throw conflict(
          'permissions_mismatch',
          'Approved permissions must match the permissions the plugin requests',
        );
      }
      return this.transition(
        await this.plugins.setApproval(
          id,
          [record.state],
          'approved',
          record.requestedPermissions,
          null,
          this.clock.now(),
        ),
      );
    });
  }

  /** Admin refuses the permissions: the plugin stays disabled. */
  deny(id: string): Promise<PluginRecord> {
    return this.exclusive(async () => {
      const record = await this.get(id);
      if (record.state !== 'pending-approval' && record.state !== 'approved') {
        throw conflict('invalid_state', `Plugin cannot be denied in state '${record.state}'`);
      }
      return this.transition(
        await this.plugins.setApproval(
          id,
          [record.state],
          'disabled',
          null,
          'Permissions denied by admin',
          this.clock.now(),
        ),
      );
    });
  }

  enable(id: string): Promise<PluginRecord> {
    return this.exclusive(async () => {
      const record = await this.get(id);
      const approved =
        record.approvedPermissions !== null &&
        samePermissions(record.approvedPermissions, record.requestedPermissions);
      const enableable =
        approved && !record.missing && (record.state === 'approved' || record.state === 'disabled');
      if (!enableable) {
        throw conflict(
          'not_approved',
          `Plugin cannot be enabled in state '${record.state}' without a current approval`,
        );
      }
      return this.transition(
        await this.plugins.setState(id, [record.state], 'enabled', null, this.clock.now()),
      );
    });
  }

  disable(id: string): Promise<PluginRecord> {
    return this.exclusive(async () => {
      const record = await this.get(id);
      if (record.state !== 'enabled' && record.state !== 'approved') {
        throw conflict('invalid_state', `Plugin cannot be disabled in state '${record.state}'`);
      }
      return this.transition(
        await this.plugins.setState(
          id,
          [record.state],
          'disabled',
          'Disabled by admin',
          this.clock.now(),
        ),
      );
    });
  }

  private transition(updated: PluginRecord | undefined): PluginRecord {
    // The compare-and-set failed: someone changed the row in between.
    if (!updated) throw conflict('state_changed', 'Plugin state changed concurrently');
    return updated;
  }

  /** Serialises scans and admin actions so they never interleave. */
  private exclusive<T>(fn: () => Promise<T>): Promise<T> {
    const run = this.queue.then(fn, fn).then((result) => {
      this.notifyChange();
      return result;
    });
    this.queue = run.catch(() => undefined);
    return run;
  }

  private notifyChange(): void {
    for (const listener of this.listeners) {
      try {
        listener();
      } catch {
        // Listeners must not influence catalog operations.
      }
    }
  }

  private async scan(): Promise<ScanChange[]> {
    const scanned = await this.readPlugins();
    const valid = scanned.filter((s) => s.manifest !== null);
    const manifests = valid.map((s) => s.manifest as PluginManifest);
    const all = checkCapabilityReferences(manifests);
    if (all.length > 0) {
      // Attribute each cross-plugin error to the plugins whose removal makes it go away.
      for (const s of valid) {
        const without = count(checkCapabilityReferences(manifests.filter((m) => m !== s.manifest)));
        const seen = new Map<string, number>();
        for (const e of all) {
          const n = (seen.get(e) ?? 0) + 1;
          seen.set(e, n);
          if (n > (without.get(e) ?? 0)) s.errors.push(e);
        }
      }
    }

    const now = this.clock.now();
    const existing = new Map((await this.plugins.list()).map((p) => [p.id, p]));
    const changes: ScanChange[] = [];

    for (const s of scanned) {
      const before = existing.get(s.id);
      const { next, action, details } = reconcile(s, before);
      const stored = await this.plugins.upsert(next, now);
      if (action) {
        changes.push({ id: s.id, action });
        await this.auditChange(action, stored, details);
      }
      existing.delete(s.id);
    }

    for (const gone of existing.values()) {
      if (gone.missing) continue;
      const stored = await this.plugins.upsert(
        {
          ...gone,
          state: 'invalid',
          missing: true,
          errors: ['Plugin directory not found'],
          note: null,
        },
        now,
      );
      changes.push({ id: gone.id, action: 'plugin.missing' });
      await this.auditChange('plugin.missing', stored, { previousState: gone.state });
    }
    return changes;
  }

  private async auditChange(
    action: string,
    record: PluginRecord,
    details: Record<string, unknown>,
  ): Promise<void> {
    try {
      await this.audit.record({
        actor: null,
        action,
        target: { type: 'plugin', id: record.id },
        result: 'success',
        details: { ...details, state: record.state },
      });
    } catch (error) {
      this.logger.error(
        `AUDIT WRITE FAILED action=${action} error=${error instanceof Error ? error.name : 'unknown'}`,
      );
    }
  }

  /** Reads and validates every plugin directory; never throws for a single bad plugin. */
  private async readPlugins(): Promise<Scanned[]> {
    let base: string;
    try {
      base = await realpath(this.config.pluginsDir);
    } catch (error) {
      if ((error as NodeJS.ErrnoException).code === 'ENOENT') return [];
      throw error;
    }
    const entries = (await readdir(base, { withFileTypes: true })).sort((a, b) =>
      a.name < b.name ? -1 : a.name > b.name ? 1 : 0,
    );
    const result: Scanned[] = [];
    for (const entry of entries) {
      if (!DIR_NAME_PATTERN.test(entry.name)) {
        if (entry.isDirectory())
          this.logger.warn('Ignoring plugin directory with unsupported name');
        continue;
      }
      if (entry.isSymbolicLink()) {
        result.push(failed(entry.name, 'Plugin directory must not be a symlink'));
      } else if (entry.isDirectory()) {
        result.push(await readManifest(base, entry.name));
      }
    }
    return result;
  }
}

function failed(id: string, ...errors: string[]): Scanned {
  return { id, path: id, manifest: null, manifestHash: null, errors };
}

function count(items: string[]): Map<string, number> {
  const map = new Map<string, number>();
  for (const i of items) map.set(i, (map.get(i) ?? 0) + 1);
  return map;
}

/**
 * Reads `<base>/<dir>/manifest.json` without following a symlink, checks that
 * the real path stays below `base` and that the file is small enough, then
 * validates it with the SDK. Error texts never contain absolute paths.
 */
async function readManifest(base: string, dir: string): Promise<Scanned> {
  const file = join(base, dir, MANIFEST_FILE);
  let handle;
  try {
    const real = await realpath(file);
    if (!real.startsWith(base + sep)) {
      return failed(dir, `${MANIFEST_FILE} resolves outside the plugin directory`);
    }
    handle = await open(file, constants.O_RDONLY | (constants.O_NOFOLLOW ?? 0));
    const stat = await handle.stat();
    if (!stat.isFile()) return failed(dir, `${MANIFEST_FILE} is not a regular file`);
    if (stat.size > MAX_MANIFEST_BYTES) {
      return failed(dir, `${MANIFEST_FILE} is larger than ${MAX_MANIFEST_BYTES / 1024} KiB`);
    }
    const bytes = await handle.readFile();
    if (bytes.length > MAX_MANIFEST_BYTES) {
      return failed(dir, `${MANIFEST_FILE} is larger than ${MAX_MANIFEST_BYTES / 1024} KiB`);
    }
    const manifestHash = createHash('sha256').update(bytes).digest('hex');
    let json: unknown;
    try {
      json = JSON.parse(bytes.toString('utf8'));
    } catch {
      return { ...failed(dir, `${MANIFEST_FILE} is not valid JSON`), manifestHash };
    }
    const parsed = parseManifest(json);
    if (!parsed.ok) return { ...failed(dir, ...parsed.errors), manifestHash };
    return { id: dir, path: dir, manifest: parsed.manifest, manifestHash, errors: [] };
  } catch (error) {
    const code = (error as NodeJS.ErrnoException).code;
    if (code === 'ENOENT') return failed(dir, `${MANIFEST_FILE} not found`);
    if (code === 'ELOOP') return failed(dir, `${MANIFEST_FILE} must not be a symlink`);
    return failed(dir, `${MANIFEST_FILE} could not be read`);
  } finally {
    await handle?.close();
  }
}

/**
 * Decides the stored row for one scanned directory from its previous row.
 * Any change of the permission set resets the approval (stricter than only
 * widening it). Plugins that were invalid and become valid again never come
 * back as `enabled`.
 */
function reconcile(
  s: Scanned,
  before: PluginRecord | undefined,
): { next: PluginUpsert; action?: string; details: Record<string, unknown> } {
  const common = {
    id: s.id,
    path: s.path,
    missing: false,
    manifestHash: s.manifestHash,
  };

  if (s.errors.length > 0 || s.manifest === null) {
    const next: PluginUpsert = {
      ...common,
      pluginId: null,
      name: null,
      version: null,
      state: 'invalid',
      manifest: null,
      requestedPermissions: [],
      approvedPermissions: before?.approvedPermissions ?? null,
      errors: s.errors,
      note: null,
    };
    // Cross-plugin errors keep the manifest data for display.
    if (s.manifest) {
      Object.assign(next, {
        pluginId: s.manifest.id,
        name: s.manifest.name,
        version: s.manifest.version,
        requestedPermissions: normalizePermissions(s.manifest.permissions),
      });
    }
    const changed = before?.state !== 'invalid' || before.missing;
    return {
      next,
      action: changed ? 'plugin.invalid' : undefined,
      details: { previousState: before?.state ?? null, errorCount: s.errors.length },
    };
  }

  const manifest = s.manifest;
  const requested = normalizePermissions(manifest.permissions);
  const base = {
    ...common,
    pluginId: manifest.id,
    name: manifest.name,
    version: manifest.version,
    manifest: manifest as unknown as Record<string, unknown>,
    requestedPermissions: requested,
    errors: [],
  };

  if (!before) {
    return {
      next: { ...base, state: 'pending-approval', approvedPermissions: null, note: null },
      action: 'plugin.discover',
      details: { requestedPermissions: requested },
    };
  }

  const approved = before.approvedPermissions;
  if (approved !== null && !samePermissions(approved, requested)) {
    return {
      next: {
        ...base,
        state: 'pending-approval',
        approvedPermissions: null,
        note: 'Approval reset: requested permissions changed',
      },
      action: 'plugin.approval_reset',
      details: { previousState: before.state, oldPermissions: approved, newPermissions: requested },
    };
  }

  if (before.state === 'invalid') {
    // Recovered: never silently re-enabled.
    const state: PluginState = approved === null ? 'pending-approval' : 'disabled';
    return {
      next: {
        ...base,
        state,
        approvedPermissions: approved,
        note: approved === null ? null : 'Recovered from invalid state; enable again',
      },
      action: 'plugin.recover',
      details: { requestedPermissions: requested },
    };
  }

  return {
    next: { ...base, state: before.state, approvedPermissions: approved, note: before.note },
    details: {},
  };
}
