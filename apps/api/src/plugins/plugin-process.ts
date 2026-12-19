import { type ChildProcess, spawn } from 'node:child_process';
import { lstat, realpath } from 'node:fs/promises';
import { join, sep } from 'node:path';
import { PROTOCOL_VERSION } from './rpc/protocol.js';
import { type RpcChannel } from './rpc/transport.js';

/** Injection token for the process spawner. */
export const PLUGIN_SPAWNER = Symbol('PLUGIN_SPAWNER');

/** Fixed entry point of every plugin, relative to its directory (manifest v1 has no entry field). */
export const PLUGIN_ENTRY = join('dist', 'index.js');

/** Environment variables copied from the core; everything else is dropped. */
export const ENV_ALLOWLIST = ['PATH', 'LANG', 'TZ'] as const;

/** At most this many bytes of a plugin's stderr are kept. */
export const MAX_STDERR_BYTES = 4096;
/** Longest stderr excerpt that is ever logged. */
export const STDERR_EXCERPT_CHARS = 200;

export interface PluginSpawnSpec {
  /** Directory name below the plugin base directory (the catalog id). */
  id: string;
  /** Plugin id from the validated manifest. */
  pluginId: string;
  /** Configured plugin base directory. */
  pluginsDir: string;
}

export interface ExitInfo {
  code: number | null;
  signal: string | null;
}

/** A running plugin process as the supervisor sees it. */
export interface PluginProcess {
  readonly channel: RpcChannel;
  /** Called exactly once when the process has ended (or could not run). */
  onExit(handler: (info: ExitInfo) => void): void;
  kill(signal: 'SIGTERM' | 'SIGKILL'): void;
  /** Short, sanitised excerpt of what the plugin wrote to stderr. */
  stderrExcerpt(): string;
}

export interface PluginSpawner {
  spawn(spec: PluginSpawnSpec): Promise<PluginProcess>;
}

/** The plugin must not be started at all (bad path, symlink, missing entry); retrying will not help. */
export class PluginStartRefused extends Error {
  constructor(readonly reason: string) {
    super(reason);
    this.name = 'PluginStartRefused';
  }
}

/**
 * Environment for a plugin: a fixed allowlist of harmless variables plus the
 * plugin's own identity. `process.env` is never passed through, so database
 * URLs, session secrets and credentials of the core cannot reach a plugin.
 */
export function buildPluginEnv(
  pluginId: string,
  parent: NodeJS.ProcessEnv = process.env,
): Record<string, string> {
  const env: Record<string, string> = {};
  for (const name of ENV_ALLOWLIST) {
    const value = parent[name];
    if (value !== undefined) env[name] = value;
  }
  env['ORVO_PLUGIN_ID'] = pluginId;
  env['ORVO_PLUGIN_PROTOCOL'] = String(PROTOCOL_VERSION);
  return env;
}

/** Makes a stderr excerpt safe for logs: printable ASCII only, truncated. */
export function sanitizeExcerpt(text: string): string {
  const clean = text.replace(/[^\x20-\x7e]+/g, ' ').trim();
  return clean.length > STDERR_EXCERPT_CHARS ? `${clean.slice(0, STDERR_EXCERPT_CHARS)}...` : clean;
}

/**
 * Resolves `<base>/<id>/dist/index.js` and refuses unless the plugin
 * directory and the entry are real (no symlinks) and stay inside the base
 * directory. Returns the real plugin directory and entry file.
 */
export async function resolveEntry(
  pluginsDir: string,
  id: string,
): Promise<{ dir: string; entry: string }> {
  try {
    const base = await realpath(pluginsDir);
    const dirPath = join(base, id);
    if ((await lstat(dirPath)).isSymbolicLink()) {
      throw new PluginStartRefused('plugin directory is a symlink');
    }
    const dir = await realpath(dirPath);
    if (!dir.startsWith(base + sep)) {
      throw new PluginStartRefused('plugin directory is outside the plugin base directory');
    }
    const entryPath = join(dir, PLUGIN_ENTRY);
    const stat = await lstat(entryPath);
    if (stat.isSymbolicLink()) throw new PluginStartRefused('plugin entry is a symlink');
    if (!stat.isFile()) throw new PluginStartRefused('plugin entry is not a regular file');
    const entry = await realpath(entryPath);
    if (!entry.startsWith(dir + sep)) {
      throw new PluginStartRefused('plugin entry is outside the plugin directory');
    }
    return { dir, entry };
  } catch (error) {
    if (error instanceof PluginStartRefused) throw error;
    throw new PluginStartRefused('plugin entry not found or not readable');
  }
}

/** Wraps a child's stdio as RPC channel; every stream gets an error handler (EPIPE must not crash the core). */
class StdioChannel implements RpcChannel {
  private closeHandlers: (() => void)[] = [];
  private ended = false;

  constructor(private readonly child: ChildProcess) {
    const noop = (): void => undefined;
    child.stdin?.on('error', noop);
    child.stdout?.on('error', noop);
    child.stdout?.on('end', () => this.end());
    child.stdout?.on('close', () => this.end());
  }

  send(line: string): void {
    try {
      this.child.stdin?.write(line);
    } catch {
      // Closed pipe: the exit/close handling takes over.
    }
  }

  onData(handler: (chunk: Uint8Array) => void): void {
    this.child.stdout?.on('data', handler);
  }

  onClose(handler: () => void): void {
    if (this.ended) handler();
    else this.closeHandlers.push(handler);
  }

  close(): void {
    try {
      this.child.stdin?.end();
    } catch {
      // ignore
    }
  }

  end(): void {
    if (this.ended) return;
    this.ended = true;
    for (const handler of this.closeHandlers.splice(0)) handler();
  }
}

class ChildPluginProcess implements PluginProcess {
  readonly channel: StdioChannel;
  private stderr = Buffer.alloc(0);
  private exitHandlers: ((info: ExitInfo) => void)[] = [];
  private exited: ExitInfo | undefined;

  constructor(private readonly child: ChildProcess) {
    this.channel = new StdioChannel(child);
    const noop = (): void => undefined;
    child.stderr?.on('error', noop);
    child.stderr?.on('data', (chunk: Buffer) => {
      if (this.stderr.length < MAX_STDERR_BYTES) {
        this.stderr = Buffer.concat([this.stderr, chunk]).subarray(0, MAX_STDERR_BYTES);
      }
    });
    child.on('error', () => this.finish({ code: null, signal: null }));
    child.on('exit', (code, signal) => this.finish({ code, signal }));
  }

  onExit(handler: (info: ExitInfo) => void): void {
    if (this.exited) handler(this.exited);
    else this.exitHandlers.push(handler);
  }

  kill(signal: 'SIGTERM' | 'SIGKILL'): void {
    try {
      this.child.kill(signal);
    } catch {
      // Already gone.
    }
  }

  stderrExcerpt(): string {
    return sanitizeExcerpt(this.stderr.toString('utf8'));
  }

  private finish(info: ExitInfo): void {
    if (this.exited) return;
    this.exited = info;
    this.channel.end();
    for (const handler of this.exitHandlers.splice(0)) handler(info);
  }
}

/**
 * Starts `process.execPath <pluginDir>/dist/index.js` without a shell, with a
 * fixed argument list, the plugin directory as working directory, stdio pipes
 * and the sanitised environment. stdio is the only transport. There is no
 * sandbox: the process runs as the core's user and can use the network and
 * the file system (see ARCHITECTURE.md).
 */
export class ChildProcessSpawner implements PluginSpawner {
  async spawn(spec: PluginSpawnSpec): Promise<PluginProcess> {
    const { dir, entry } = await resolveEntry(spec.pluginsDir, spec.id);
    const child = spawn(process.execPath, [entry], {
      shell: false,
      cwd: dir,
      env: buildPluginEnv(spec.pluginId),
      stdio: ['pipe', 'pipe', 'pipe'],
      windowsHide: true,
    });
    return new ChildPluginProcess(child);
  }
}
