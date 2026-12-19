import { mkdirSync, mkdtempSync, rmSync, symlinkSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';

vi.mock('node:child_process', async (importOriginal) => ({
  ...(await importOriginal<typeof import('node:child_process')>()),
  spawn: vi.fn(),
}));

import { EventEmitter } from 'node:events';
import { spawn } from 'node:child_process';
import {
  ChildProcessSpawner,
  PluginStartRefused,
  buildPluginEnv,
  resolveEntry,
  sanitizeExcerpt,
} from './plugin-process.js';

describe('buildPluginEnv', () => {
  it('passes only the allowlist and never secrets of the parent', () => {
    const env = buildPluginEnv('fake-provider', {
      PATH: '/usr/bin',
      LANG: 'C',
      TZ: 'UTC',
      HOME: '/root',
      ORVO_SESSION_SECRET: 'super-secret',
      DATABASE_URL: 'postgres://user:pw@host/db',
      ORVO_EXECUTOR_TOKEN: 'tok',
      AWS_SECRET_ACCESS_KEY: 'k',
    });
    expect(env).toEqual({
      PATH: '/usr/bin',
      LANG: 'C',
      TZ: 'UTC',
      ORVO_PLUGIN_ID: 'fake-provider',
      ORVO_PLUGIN_PROTOCOL: '2',
    });
    expect(JSON.stringify(env)).not.toMatch(/secret|postgres|tok/i);
  });

  it('does not read process.env implicitly into the result beyond the allowlist', () => {
    process.env['ORVO_SESSION_SECRET'] = 'leak-me';
    try {
      expect(Object.keys(buildPluginEnv('p')).sort()).not.toContain('ORVO_SESSION_SECRET');
    } finally {
      delete process.env['ORVO_SESSION_SECRET'];
    }
  });
});

describe('sanitizeExcerpt', () => {
  it('truncates and strips control characters', () => {
    const out = sanitizeExcerpt('a\u0000b\n' + 'x'.repeat(1000));
    expect(out.length).toBeLessThanOrEqual(203);
    expect([...out].every((c) => c.charCodeAt(0) >= 0x20)).toBe(true);
  });
});

describe('entry resolution and spawn', () => {
  let root: string;
  let base: string;
  beforeEach(() => {
    root = mkdtempSync(join(tmpdir(), 'orvo-proc-'));
    base = join(root, 'plugins');
    mkdirSync(join(base, 'good', 'dist'), { recursive: true });
    writeFileSync(join(base, 'good', 'dist', 'index.js'), '');
  });
  afterEach(() => {
    rmSync(root, { recursive: true, force: true });
    vi.mocked(spawn).mockReset();
  });

  it('resolves the fixed entry inside the plugin directory', async () => {
    const { dir, entry } = await resolveEntry(base, 'good');
    expect(entry).toBe(join(dir, 'dist', 'index.js'));
  });

  it('refuses a missing entry, a symlinked entry and a symlinked directory', async () => {
    mkdirSync(join(base, 'empty'));
    mkdirSync(join(base, 'linked', 'dist'), { recursive: true });
    writeFileSync(join(root, 'evil.js'), '');
    symlinkSync(join(root, 'evil.js'), join(base, 'linked', 'dist', 'index.js'));
    symlinkSync(join(base, 'good'), join(base, 'dirlink'));
    for (const id of ['empty', 'linked', 'dirlink', 'nope']) {
      await expect(resolveEntry(base, id), id).rejects.toBeInstanceOf(PluginStartRefused);
    }
  });

  it('spawns process.execPath without a shell, with fixed argv, cwd and a clean env', async () => {
    process.env['DATABASE_URL'] = 'postgres://secret';
    const child = Object.assign(new EventEmitter(), {
      stdin: new EventEmitter(),
      stdout: new EventEmitter(),
      stderr: new EventEmitter(),
      kill: vi.fn(),
    });
    vi.mocked(spawn).mockReturnValue(child as never);
    try {
      await new ChildProcessSpawner().spawn({
        id: 'good',
        pluginId: 'fake-provider',
        pluginsDir: base,
      });
    } finally {
      delete process.env['DATABASE_URL'];
    }
    const [command, args, options] = vi.mocked(spawn).mock.calls[0] as unknown as [
      string,
      string[],
      { shell: boolean; cwd: string; env: Record<string, string>; stdio: string[] },
    ];
    expect(command).toBe(process.execPath);
    expect(args).toHaveLength(1);
    expect(args[0]).toMatch(/good\/dist\/index\.js$/);
    expect(options.shell).toBe(false);
    expect(options.cwd).toMatch(/good$/);
    expect(options.stdio).toEqual(['pipe', 'pipe', 'pipe']);
    expect(options.env['DATABASE_URL']).toBeUndefined();
    expect(options.env['ORVO_PLUGIN_ID']).toBe('fake-provider');
  });

  it('survives errors on every child stream and keeps only a capped stderr excerpt', async () => {
    const child = Object.assign(new EventEmitter(), {
      stdin: new EventEmitter(),
      stdout: new EventEmitter(),
      stderr: new EventEmitter(),
      kill: vi.fn(),
    });
    vi.mocked(spawn).mockReturnValue(child as never);
    const proc = await new ChildProcessSpawner().spawn({
      id: 'good',
      pluginId: 'fake-provider',
      pluginsDir: base,
    });
    const exits: unknown[] = [];
    proc.onExit((info) => exits.push(info));
    expect(() => {
      child.stdin.emit('error', new Error('EPIPE'));
      child.stdout.emit('error', new Error('x'));
      child.stderr.emit('error', new Error('y'));
    }).not.toThrow();
    child.stderr.emit('data', Buffer.from('E'.repeat(100_000)));
    expect(proc.stderrExcerpt().length).toBeLessThanOrEqual(203);
    child.emit('exit', 1, null);
    child.emit('exit', 2, null);
    expect(exits).toEqual([{ code: 1, signal: null }]);
  });

  it('reports a spawn error as exit instead of throwing', async () => {
    const child = Object.assign(new EventEmitter(), {
      stdin: new EventEmitter(),
      stdout: new EventEmitter(),
      stderr: new EventEmitter(),
      kill: vi.fn(),
    });
    vi.mocked(spawn).mockReturnValue(child as never);
    const proc = await new ChildProcessSpawner().spawn({
      id: 'good',
      pluginId: 'p',
      pluginsDir: base,
    });
    const exits: unknown[] = [];
    proc.onExit((info) => exits.push(info));
    child.emit('error', new Error('ENOENT'));
    expect(exits).toEqual([{ code: null, signal: null }]);
  });
});
