import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';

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

/** Fake plugin that requires `container.exec` on the provider's resource kind. */
export const consumerManifest = (over: Record<string, unknown> = {}): Record<string, unknown> => ({
  manifestVersion: 1,
  id: 'fake-consumer',
  name: 'Fake consumer',
  version: '0.1.0',
  requires: [{ capability: 'container.exec', on: ['fake.box'] }],
  permissions: ['resources.read', 'executor.invoke'],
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
