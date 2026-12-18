import { describe, expect, it } from 'vitest';
import { parseManifest } from './manifest.js';

const tailscale = {
  manifestVersion: 0,
  id: 'tailscale',
  name: 'Tailscale',
  version: '0.1.0',
  permissions: ['network.manage'],
  requires: ['container.exec', 'container.device.attach'],
  actions: [
    { id: 'join', label: 'Add to Tailscale', targets: ['proxmox.lxc', 'docker.container'] },
  ],
};

describe('parseManifest', () => {
  it('accepts a valid manifest and applies defaults', () => {
    const result = parseManifest(tailscale);
    expect(result.ok).toBe(true);
    if (result.ok) {
      expect(result.manifest.resources).toEqual([]);
      expect(result.manifest.actions[0]?.destructive).toBe(false);
    }
  });

  it('rejects invalid identifiers and versions', () => {
    const result = parseManifest({ ...tailscale, id: 'Tail Scale', version: 'latest' });
    expect(result.ok).toBe(false);
    if (!result.ok) {
      expect(result.errors.some((e) => e.startsWith('id:'))).toBe(true);
      expect(result.errors.some((e) => e.startsWith('version:'))).toBe(true);
    }
  });

  it('never throws on garbage input', () => {
    expect(parseManifest(null).ok).toBe(false);
    expect(parseManifest('{}').ok).toBe(false);
  });
});
