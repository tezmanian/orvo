import { describe, expect, it } from 'vitest';
import { parseManifest, type PluginManifest } from './manifest.js';
import { checkCapabilityReferences } from './capabilities.js';

function make(input: Record<string, unknown>): PluginManifest {
  const r = parseManifest({ manifestVersion: 1, version: '1.0.0', name: 'x', ...input });
  if (!r.ok) throw new Error(r.errors.join('; '));
  return r.manifest;
}

const proxmox = (caps: string[] = ['container.exec'], kind = 'proxmox.lxc') =>
  make({
    id: 'proxmox',
    resources: [{ kind, label: 'LXC' }],
    provides: caps.map((c) => ({ capability: c, resources: [kind] })),
  });

const consumer = make({
  id: 'ts',
  requires: [{ capability: 'container.exec', on: ['proxmox.lxc'] }],
});

describe('checkCapabilityReferences', () => {
  it('accepts resolved requires', () => {
    expect(checkCapabilityReferences([proxmox(), consumer])).toEqual([]);
  });
  it('reports requires without provider', () => {
    expect(checkCapabilityReferences([consumer])).toHaveLength(1);
  });
  it('reports provider for another kind only', () => {
    expect(
      checkCapabilityReferences([proxmox(['container.exec'], 'proxmox.vm'), consumer]),
    ).toHaveLength(1);
  });
  it('reports other capability only', () => {
    expect(checkCapabilityReferences([proxmox(['container.sidecar']), consumer])).toHaveLength(1);
  });
  it('reports duplicate resource ownership and plugin ids', () => {
    const other = make({ id: 'other', resources: [{ kind: 'proxmox.lxc', label: 'LXC' }] });
    const e = checkCapabilityReferences([proxmox(), other]);
    expect(e.join()).toContain('declared by both');
    expect(checkCapabilityReferences([proxmox(), proxmox()]).join()).toContain(
      'duplicate plugin id',
    );
  });
});
