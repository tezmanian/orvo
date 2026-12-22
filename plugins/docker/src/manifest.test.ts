import { readFileSync } from 'node:fs';
import { checkCapabilityReferences, parseManifest } from '@orvo/plugin-sdk';
import { describe, expect, it } from 'vitest';

const raw = readFileSync(new URL('../manifest.json', import.meta.url), 'utf8');

function load() {
  const result = parseManifest(JSON.parse(raw));
  if (!result.ok) throw new Error(JSON.stringify(result.errors));
  return result.manifest;
}

describe('docker manifest', () => {
  it('passes parseManifest', () => {
    expect(load().id).toBe('docker');
  });

  it('declares both resources in their sections with the Docker source label', () => {
    const resources = load().resources;
    expect(resources.map((r) => [r.kind, r.category, r.sourceLabel])).toEqual([
      ['docker.host', 'host', 'Docker'],
      ['docker.container', 'workload', 'Docker'],
    ]);
  });

  it('passes the capability registry checks', () => {
    const m = load();
    expect(checkCapabilityReferences([m])).toEqual([]);
  });

  it('provides logs, sidecar and exec as pure capabilities', () => {
    const m = load();
    expect(m.provides.map((p) => p.capability).sort()).toEqual([
      'container.exec',
      'container.logs',
      'container.sidecar',
    ]);
    const actionIds = m.actions.map((a) => a.id);
    expect(actionIds).toEqual(['start', 'stop', 'restart']);
  });

  it('marks stop and restart destructive with a confirm text, start not', () => {
    const actions = Object.fromEntries(load().actions.map((a) => [a.id, a]));
    expect(actions['start']?.destructive).toBe(false);
    for (const id of ['stop', 'restart']) {
      expect(actions[id]?.destructive).toBe(true);
      expect(actions[id]?.confirm).toBeTruthy();
    }
  });

  it('has no navigation entries, no credentials and no credential permission', () => {
    const m = load();
    expect(m.ui.navigation).toEqual([]);
    expect(m.permissions).toEqual(['resources.read', 'resources.write', 'executor.invoke']);
    expect(raw).not.toMatch(/credential|token|secret|password/i);
  });
});
