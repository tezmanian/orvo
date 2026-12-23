import { readFileSync } from 'node:fs';
import { parseManifest } from '@orvo/plugin-sdk';
import { describe, expect, it } from 'vitest';

const raw = readFileSync(new URL('../manifest.json', import.meta.url), 'utf8');

function load() {
  const result = parseManifest(JSON.parse(raw));
  if (!result.ok) throw new Error(result.errors.join('; '));
  return result.manifest;
}

describe('manifest.json', () => {
  it('passes parseManifest', () => {
    expect(load().id).toBe('unifi');
  });

  it('requests exactly the three permissions', () => {
    expect([...load().permissions].sort()).toEqual([
      'executor.invoke',
      'resources.read',
      'resources.write',
    ]);
  });

  it('restart is destructive with a confirm text and targets devices only', () => {
    const actions = load().actions;
    expect(actions).toHaveLength(1);
    expect(actions[0]).toMatchObject({
      id: 'restart',
      destructive: true,
      targets: ['unifi.device'],
    });
    expect(actions[0]?.confirm).toBeTruthy();
  });

  it('has no navigation and puts resources into the network category', () => {
    const m = load();
    expect(m.ui.navigation).toEqual([]);
    for (const r of m.resources)
      expect(r).toMatchObject({ category: 'network', sourceLabel: 'UniFi' });
  });

  it('views reference known resources and actions only', () => {
    const m = load();
    const kinds = new Set(m.resources.map((r) => r.kind));
    const actions = new Set(m.actions.map((a) => a.id));
    expect(m.ui.views).toHaveLength(3);
    for (const v of m.ui.views) {
      expect(v.type).toBe('table');
      if (v.type !== 'table') continue;
      expect(kinds.has(v.resource)).toBe(true);
      for (const a of v.rowActions) expect(actions.has(a)).toBe(true);
    }
  });

  it('contains no URL strings', () => {
    expect(raw).not.toMatch(/https?:|\/\/|javascript:/i);
  });
});
