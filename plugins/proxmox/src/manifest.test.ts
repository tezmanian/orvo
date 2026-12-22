import { readFileSync } from 'node:fs';
import { checkCapabilityReferences, parseManifest } from '@orvo/plugin-sdk';
import { describe, expect, it } from 'vitest';

const raw = readFileSync(new URL('../manifest.json', import.meta.url), 'utf8');
const dockerRaw = readFileSync(new URL('../../docker/manifest.json', import.meta.url), 'utf8');

function parse(text: string) {
  const result = parseManifest(JSON.parse(text));
  if (!result.ok) throw new Error(JSON.stringify(result.errors));
  return result.manifest;
}
const load = () => parse(raw);

describe('proxmox manifest', () => {
  it('passes parseManifest', () => {
    expect(load().id).toBe('proxmox');
  });

  it('declares guests as workload and nodes as host with the Proxmox source label', () => {
    expect(load().resources.map((r) => [r.kind, r.category, r.sourceLabel])).toEqual([
      ['proxmox.node', 'host', 'Proxmox'],
      ['proxmox.guest', 'workload', 'Proxmox'],
    ]);
  });

  it('marks shutdown, reboot and stop destructive with a confirm text, start not', () => {
    const actions = Object.fromEntries(load().actions.map((a) => [a.id, a]));
    expect(actions['start']?.destructive).toBe(false);
    for (const id of ['shutdown', 'reboot', 'stop']) {
      expect(actions[id]?.destructive).toBe(true);
      expect(actions[id]?.confirm).toBeTruthy();
    }
  });

  it('wires views to existing resources and row actions', () => {
    const m = load();
    const ids = new Set(m.actions.map((a) => a.id));
    const kinds = new Set(m.resources.map((r) => r.kind));
    expect(m.ui.views.map((v) => v.id)).toEqual(['node-list', 'guest-list', 'guest-detail']);
    for (const v of m.ui.views) {
      if (v.type === 'table' || v.type === 'detail') expect(kinds.has(v.resource)).toBe(true);
      if (v.type === 'table') for (const a of v.rowActions) expect(ids.has(a)).toBe(true);
    }
  });

  it('shows the web UI link as a plain field', () => {
    const detail = load().ui.views.find((v) => v.id === 'guest-detail');
    const fields = detail?.type === 'detail' ? detail.sections.flatMap((s) => s.fields) : [];
    expect(fields.map((f) => f.field)).toContain('webUrl');
  });

  it('has no navigation, no credentials and no executor-side capabilities', () => {
    const m = load();
    expect(m.ui.navigation).toEqual([]);
    expect(m.permissions).toEqual(['resources.read', 'resources.write', 'executor.invoke']);
    expect(raw).not.toMatch(/credential|token|secret|password/i);
    // Documented limits: see docs/proxmox-token-privileges.md.
    expect(m.provides).toEqual([]);
    expect(m.requires).toEqual([]);
  });
});

describe('capabilities with the proxmox plugin installed', () => {
  const needsExec = parse(
    JSON.stringify({
      manifestVersion: 1,
      id: 'joiner',
      name: 'Joiner',
      version: '0.1.0',
      requires: [
        { capability: 'container.exec', on: ['proxmox.guest'] },
        { capability: 'container.device.attach', on: ['proxmox.guest'] },
      ],
      permissions: ['resources.read'],
      actions: [
        {
          id: 'join',
          label: 'Join',
          targets: ['proxmox.guest'],
          requires: ['container.exec', 'container.device.attach'],
        },
      ],
    }),
  );

  it('reports every capability of a foreign action that proxmox does not provide', () => {
    const errors = checkCapabilityReferences([load(), parse(dockerRaw), needsExec]);
    expect(errors).toHaveLength(2);
    expect(errors.join('\n')).toContain("'container.exec' on 'proxmox.guest'");
    expect(errors.join('\n')).toContain("'container.device.attach' on 'proxmox.guest'");
  });

  it('keeps docker and proxmox consistent next to each other', () => {
    expect(checkCapabilityReferences([load(), parse(dockerRaw)])).toEqual([]);
  });
});
