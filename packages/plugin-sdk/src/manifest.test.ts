import { readFileSync } from 'node:fs';
import { describe, expect, it } from 'vitest';
import { parseManifest } from './manifest.js';
import { checkCapabilityReferences } from './capabilities.js';
import { manifestJsonSchema } from './json-schema.js';

// eslint-disable-next-line @typescript-eslint/no-explicit-any -- tests mutate fixtures freely to build invalid manifests
const load = (name: string): Record<string, any> =>
  JSON.parse(readFileSync(new URL(`../examples/${name}.manifest.json`, import.meta.url), 'utf8'));

const docker = () => load('docker');
const tailscale = () => load('tailscale');

function errorsOf(input: unknown): string[] {
  const r = parseManifest(input);
  expect(r.ok).toBe(false);
  return r.ok ? [] : r.errors;
}

describe('examples', () => {
  it('parse and apply defaults', () => {
    const d = parseManifest(docker());
    expect(d.ok).toBe(true);
    const t = parseManifest(tailscale());
    expect(t.ok).toBe(true);
    if (d.ok) {
      expect(d.manifest.actions[0]?.destructive).toBe(false);
      expect(d.manifest.actions[0]?.requires).toEqual([]);
    }
  });

  it('resolve against each other', () => {
    const d = parseManifest(docker());
    const t = parseManifest(tailscale());
    if (!d.ok || !t.ok) throw new Error('invalid');
    // proxmox.lxc is not provided by any plugin in this set
    const errs = checkCapabilityReferences([d.manifest, t.manifest]);
    expect(errs).toHaveLength(2);
    expect(errs.every((e) => e.includes('proxmox.lxc'))).toBe(true);
  });
});

describe('manifest validation', () => {
  it('rejects wrong manifestVersion with a clear message', () => {
    for (const v of [0, 2, '1', undefined]) {
      const e = errorsOf({ ...docker(), manifestVersion: v });
      expect(e[0]).toContain('manifestVersion');
      expect(e[0]).toContain('supports manifestVersion 1');
    }
  });

  it('rejects unknown fields', () => {
    expect(errorsOf({ ...docker(), extra: 1 }).join()).toContain('extra');
    const m = docker();
    m.actions[0].shell = 'rm -rf /';
    expect(errorsOf(m).length).toBeGreaterThan(0);
  });

  it('rejects invalid identifiers and versions', () => {
    const e = errorsOf({ ...docker(), id: 'Dock er', version: 'latest' });
    expect(e.some((x) => x.startsWith('id:'))).toBe(true);
    expect(e.some((x) => x.startsWith('version:'))).toBe(true);
  });

  it('rejects empty targets and unknown targets', () => {
    let m = docker();
    m.actions[0].targets = [];
    expect(errorsOf(m).length).toBeGreaterThan(0);
    m = docker();
    m.actions[0].targets = ['proxmox.lxc'];
    expect(errorsOf(m).join()).toContain("unknown resource kind 'proxmox.lxc'");
  });

  it('requires confirm for destructive actions', () => {
    const m = docker();
    delete m.actions[1].confirm;
    expect(errorsOf(m).join()).toContain('confirm');
  });

  it('rejects unknown permissions and capabilities not declared in requires', () => {
    expect(errorsOf({ ...docker(), permissions: ['root'] }).length).toBeGreaterThan(0);
    const m = docker();
    m.actions[0].requires = ['container.exec'];
    expect(errorsOf(m).join()).toContain('not declared in requires');
  });

  it('rejects duplicate ids', () => {
    const m = docker();
    m.actions.push({ ...m.actions[0] });
    m.resources.push({ ...m.resources[0] });
    const e = errorsOf(m).join();
    expect(e).toContain('duplicate action id');
    expect(e).toContain('duplicate resource kind');
  });

  it('rejects provides on foreign resources', () => {
    const m = docker();
    m.provides[0].resources = ['proxmox.lxc'];
    expect(errorsOf(m).join()).toContain('not a resource of this plugin');
  });
});

describe('input schema', () => {
  const withField = (field: unknown) => {
    const m = docker();
    m.actions[0].input = { fields: [field] };
    return m;
  };

  it('accepts all field types', () => {
    const fields = [
      { name: 'a', label: 'A', type: 'string' },
      { name: 'b', label: 'B', type: 'number', min: 1 },
      { name: 'c', label: 'C', type: 'boolean' },
      { name: 'd', label: 'D', type: 'select', options: [{ value: 'x', label: 'X' }] },
      { name: 'e', label: 'E', type: 'credentialRef' },
    ];
    for (const f of fields) expect(parseManifest(withField(f)).ok).toBe(true);
  });

  it('rejects secret fields and unknown types', () => {
    expect(parseManifest(withField({ name: 's', label: 'S', type: 'secret' })).ok).toBe(false);
    expect(parseManifest(withField({ name: 's', label: 'S', type: 'command' })).ok).toBe(false);
  });

  it('rejects duplicate field names and empty select', () => {
    const m = docker();
    const f = { name: 'a', label: 'A', type: 'string' };
    m.actions[0].input = { fields: [f, f] };
    expect(errorsOf(m).join()).toContain('duplicate field name');
    expect(
      parseManifest(withField({ name: 'd', label: 'D', type: 'select', options: [] })).ok,
    ).toBe(false);
  });
});

describe('ui contributions', () => {
  it('rejects unknown view type, icon, and dangling references', () => {
    let m = docker();
    m.ui.views[0].type = 'html';
    expect(parseManifest(m).ok).toBe(false);
    m = docker();
    m.ui.navigation[0].icon = 'http://evil';
    expect(parseManifest(m).ok).toBe(false);
    m = docker();
    m.ui.navigation[0].view = 'nope';
    expect(errorsOf(m).join()).toContain("unknown view 'nope'");
    m = docker();
    m.ui.views[0].rowActions = ['nope'];
    expect(errorsOf(m).join()).toContain("unknown action 'nope'");
    m = docker();
    m.ui.views[1].resource = 'nope.kind';
    expect(errorsOf(m).join()).toContain('unknown resource kind');
    m = tailscale();
    m.ui.views[0].action = 'nope';
    expect(errorsOf(m).join()).toContain("unknown action 'nope'");
  });
});

describe('workloads source and logs view', () => {
  const withLogs = () => {
    const m = docker();
    m.actions.push({ id: 'logs', label: 'Logs', targets: [m.resources[0].kind] });
    m.ui.views.push({
      type: 'logs',
      id: 'container-logs',
      title: 'Logs',
      resource: m.resources[0].kind,
      action: 'logs',
    });
    return m;
  };

  it('accepts category and sourceLabel, rejects unknown category', () => {
    let m = docker();
    m.resources[0].category = 'workload';
    m.resources[0].sourceLabel = 'Docker';
    expect(parseManifest(m).ok).toBe(true);
    m = docker();
    m.resources[0].category = 'cluster';
    expect(parseManifest(m).ok).toBe(false);
  });

  it('rejects sourceLabel without category', () => {
    const m = docker();
    m.resources[0].sourceLabel = 'Docker';
    expect(errorsOf(m).join()).toContain("'sourceLabel' requires 'category'");
  });

  it('accepts a logs view without navigation entry', () => {
    expect(parseManifest(withLogs()).ok).toBe(true);
  });

  it('rejects dangling logs view references and extra fields', () => {
    let m = withLogs();
    m.ui.views.at(-1).resource = 'nope.kind';
    expect(errorsOf(m).join()).toContain('unknown resource kind');
    m = withLogs();
    m.ui.views.at(-1).action = 'nope';
    expect(errorsOf(m).join()).toContain("unknown action 'nope'");
    m = withLogs();
    m.actions.at(-1).targets = [m.resources[1]?.kind ?? 'other.kind'];
    expect(errorsOf(m).join()).toContain('does not target');
    m = withLogs();
    m.ui.views.at(-1).columns = [];
    expect(parseManifest(m).ok).toBe(false);
  });

  it('rejects a navigation entry pointing to a logs view', () => {
    const m = withLogs();
    m.ui.navigation.push({ id: 'logs-nav', label: 'Logs', icon: 'box', view: 'container-logs' });
    expect(errorsOf(m).join()).toContain('cannot be a navigation entry');
  });
});

describe('parseManifest robustness', () => {
  it('never throws on garbage', () => {
    for (const x of [null, undefined, '{}', [], 42, [1], { manifestVersion: 1 }]) {
      expect(parseManifest(x).ok).toBe(false);
    }
  });
});

describe('json schema', () => {
  it('matches the committed schema file', () => {
    const file = JSON.parse(
      readFileSync(new URL('../schema/manifest.v1.schema.json', import.meta.url), 'utf8'),
    );
    expect(manifestJsonSchema()).toEqual(file);
  });
});
