import type { PluginManifest } from './manifest.js';

/**
 * Cross-plugin checks for the core: resolves `requires` against `provides`
 * of the other installed plugins. Returns human-readable errors (empty = ok).
 */
export function checkCapabilityReferences(manifests: PluginManifest[]): string[] {
  const errors: string[] = [];

  const ids = new Set<string>();
  for (const m of manifests) {
    if (ids.has(m.id)) errors.push(`duplicate plugin id '${m.id}'`);
    ids.add(m.id);
  }

  const owner = new Map<string, string>();
  for (const m of manifests) {
    for (const r of m.resources) {
      const other = owner.get(r.kind);
      if (other !== undefined && other !== m.id)
        errors.push(`resource kind '${r.kind}' is declared by both '${other}' and '${m.id}'`);
      else owner.set(r.kind, m.id);
    }
  }

  for (const m of manifests) {
    for (const req of m.requires) {
      for (const kind of req.on) {
        const resolved = manifests.some(
          (p) =>
            p.id !== m.id &&
            p.provides.some(
              (pr) => pr.capability === req.capability && pr.resources.includes(kind),
            ),
        );
        if (!resolved)
          errors.push(
            `${m.id}: capability '${req.capability}' on '${kind}' is not provided by any other plugin`,
          );
      }
    }
  }
  return errors;
}
