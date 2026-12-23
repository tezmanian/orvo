import { z } from 'zod';
import { identifier, label } from './identifier.js';
import { inputSchema } from './input-schema.js';
import { uiSchema } from './ui.js';

/**
 * Plugin manifest v1. Contract and protocol: docs/decisions/0003-plugin-model.md.
 * Versioning policy: README.md.
 */

export const CURRENT_MANIFEST_VERSION = 1;

/** Fixed permission vocabulary; the admin approves these on install. */
export const PERMISSIONS = [
  'resources.read',
  'resources.write',
  'executor.invoke',
  'credentials.reference',
  'network.manage',
] as const;

/** Resource types matching the fixed sidebar sections. */
export const RESOURCE_CATEGORIES = ['workload', 'host', 'network'] as const;

export const resourceSchema = z
  .object({
    kind: identifier,
    label,
    description: z.string().max(300).optional(),
    /** Places the resource in a core section, e.g. `workload` for Workloads. */
    category: z.enum(RESOURCE_CATEGORIES).optional(),
    /** Label of the source filter entry for this plugin's resources; requires `category`. */
    sourceLabel: label.optional(),
  })
  .strict();

export const providesSchema = z
  .object({ capability: identifier, resources: z.array(identifier).min(1) })
  .strict();

export const requiresSchema = z
  .object({ capability: identifier, on: z.array(identifier).min(1) })
  .strict();

export const pluginActionSchema = z
  .object({
    id: identifier,
    label,
    description: z.string().max(300).optional(),
    /** Resource kinds the action applies to, e.g. `docker.container`. */
    targets: z.array(identifier).min(1),
    /** Destructive actions require explicit confirmation in the UI and the executor. */
    destructive: z.boolean().default(false),
    /** Confirmation text shown to the user; mandatory for destructive actions. */
    confirm: z.string().min(1).max(300).optional(),
    /** Capabilities (declared in the manifest `requires`) the action needs. */
    requires: z.array(identifier).default([]),
    input: inputSchema.optional(),
  })
  .strict();

const manifestObject = z
  .object({
    manifestVersion: z.literal(CURRENT_MANIFEST_VERSION),
    id: identifier,
    name: label,
    version: z.string().regex(/^\d+\.\d+\.\d+(-[0-9A-Za-z.-]+)?$/, 'semver'),
    description: z.string().max(500).optional(),
    resources: z.array(resourceSchema).default([]),
    provides: z.array(providesSchema).default([]),
    requires: z.array(requiresSchema).default([]),
    permissions: z.array(z.enum(PERMISSIONS)).default([]),
    actions: z.array(pluginActionSchema).default([]),
    ui: uiSchema.default({ navigation: [], views: [] }),
  })
  .strict();

/** Structural schema (what the JSON Schema export describes). */
export const pluginManifestBaseSchema = manifestObject;

function duplicates(values: string[]): string[] {
  return values.filter((v, i) => values.indexOf(v) !== i);
}

export const pluginManifestSchema = manifestObject.superRefine((m, ctx) => {
  const add = (path: (string | number)[], message: string) =>
    ctx.addIssue({ code: 'custom', path, message });

  const own = new Set(m.resources.map((r) => r.kind));
  const foreign = new Set(m.requires.flatMap((r) => r.on));
  const known = new Set([...own, ...foreign]);
  const requiredCaps = new Set(m.requires.map((r) => r.capability));

  m.resources.forEach((r, i) => {
    if (r.sourceLabel !== undefined && r.category === undefined)
      add(['resources', i, 'sourceLabel'], "'sourceLabel' requires 'category'");
  });
  for (const d of duplicates(m.resources.map((r) => r.kind)))
    add(['resources'], `duplicate resource kind '${d}'`);
  for (const d of duplicates(m.actions.map((a) => a.id)))
    add(['actions'], `duplicate action id '${d}'`);
  for (const d of duplicates(m.provides.map((p) => p.capability)))
    add(['provides'], `duplicate provided capability '${d}'`);
  for (const d of duplicates(m.permissions)) add(['permissions'], `duplicate permission '${d}'`);

  m.provides.forEach((p, i) =>
    p.resources.forEach((r, j) => {
      if (!own.has(r))
        add(['provides', i, 'resources', j], `'${r}' is not a resource of this plugin`);
    }),
  );

  m.actions.forEach((a, i) => {
    if (a.destructive && !a.confirm)
      add(['actions', i, 'confirm'], 'destructive actions require a confirm text');
    a.targets.forEach((t, j) => {
      if (!known.has(t))
        add(
          ['actions', i, 'targets', j],
          `unknown resource kind '${t}' (not in resources or requires)`,
        );
    });
    a.requires.forEach((c, j) => {
      if (!requiredCaps.has(c))
        add(['actions', i, 'requires', j], `capability '${c}' is not declared in requires`);
    });
    for (const d of duplicates((a.input?.fields ?? []).map((f) => f.name)))
      add(['actions', i, 'input'], `duplicate field name '${d}'`);
  });

  const viewIds = m.ui.views.map((v) => v.id);
  for (const d of duplicates(viewIds)) add(['ui', 'views'], `duplicate view id '${d}'`);
  for (const d of duplicates(m.ui.navigation.map((n) => n.id)))
    add(['ui', 'navigation'], `duplicate navigation id '${d}'`);

  const actionIds = new Set(m.actions.map((a) => a.id));
  m.ui.views.forEach((v, i) => {
    if (v.type === 'form') {
      if (!actionIds.has(v.action))
        add(['ui', 'views', i, 'action'], `unknown action '${v.action}'`);
      return;
    }
    if (!known.has(v.resource))
      add(['ui', 'views', i, 'resource'], `unknown resource kind '${v.resource}'`);
    if (v.type === 'logs') {
      const action = m.actions.find((a) => a.id === v.action);
      if (!action) add(['ui', 'views', i, 'action'], `unknown action '${v.action}'`);
      else if (!action.targets.includes(v.resource))
        add(
          ['ui', 'views', i, 'action'],
          `action '${v.action}' does not target resource kind '${v.resource}'`,
        );
      return;
    }
    if (v.type === 'table')
      v.rowActions.forEach((a, j) => {
        if (!actionIds.has(a)) add(['ui', 'views', i, 'rowActions', j], `unknown action '${a}'`);
      });
  });
  const viewSet = new Set(viewIds);
  const logViews = new Set(m.ui.views.filter((v) => v.type === 'logs').map((v) => v.id));
  m.ui.navigation.forEach((n, i) => {
    if (!viewSet.has(n.view)) add(['ui', 'navigation', i, 'view'], `unknown view '${n.view}'`);
    else if (logViews.has(n.view))
      add(['ui', 'navigation', i, 'view'], `logs view '${n.view}' cannot be a navigation entry`);
  });
});

export type PluginAction = z.infer<typeof pluginActionSchema>;
export type PluginManifest = z.infer<typeof pluginManifestSchema>;

export type ManifestResult =
  { ok: true; manifest: PluginManifest; warnings: string[] } | { ok: false; errors: string[] };

/** Validates untrusted manifest input. Never throws. */
export function parseManifest(input: unknown): ManifestResult {
  if (typeof input === 'object' && input !== null && !Array.isArray(input)) {
    const v = (input as Record<string, unknown>)['manifestVersion'];
    if (v !== CURRENT_MANIFEST_VERSION) {
      return {
        ok: false,
        errors: [
          `manifestVersion: unsupported value ${JSON.stringify(v)}; this core supports manifestVersion ${CURRENT_MANIFEST_VERSION}`,
        ],
      };
    }
  }
  const result = pluginManifestSchema.safeParse(input);
  if (result.success) {
    // No deprecated fields exist yet; see README for the deprecation policy.
    return { ok: true, manifest: result.data, warnings: [] };
  }
  return {
    ok: false,
    errors: result.error.issues.map(
      (issue) => `${issue.path.join('.') || '(root)'}: ${issue.message}`,
    ),
  };
}
