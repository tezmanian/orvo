import { z } from 'zod';

/**
 * Draft of the plugin manifest (v0). The full contract is specified in
 * docs/decisions/0003-plugin-model.md and will be finalised in its own ticket.
 *
 * A plugin declares:
 * - resources it provides (e.g. `docker.container`, `proxmox.lxc`),
 * - capabilities it offers on those resources (e.g. `container.exec`),
 * - capabilities it requires from other plugins,
 * - actions the UI can show, and on which resource kinds,
 * - permissions it needs from the core.
 */

const identifier = z
  .string()
  .min(1)
  .max(64)
  .regex(/^[a-z][a-z0-9-]*(\.[a-z][a-z0-9-]*)*$/, 'lowercase, dot-separated identifier');

export const pluginActionSchema = z.object({
  id: identifier,
  label: z.string().min(1).max(80),
  /** Resource kinds the action applies to, e.g. `docker.container`. */
  targets: z.array(identifier).min(1),
  /** Destructive actions require an extra confirmation in the UI and the executor. */
  destructive: z.boolean().default(false),
});

export const pluginManifestSchema = z.object({
  manifestVersion: z.literal(0),
  id: identifier,
  name: z.string().min(1).max(80),
  version: z.string().regex(/^\d+\.\d+\.\d+(-[0-9A-Za-z.-]+)?$/, 'semver'),
  description: z.string().max(500).optional(),
  resources: z.array(identifier).default([]),
  provides: z.array(identifier).default([]),
  requires: z.array(identifier).default([]),
  permissions: z.array(identifier).default([]),
  actions: z.array(pluginActionSchema).default([]),
});

export type PluginAction = z.infer<typeof pluginActionSchema>;
export type PluginManifest = z.infer<typeof pluginManifestSchema>;

export type ManifestResult =
  { ok: true; manifest: PluginManifest } | { ok: false; errors: string[] };

/** Validates untrusted manifest input. Never throws. */
export function parseManifest(input: unknown): ManifestResult {
  const result = pluginManifestSchema.safeParse(input);
  if (result.success) {
    return { ok: true, manifest: result.data };
  }
  return {
    ok: false,
    errors: result.error.issues.map(
      (issue) => `${issue.path.join('.') || '(root)'}: ${issue.message}`,
    ),
  };
}
