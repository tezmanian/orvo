import { z } from 'zod';
import { pluginManifestBaseSchema } from './manifest.js';

/**
 * JSON Schema (draft 2020-12) of manifest v1 for non-TypeScript plugins.
 * Covers structure only; semantic checks (references, destructive => confirm,
 * duplicate ids) are not expressible and are enforced by the core.
 */
export function manifestJsonSchema(): Record<string, unknown> {
  return z.toJSONSchema(pluginManifestBaseSchema, {
    target: 'draft-2020-12',
    io: 'input',
  }) as Record<string, unknown>;
}
