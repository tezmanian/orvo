import { BadRequestException } from '@nestjs/common';
import { type InputSchema, PERMISSIONS } from '@orvo/plugin-sdk';
import { z } from 'zod';
import { type PluginRecord } from '../db/repositories/types.js';
import { type PluginRuntimeStatus } from './plugin-supervisor.service.js';
import { type ResourceFilter, resourceFilterSchema, resourceIdSchema } from './rpc/protocol.js';

/** Plugin ids are directory names below the plugin base directory. */
export const pluginIdSchema = z.string().regex(/^[a-z0-9][a-z0-9._-]{0,63}$/i, 'invalid id');

/** `POST /api/plugins/:id/approve`: the permissions the admin saw and agrees to. */
export const approveSchema = z
  .object({ permissions: z.array(z.enum(PERMISSIONS)).max(PERMISSIONS.length) })
  .strict();

export const emptyBodySchema = z.object({}).strict();

/** Validates untrusted input; the error lists field paths and rule codes only. */
export function parseInput<T extends z.ZodType>(schema: T, input: unknown): z.infer<T> {
  const result = schema.safeParse(input ?? {});
  if (!result.success) {
    throw new BadRequestException({
      statusCode: 400,
      code: 'invalid_request',
      message: 'Invalid request',
      issues: result.error.issues.map((i) => ({ path: i.path.join('.'), rule: i.code })),
    });
  }
  return result.data;
}

export interface PluginView {
  id: string;
  pluginId: string | null;
  name: string | null;
  version: string | null;
  state: string;
  requestedPermissions: string[];
  approvedPermissions: string[] | null;
  errors: string[];
  /** Relative to the plugin base directory. */
  path: string;
  missing: boolean;
  note: string | null;
  discoveredAt: string;
  updatedAt: string;
  /** Process status from the supervisor (in memory, reset by a core restart). */
  runtime: PluginRuntimeStatus;
}

export interface PluginDetailView extends PluginView {
  manifest: Record<string, unknown> | null;
}

export function toView(record: PluginRecord, runtime: PluginRuntimeStatus): PluginView {
  return {
    id: record.id,
    pluginId: record.pluginId,
    name: record.name,
    version: record.version,
    state: record.state,
    requestedPermissions: record.requestedPermissions,
    approvedPermissions: record.approvedPermissions,
    errors: record.errors,
    path: record.path,
    missing: record.missing,
    note: record.note,
    discoveredAt: record.discoveredAt.toISOString(),
    updatedAt: record.updatedAt.toISOString(),
    runtime,
  };
}

export function toDetailView(record: PluginRecord, runtime: PluginRuntimeStatus): PluginDetailView {
  return { ...toView(record, runtime), manifest: record.manifest };
}

/** `:kind` path parameter: a resource kind identifier such as `docker.container`. */
export const resourceKindSchema = z
  .string()
  .min(1)
  .max(64)
  .regex(/^[a-z][a-z0-9-]*(\.[a-z][a-z0-9-]*)*$/, 'invalid resource kind');

/** `:id` path parameter: opaque resource id (for Docker `<host>:<container>`). */
export const resourceIdParamSchema = resourceIdSchema;

/** `:action` path parameter: an action id from a manifest. */
export const actionIdSchema = resourceKindSchema;

/**
 * `POST /api/resources/:kind/:id/actions/:action`. `input` is validated again
 * against the action's own input schema by the service.
 */
export const invokeBodySchema = z
  .object({ confirm: z.boolean().optional(), input: z.record(z.string(), z.unknown()).optional() })
  .strict();
export type InvokeBody = z.infer<typeof invokeBodySchema>;

export interface NavigationView {
  id: string;
  label: string;
  icon: string;
  view: string;
}

/** What `GET /api/plugin-registry/plugins` shows: no paths, no error details. */
export interface PluginRegistryView {
  id: string;
  name: string;
  version: string;
  runtime: PluginRuntimeStatus['status'];
  navigation: NavigationView[];
}

export interface ActionView {
  id: string;
  pluginId: string;
  label: string;
  description: string | null;
  destructive: boolean;
  confirm: string | null;
  input: InputSchema | null;
}

/**
 * `GET /api/resources/:kind` query: the same closed filter the core sends to
 * the plugin (`host`, `all`); unknown keys are rejected.
 */
export const resourceListQuerySchema = z
  .object({
    host: resourceFilterSchema.shape.host,
    all: z
      .enum(['true', 'false', '1', '0'])
      .optional()
      .transform((value) => (value === undefined ? undefined : value === 'true' || value === '1')),
  })
  .strict()
  .transform((q): ResourceFilter => {
    const filter: ResourceFilter = {};
    if (q.host !== undefined) filter.host = q.host;
    if (q.all !== undefined) filter.all = q.all;
    return filter;
  });
