import { BadRequestException } from '@nestjs/common';
import { PERMISSIONS } from '@orvo/plugin-sdk';
import { z } from 'zod';
import { type PluginRecord } from '../db/repositories/types.js';
import { type PluginRuntimeStatus } from './plugin-supervisor.service.js';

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
