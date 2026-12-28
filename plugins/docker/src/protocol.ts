import { z } from 'zod';

/**
 * Local mirror of the core <-> plugin protocol (apps/api/src/plugins/rpc/protocol.ts).
 * A plugin must not import from apps/api, so the constants are copied here;
 * protocol.test.ts compares them with the core to catch drift.
 */
export const PROTOCOL_VERSION = 3;
export const MAX_MESSAGE_BYTES = 64 * 1024;

export const ERROR_CODES = {
  PARSE_ERROR: -32700,
  INVALID_REQUEST: -32600,
  METHOD_NOT_FOUND: -32601,
  INVALID_PARAMS: -32602,
  INTERNAL_ERROR: -32603,
} as const;

/** Application error codes of `core.executor.invoke` (broker) and of this plugin. */
export const APP_ERROR = {
  permission_denied: -32001,
  rate_limited: -32002,
  invoke_expired: -32003,
  executor_error: -32010,
  upstream_timeout: -32020,
  invalid_upstream_response: -32021,
} as const;

const idSchema = z.union([z.string().max(100), z.number().int()]);

export const requestSchema = z
  .object({
    jsonrpc: z.literal('2.0'),
    id: idSchema,
    method: z.string().min(1).max(100),
    params: z.unknown().optional(),
  })
  .strict();

export const responseSchema = z.union([
  z.object({ jsonrpc: z.literal('2.0'), id: idSchema, result: z.unknown() }).strict(),
  z
    .object({
      jsonrpc: z.literal('2.0'),
      id: idSchema.nullable(),
      error: z
        .object({
          code: z.number().int(),
          message: z.string().max(1000),
          data: z.unknown().optional(),
        })
        .strict(),
    })
    .strict(),
]);

export const handshakeParamsSchema = z.object({
  protocolVersion: z.number().int(),
  manifestVersion: z.number().int(),
  pluginId: z.string(),
});

const invokeIdSchema = z
  .string()
  .min(1)
  .max(64)
  .regex(/^[A-Za-z0-9-]+$/);
const identifierPattern = /^[a-z][a-z0-9-]*(\.[a-z][a-z0-9-]*)*$/;

export const invokeParamsSchema = z
  .object({
    invokeId: invokeIdSchema,
    action: z.string().min(1).max(64).regex(identifierPattern),
    resourceKind: z.string().min(1).max(64).regex(identifierPattern),
    resourceId: z
      .string()
      .min(1)
      .max(100)
      .regex(/^[A-Za-z0-9][A-Za-z0-9._:-]*$/),
    input: z.record(z.string().max(64), z.unknown()),
  })
  .strict();
export type InvokeParams = z.infer<typeof invokeParamsSchema>;

/** `plugin.resources.list` params (protocol 3); `filter` is a closed set of keys. */
export const listParamsSchema = z
  .object({
    invokeId: invokeIdSchema,
    kind: z.string().min(1).max(64).regex(identifierPattern),
    filter: z
      .object({
        host: z
          .string()
          .regex(/^[A-Za-z0-9][A-Za-z0-9_.-]{0,63}$/)
          .optional(),
        all: z.boolean().optional(),
      })
      .strict()
      .optional(),
  })
  .strict();
export type ListParams = z.infer<typeof listParamsSchema>;
