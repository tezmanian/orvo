import { CURRENT_MANIFEST_VERSION } from '@orvo/plugin-sdk';
import { z } from 'zod';

/** Core <-> plugin protocol version (ADR 0003). Bumped on incompatible changes. */
export const PROTOCOL_VERSION = 1;

/** Upper bound for one JSON-RPC message (one line), in bytes. */
export const MAX_MESSAGE_BYTES = 64 * 1024;

/** Manifest versions the core talks to: the current one and its predecessor (N and N-1). */
export const SUPPORTED_MANIFEST_VERSIONS: readonly number[] = [
  CURRENT_MANIFEST_VERSION,
  CURRENT_MANIFEST_VERSION - 1,
].filter((v) => v >= 1);

/**
 * The complete list of methods the core calls on a plugin. There is no method
 * that runs arbitrary commands or HTTP requests; anything else is answered
 * with `METHOD_NOT_FOUND`. Plugins call no core method in this protocol version.
 */
export const CORE_METHODS = ['core.handshake', 'core.health', 'core.shutdown'] as const;
export type CoreMethod = (typeof CORE_METHODS)[number];

export const ERROR_CODES = {
  PARSE_ERROR: -32700,
  INVALID_REQUEST: -32600,
  METHOD_NOT_FOUND: -32601,
  INVALID_PARAMS: -32602,
  INTERNAL_ERROR: -32603,
} as const;

const idSchema = z.union([z.string().max(100), z.number().int()]);
export type RpcId = z.infer<typeof idSchema>;

export const requestSchema = z
  .object({
    jsonrpc: z.literal('2.0'),
    id: idSchema,
    method: z.string().min(1).max(100),
    params: z.unknown().optional(),
  })
  .strict();

export const notificationSchema = z
  .object({
    jsonrpc: z.literal('2.0'),
    method: z.string().min(1).max(100),
    params: z.unknown().optional(),
  })
  .strict();

export const successResponseSchema = z
  .object({ jsonrpc: z.literal('2.0'), id: idSchema, result: z.unknown() })
  .strict();

export const errorResponseSchema = z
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
  .strict();

export type RpcRequest = z.infer<typeof requestSchema>;
export type RpcNotification = z.infer<typeof notificationSchema>;
export type RpcSuccess = z.infer<typeof successResponseSchema>;
export type RpcErrorResponse = z.infer<typeof errorResponseSchema>;

/** Any message a plugin may send. A response has `result` or `error`, a request has `method`. */
export type RpcMessage = RpcRequest | RpcNotification | RpcSuccess | RpcErrorResponse;

/** Validates one decoded JSON value; returns undefined if it is no valid JSON-RPC 2.0 message. */
export function parseMessage(value: unknown): RpcMessage | undefined {
  for (const schema of [
    successResponseSchema,
    errorResponseSchema,
    requestSchema,
    notificationSchema,
  ]) {
    const result = schema.safeParse(value);
    if (result.success) return result.data;
  }
  return undefined;
}

export function isCoreMethod(method: string): method is CoreMethod {
  return (CORE_METHODS as readonly string[]).includes(method);
}

/** `core.handshake` params the core sends. */
export const handshakeParamsSchema = z.object({
  protocolVersion: z.number().int(),
  manifestVersion: z.number().int(),
  pluginId: z.string(),
});

/** `core.handshake` result the plugin must answer with. */
export const handshakeResultSchema = z
  .object({
    protocolVersion: z.number().int(),
    manifestVersion: z.number().int(),
    pluginId: z.string().min(1).max(100),
  })
  .strict();
export type HandshakeResult = z.infer<typeof handshakeResultSchema>;

/** `core.health` result. */
export const healthResultSchema = z.object({ status: z.literal('ok') }).strict();
