import { z } from 'zod';

/** Core <-> plugin protocol (ADR 0003). */
export const PROTOCOL_VERSION = 2;
export const MANIFEST_VERSION = 1;
export const PLUGIN_ID = 'unifi';
export const MAX_MESSAGE_BYTES = 64 * 1024;

export const ERROR = {
  PARSE_ERROR: -32700,
  INVALID_REQUEST: -32600,
  METHOD_NOT_FOUND: -32601,
  INVALID_PARAMS: -32602,
  INTERNAL_ERROR: -32603,
} as const;

/** Error a handler throws to answer with a fixed code and message. */
export class RpcError extends Error {
  constructor(
    readonly code: number,
    message: string,
  ) {
    super(message);
  }
}

const id = z.union([z.string().max(100), z.number().int()]);
const request = z
  .object({
    jsonrpc: z.literal('2.0'),
    id: id.optional(),
    method: z.string().min(1).max(100),
    params: z.unknown().optional(),
  })
  .strict();
const response = z
  .object({
    jsonrpc: z.literal('2.0'),
    id: id.nullable(),
    result: z.unknown().optional(),
    error: z
      .object({
        code: z.number().int(),
        message: z.string().max(1000),
        data: z.unknown().optional(),
      })
      .strict()
      .optional(),
  })
  .strict()
  .refine((r) => r.result !== undefined || r.error !== undefined);

const handshakeParams = z.object({
  protocolVersion: z.number().int(),
  manifestVersion: z.number().int(),
  pluginId: z.string(),
});

/** Handles `plugin.invoke`; returns the result or throws `RpcError`. */
export type InvokeHandler = (params: unknown, core: CoreChannel) => Promise<unknown>;

/** Calls the core (plugin -> core request) and waits for the answer. */
export interface CoreChannel {
  request(method: string, params: unknown): Promise<unknown>;
}

export interface RpcOptions {
  write: (line: string) => void;
  onInvoke: InvokeHandler;
  onShutdown?: () => void;
}

/** Minimal line-based JSON-RPC 2.0 peer. No network, files or environment access. */
export class RpcPeer implements CoreChannel {
  private nextId = 1;
  private readonly pending = new Map<
    string | number,
    { resolve: (v: unknown) => void; reject: (e: unknown) => void }
  >();

  constructor(private readonly options: RpcOptions) {}

  request(method: string, params: unknown): Promise<unknown> {
    const requestId = this.nextId++;
    return new Promise((resolve, reject) => {
      this.pending.set(requestId, { resolve, reject });
      this.send({ jsonrpc: '2.0', id: requestId, method, params });
    });
  }

  /** Processes one received line. Never throws. */
  async handleLine(line: string): Promise<void> {
    if (line.trim() === '') return;
    if (Buffer.byteLength(line, 'utf8') > MAX_MESSAGE_BYTES) {
      this.fail(null, ERROR.INVALID_REQUEST, 'Message too large');
      return;
    }
    let json: unknown;
    try {
      json = JSON.parse(line);
    } catch {
      this.fail(null, ERROR.PARSE_ERROR, 'Parse error');
      return;
    }
    const res = response.safeParse(json);
    if (res.success && res.data.id !== null) {
      const waiting = this.pending.get(res.data.id);
      if (!waiting) return;
      this.pending.delete(res.data.id);
      if (res.data.error) {
        waiting.reject(new RpcError(res.data.error.code, res.data.error.message));
      } else {
        waiting.resolve(res.data.result);
      }
      return;
    }
    const req = request.safeParse(json);
    if (!req.success) {
      this.fail(null, ERROR.INVALID_REQUEST, 'Invalid request');
      return;
    }
    const { id: reqId, method, params } = req.data;
    try {
      const result = await this.dispatch(method, params);
      if (reqId !== undefined) this.send({ jsonrpc: '2.0', id: reqId, result });
    } catch (error) {
      if (reqId === undefined) return;
      if (error instanceof RpcError) this.fail(reqId, error.code, error.message);
      else this.fail(reqId, ERROR.INTERNAL_ERROR, 'Internal error');
    }
  }

  private async dispatch(method: string, params: unknown): Promise<unknown> {
    switch (method) {
      case 'core.handshake': {
        const p = handshakeParams.safeParse(params);
        if (!p.success) throw new RpcError(ERROR.INVALID_PARAMS, 'Invalid params');
        if (p.data.protocolVersion !== PROTOCOL_VERSION) {
          throw new RpcError(ERROR.INVALID_PARAMS, 'Unsupported protocol version');
        }
        return {
          protocolVersion: PROTOCOL_VERSION,
          manifestVersion: MANIFEST_VERSION,
          pluginId: PLUGIN_ID,
        };
      }
      case 'core.health':
        return { status: 'ok' };
      case 'core.shutdown':
        this.options.onShutdown?.();
        return {};
      case 'plugin.invoke':
        return await this.options.onInvoke(params, this);
      default:
        throw new RpcError(ERROR.METHOD_NOT_FOUND, 'Method not found');
    }
  }

  private fail(to: string | number | null, code: number, message: string): void {
    this.send({ jsonrpc: '2.0', id: to, error: { code, message } });
  }

  private send(message: unknown): void {
    this.options.write(`${JSON.stringify(message)}\n`);
  }
}
