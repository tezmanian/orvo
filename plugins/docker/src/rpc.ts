import { handleInvoke, handleList } from './actions.js';
import {
  CoreRpcError,
  CoreTimeoutError,
  DockerExecutorClient,
  type ExecutorCall,
  PluginError,
} from './executor.js';
import {
  ERROR_CODES,
  MAX_MESSAGE_BYTES,
  PROTOCOL_VERSION,
  handshakeParamsSchema,
  invokeParamsSchema,
  listParamsSchema,
  requestSchema,
  responseSchema,
} from './protocol.js';

/** Manifest version this plugin was written for. */
export const MANIFEST_VERSION = 1;

export interface PluginServerOptions {
  pluginId: string;
  /** Writes one complete line (without newline) to the core. */
  write: (line: string) => void;
  /** Called after `core.shutdown` was answered or the input ended. */
  onExit: () => void;
  executorTimeoutMs?: number;
  maxMessageBytes?: number;
  setTimer?: (fn: () => void, ms: number) => unknown;
  clearTimer?: (handle: unknown) => void;
}

interface Pending {
  resolve: (value: unknown) => void;
  reject: (error: Error) => void;
  timer: unknown;
}

/**
 * Newline-delimited JSON-RPC 2.0 server on stdio. Answers the fixed core
 * methods (including `plugin.resources.list`) and sends `core.executor.invoke` requests while a `plugin.invoke`
 * is in flight. It never logs message content.
 */
export class PluginServer {
  private buffer = Buffer.alloc(0);
  private nextId = 1;
  private done = false;
  private readonly pending = new Map<string, Pending>();
  private readonly client: DockerExecutorClient;
  private readonly max: number;
  private readonly timeoutMs: number;
  private readonly setTimer: (fn: () => void, ms: number) => unknown;
  private readonly clearTimer: (handle: unknown) => void;

  constructor(private readonly options: PluginServerOptions) {
    this.max = options.maxMessageBytes ?? MAX_MESSAGE_BYTES;
    this.timeoutMs = options.executorTimeoutMs ?? 25_000;
    this.setTimer = options.setTimer ?? ((fn, ms) => setTimeout(fn, ms));
    this.clearTimer =
      options.clearTimer ?? ((h) => clearTimeout(h as ReturnType<typeof setTimeout>));
    this.client = new DockerExecutorClient((call) => this.callExecutor(call));
  }

  /** Feeds raw bytes from stdin. */
  receive(chunk: Uint8Array): void {
    if (this.done) return;
    this.buffer = Buffer.concat([this.buffer, chunk]);
    for (;;) {
      const newline = this.buffer.indexOf(0x0a);
      if (newline < 0) break;
      const line = this.buffer.subarray(0, newline);
      this.buffer = this.buffer.subarray(newline + 1);
      if (line.length > this.max) return this.violation();
      this.handleLine(line.toString('utf8'));
      if (this.done) return;
    }
    if (this.buffer.length > this.max) this.violation();
  }

  /** stdin ended: the core is gone. */
  end(): void {
    this.finish();
  }

  private violation(): void {
    this.send({
      jsonrpc: '2.0',
      id: null,
      error: { code: ERROR_CODES.INVALID_REQUEST, message: 'Message too large' },
    });
    this.finish();
  }

  private finish(): void {
    if (this.done) return;
    this.done = true;
    for (const [id, p] of this.pending) {
      this.clearTimer(p.timer);
      p.reject(new CoreRpcError(ERROR_CODES.INTERNAL_ERROR, 'closed'));
      this.pending.delete(id);
    }
    this.options.onExit();
  }

  private send(message: unknown): void {
    this.options.write(JSON.stringify(message));
  }

  private reply(id: string | number, result: unknown): void {
    this.send({ jsonrpc: '2.0', id, result });
  }

  private fail(id: string | number | null, code: number, message: string): void {
    this.send({ jsonrpc: '2.0', id, error: { code, message } });
  }

  private handleLine(text: string): void {
    if (text.trim() === '') return;
    let value: unknown;
    try {
      value = JSON.parse(text);
    } catch {
      return this.fail(null, ERROR_CODES.PARSE_ERROR, 'Parse error');
    }
    const response = responseSchema.safeParse(value);
    if (response.success) return this.handleResponse(response.data);
    const request = requestSchema.safeParse(value);
    if (!request.success) return this.fail(null, ERROR_CODES.INVALID_REQUEST, 'Invalid request');
    void this.handleRequest(request.data.id, request.data.method, request.data.params);
  }

  private handleResponse(message: ReturnType<typeof responseSchema.parse>): void {
    if (message.id === null) return;
    const entry = this.pending.get(String(message.id));
    if (!entry) return;
    this.pending.delete(String(message.id));
    this.clearTimer(entry.timer);
    if ('error' in message)
      entry.reject(new CoreRpcError(message.error.code, message.error.message));
    else entry.resolve(message.result);
  }

  private async handleRequest(id: string | number, method: string, params: unknown): Promise<void> {
    try {
      switch (method) {
        case 'core.handshake': {
          const parsed = handshakeParamsSchema.safeParse(params);
          if (
            !parsed.success ||
            parsed.data.protocolVersion !== PROTOCOL_VERSION ||
            parsed.data.pluginId !== this.options.pluginId
          ) {
            return this.fail(id, ERROR_CODES.INVALID_PARAMS, 'Handshake rejected');
          }
          return this.reply(id, {
            protocolVersion: PROTOCOL_VERSION,
            manifestVersion: MANIFEST_VERSION,
            pluginId: this.options.pluginId,
          });
        }
        case 'core.health':
          return this.reply(id, { status: 'ok' });
        case 'core.shutdown':
          this.reply(id, null);
          return this.finish();
        case 'plugin.invoke': {
          const parsed = invokeParamsSchema.safeParse(params);
          if (!parsed.success) return this.fail(id, ERROR_CODES.INVALID_PARAMS, 'Invalid params');
          return this.reply(id, await handleInvoke(this.client, parsed.data));
        }
        case 'plugin.resources.list': {
          const parsed = listParamsSchema.safeParse(params);
          if (!parsed.success) return this.fail(id, ERROR_CODES.INVALID_PARAMS, 'Invalid params');
          return this.reply(id, await handleList(this.client, parsed.data));
        }
        default:
          return this.fail(id, ERROR_CODES.METHOD_NOT_FOUND, 'Method not found');
      }
    } catch (error) {
      if (error instanceof PluginError) return this.fail(id, error.code, error.message);
      this.fail(id, ERROR_CODES.INTERNAL_ERROR, 'Internal error');
    }
  }

  private callExecutor(call: ExecutorCall): Promise<unknown> {
    if (this.done) return Promise.reject(new CoreRpcError(ERROR_CODES.INTERNAL_ERROR, 'closed'));
    const id = `x${this.nextId++}`;
    return new Promise((resolve, reject) => {
      const timer = this.setTimer(() => {
        this.pending.delete(id);
        reject(new CoreTimeoutError());
      }, this.timeoutMs);
      this.pending.set(id, { resolve, reject, timer });
      this.send({ jsonrpc: '2.0', id, method: 'core.executor.invoke', params: call });
    });
  }
}
