import { type PluginManifest } from '@orvo/plugin-sdk';
import { type Scheduler, type TimerHandle } from '../scheduler.js';
import {
  ERROR_CODES,
  type HandshakeResult,
  MAX_MESSAGE_BYTES,
  PROTOCOL_VERSION,
  type RpcId,
  SUPPORTED_MANIFEST_VERSIONS,
  handshakeResultSchema,
  isPluginMethod,
  parseMessage,
} from './protocol.js';

/**
 * Minimal duplex channel the transport talks over: newline-delimited JSON.
 * Backed by a child's stdio in production and an in-memory fake in tests.
 * Implementations must never throw from `send`/`close`.
 */
export interface RpcChannel {
  send(line: string): void;
  onData(handler: (chunk: Uint8Array) => void): void;
  /** Called once when the channel ends or fails. */
  onClose(handler: () => void): void;
  close(): void;
}

export type RpcFailureKind =
  | 'message_too_large'
  | 'invalid_json'
  | 'invalid_message'
  | 'timeout'
  | 'closed'
  | 'remote_error'
  | 'handshake_failed';

/** Error with a machine-readable kind; messages never contain plugin-supplied text. */
export class RpcError extends Error {
  constructor(
    readonly kind: RpcFailureKind,
    message: string = kind,
    readonly code?: number,
  ) {
    super(message);
    this.name = 'RpcError';
  }
}

/**
 * Thrown by a request handler to answer a plugin request with a fixed JSON-RPC
 * error. Any other exception becomes `INTERNAL_ERROR`; texts are fixed and
 * never contain internals.
 */
export class RpcHandlerError extends Error {
  constructor(
    readonly code: number,
    message = 'Error',
  ) {
    super(message);
    this.name = 'RpcHandlerError';
  }
}

/** Handles a request of the plugin (see `PLUGIN_METHODS`); params are unvalidated. */
export type RpcRequestHandler = (method: string, params: unknown) => Promise<unknown>;

export interface TransportOptions {
  maxMessageBytes?: number;
  requestTimeoutMs: number;
}

interface Pending {
  resolve: (value: unknown) => void;
  reject: (error: Error) => void;
  timer: TimerHandle;
}

/**
 * JSON-RPC 2.0 over a line-delimited channel. The size limit is enforced while
 * buffering (a message without newline is cut off at the limit), every message
 * is validated against the schemas in protocol.ts and any violation closes the
 * connection. A plugin can only call the methods in `PLUGIN_METHODS`, and only
 * if a handler is set; everything else is answered with "method not found".
 */
export class RpcTransport {
  private readonly max: number;
  private buffer: Buffer = Buffer.alloc(0);
  private nextId = 1;
  private closed = false;
  private requestHandler: RpcRequestHandler | undefined;
  private readonly pending = new Map<RpcId, Pending>();
  private readonly closeHandlers: ((reason: RpcError | undefined) => void)[] = [];

  constructor(
    private readonly channel: RpcChannel,
    private readonly scheduler: Scheduler,
    private readonly options: TransportOptions,
  ) {
    this.max = options.maxMessageBytes ?? MAX_MESSAGE_BYTES;
    channel.onData((chunk) => this.receive(chunk));
    channel.onClose(() => this.shutdown(new RpcError('closed')));
  }

  get isClosed(): boolean {
    return this.closed;
  }

  /** Sets the handler for requests from the plugin; without one they get "method not found". */
  setRequestHandler(handler: RpcRequestHandler | undefined): void {
    this.requestHandler = handler;
  }

  /** Called once when the connection ends; the reason is set for protocol violations. */
  onClose(handler: (reason: RpcError | undefined) => void): void {
    if (this.closed) handler(undefined);
    else this.closeHandlers.push(handler);
  }

  request(
    method: string,
    params?: unknown,
    timeoutMs = this.options.requestTimeoutMs,
  ): Promise<unknown> {
    if (this.closed) return Promise.reject(new RpcError('closed'));
    const id = this.nextId++;
    return new Promise<unknown>((resolve, reject) => {
      const timer = this.scheduler.setTimeout(() => {
        this.pending.delete(id);
        reject(new RpcError('timeout'));
      }, timeoutMs);
      this.pending.set(id, { resolve, reject, timer });
      try {
        this.write({ jsonrpc: '2.0', id, method, ...(params === undefined ? {} : { params }) });
      } catch (error) {
        this.scheduler.clearTimeout(timer);
        this.pending.delete(id);
        reject(error as Error);
      }
    });
  }

  notify(method: string, params?: unknown): void {
    if (this.closed) return;
    this.write({ jsonrpc: '2.0', method, ...(params === undefined ? {} : { params }) });
  }

  /** Closes the channel and fails all open requests. */
  close(): void {
    this.shutdown(new RpcError('closed'), true);
  }

  private write(message: Record<string, unknown>): void {
    const line = JSON.stringify(message);
    if (Buffer.byteLength(line) > this.max) {
      throw new RpcError('message_too_large');
    }
    this.channel.send(line + '\n');
  }

  private receive(chunk: Uint8Array): void {
    if (this.closed) return;
    this.buffer = Buffer.concat([this.buffer, chunk]);
    for (;;) {
      const newline = this.buffer.indexOf(0x0a);
      if (newline < 0) {
        if (this.buffer.length > this.max) this.violation(new RpcError('message_too_large'));
        return;
      }
      if (newline > this.max) return this.violation(new RpcError('message_too_large'));
      const line = this.buffer.subarray(0, newline).toString('utf8').trim();
      this.buffer = this.buffer.subarray(newline + 1);
      if (line === '') continue;
      this.handleLine(line);
      if (this.closed) return;
    }
  }

  private handleLine(line: string): void {
    let json: unknown;
    try {
      json = JSON.parse(line);
    } catch {
      return this.violation(new RpcError('invalid_json'));
    }
    const message = parseMessage(json);
    if (!message) return this.violation(new RpcError('invalid_message'));

    if ('method' in message) {
      // Notifications from the plugin are ignored.
      if ('id' in message) this.handlePluginRequest(message.id, message.method, message.params);
      return;
    }
    if (message.id === null) return; // error without a request, nothing to match
    const pending = this.pending.get(message.id);
    if (!pending) return; // late answer to a timed-out request
    this.pending.delete(message.id);
    this.scheduler.clearTimeout(pending.timer);
    if ('error' in message) {
      pending.reject(new RpcError('remote_error', 'remote_error', message.error.code));
    } else {
      pending.resolve(message.result);
    }
  }

  private handlePluginRequest(id: RpcId, method: string, params: unknown): void {
    const handler = this.requestHandler;
    if (!handler || !isPluginMethod(method)) {
      this.respondError(id, ERROR_CODES.METHOD_NOT_FOUND, 'Method not found');
      return;
    }
    handler(method, params).then(
      (result) => this.respond(id, { jsonrpc: '2.0', id, result: result ?? {} }),
      (error: unknown) => {
        if (error instanceof RpcHandlerError) {
          this.respondError(id, error.code, error.message);
        } else {
          this.respondError(id, ERROR_CODES.INTERNAL_ERROR, 'Internal error');
        }
      },
    );
  }

  private respond(id: RpcId, message: Record<string, unknown>): void {
    if (this.closed) return;
    try {
      this.write(message);
    } catch {
      this.respondError(id, ERROR_CODES.INTERNAL_ERROR, 'Internal error');
    }
  }

  private respondError(id: RpcId, code: number, message: string): void {
    try {
      this.write({ jsonrpc: '2.0', id, error: { code, message } });
    } catch {
      // The channel is already unusable; nothing else to do.
    }
  }

  private violation(error: RpcError): void {
    this.shutdown(error, true);
  }

  private shutdown(reason: RpcError, closeChannel = false): void {
    if (this.closed) return;
    this.closed = true;
    this.buffer = Buffer.alloc(0);
    if (closeChannel) this.channel.close();
    for (const pending of this.pending.values()) {
      this.scheduler.clearTimeout(pending.timer);
      pending.reject(reason);
    }
    this.pending.clear();
    const handlers = this.closeHandlers.splice(0);
    for (const handler of handlers) {
      try {
        handler(reason.kind === 'closed' ? undefined : reason);
      } catch {
        // A handler must not break the others.
      }
    }
  }
}

/**
 * Version handshake, always the first exchange. The plugin has to repeat the
 * protocol version, the manifest version and its plugin id; anything that is
 * not supported or does not match the validated manifest fails the start.
 */
export async function performHandshake(
  transport: RpcTransport,
  manifest: Pick<PluginManifest, 'id' | 'manifestVersion'>,
  timeoutMs?: number,
): Promise<HandshakeResult> {
  if (!SUPPORTED_MANIFEST_VERSIONS.includes(manifest.manifestVersion)) {
    throw new RpcError('handshake_failed', 'unsupported manifestVersion');
  }
  const raw = await transport.request(
    'core.handshake',
    {
      protocolVersion: PROTOCOL_VERSION,
      manifestVersion: manifest.manifestVersion,
      pluginId: manifest.id,
    },
    timeoutMs,
  );
  const parsed = handshakeResultSchema.safeParse(raw);
  if (!parsed.success) throw new RpcError('handshake_failed', 'invalid handshake answer');
  const answer = parsed.data;
  if (answer.protocolVersion !== PROTOCOL_VERSION) {
    throw new RpcError('handshake_failed', 'protocol version mismatch');
  }
  if (
    !SUPPORTED_MANIFEST_VERSIONS.includes(answer.manifestVersion) ||
    answer.manifestVersion !== manifest.manifestVersion
  ) {
    throw new RpcError('handshake_failed', 'manifest version mismatch');
  }
  if (answer.pluginId !== manifest.id) {
    throw new RpcError('handshake_failed', 'plugin id mismatch');
  }
  return answer;
}
