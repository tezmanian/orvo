import { z } from 'zod';
import { APP_ERROR } from './protocol.js';

/**
 * The only executor actions this plugin ever asks for. There is no generic
 * pass-through; logs use the core's stream action and are not reachable here.
 */
export const DOCKER_EXECUTOR_ACTIONS = [
  'docker.container.list',
  'docker.container.inspect',
  'docker.container.start',
  'docker.container.stop',
  'docker.container.restart',
] as const;
export type DockerExecutorAction = (typeof DOCKER_EXECUTOR_ACTIONS)[number];

export interface ExecutorCall {
  invokeId: string;
  action: DockerExecutorAction;
  host: string;
  args: { id?: string; all?: boolean };
}

/** Sends one `core.executor.invoke` to the core and resolves with its raw result. */
export type ExecutorCaller = (call: ExecutorCall) => Promise<unknown>;

/** Error that maps to a JSON-RPC error with a stable code and a fixed message. */
export class PluginError extends Error {
  constructor(
    readonly code: number,
    message: string,
  ) {
    super(message);
    this.name = 'PluginError';
  }
}

/** Error answer of the core to `core.executor.invoke`. */
export class CoreRpcError extends Error {
  constructor(
    readonly code: number,
    message: string,
  ) {
    super(message);
    this.name = 'CoreRpcError';
  }
}

/** The core did not answer in time. */
export class CoreTimeoutError extends Error {
  constructor() {
    super('timeout');
    this.name = 'CoreTimeoutError';
  }
}

const hostPattern = /^[A-Za-z0-9][A-Za-z0-9_.-]{0,63}$/;
const containerPattern = /^[A-Za-z0-9][A-Za-z0-9_.-]{0,127}$/;

/** `<host>:<container>`; same split and patterns as the core. */
export function parseContainerResource(id: string): { host: string; container: string } {
  const at = id.indexOf(':');
  const host = at > 0 ? id.slice(0, at) : '';
  const container = at > 0 ? id.slice(at + 1) : '';
  if (!hostPattern.test(host) || !containerPattern.test(container)) {
    throw new PluginError(-32602, 'Invalid resource id');
  }
  return { host, container };
}

export const containerSummarySchema = z.object({
  id: z.string(),
  name: z.string(),
  image: z.string(),
  state: z.string(),
  status: z.string(),
  created: z.string(),
  ports: z
    .array(
      z.object({
        ip: z.string().optional(),
        privatePort: z.number(),
        publicPort: z.number().optional(),
        type: z.string(),
      }),
    )
    .nullable()
    .transform((v) => v ?? []),
  labels: z
    .record(z.string(), z.string())
    .nullable()
    .transform((v) => v ?? {}),
});
export type ContainerSummary = z.infer<typeof containerSummarySchema>;

const containerListSchema = z.object({
  containers: z
    .array(containerSummarySchema)
    .nullable()
    .transform((v) => v ?? []),
  truncated: z.boolean().optional(),
});

export const containerDetailSchema = z.object({
  id: z.string(),
  name: z.string(),
  image: z.string(),
  created: z.string(),
  state: z.object({
    status: z.string(),
    running: z.boolean(),
    paused: z.boolean(),
    exitCode: z.number(),
    health: z.string().optional(),
    startedAt: z.string().optional(),
    finishedAt: z.string().optional(),
  }),
});
export type ContainerDetail = z.infer<typeof containerDetailSchema>;

export const containerActionResultSchema = z.object({
  id: z.string(),
  action: z.string(),
  state: z.string(),
});
export type ContainerActionResult = z.infer<typeof containerActionResultSchema>;

/** Maps a failure of the core call to a stable plugin error; never forwards raw text. */
export function mapCoreError(error: unknown): PluginError {
  if (error instanceof PluginError) return error;
  if (error instanceof CoreTimeoutError) {
    return new PluginError(APP_ERROR.upstream_timeout, 'upstream_timeout');
  }
  if (error instanceof CoreRpcError) {
    switch (error.code) {
      case APP_ERROR.permission_denied:
        return new PluginError(error.code, 'permission_denied');
      case APP_ERROR.rate_limited:
        return new PluginError(error.code, 'rate_limited');
      case APP_ERROR.invoke_expired:
        return new PluginError(error.code, 'invoke_expired');
      case APP_ERROR.executor_error: {
        const match = /^executor_error:([a-z][a-z0-9_]{0,39})$/.exec(error.message);
        return new PluginError(error.code, match ? `executor_error:${match[1]}` : 'executor_error');
      }
    }
  }
  return new PluginError(-32603, 'Internal error');
}

function parseUpstream<T>(schema: z.ZodType<T>, value: unknown): T {
  const parsed = schema.safeParse(value);
  if (!parsed.success) {
    throw new PluginError(APP_ERROR.invalid_upstream_response, 'invalid_upstream_response');
  }
  return parsed.data;
}

async function call(caller: ExecutorCaller, request: ExecutorCall): Promise<unknown> {
  try {
    return await caller(request);
  } catch (error) {
    throw mapCoreError(error);
  }
}

/** Thin, validated client for the fixed Docker broker actions. */
export class DockerExecutorClient {
  constructor(private readonly caller: ExecutorCaller) {}

  async listContainers(
    invokeId: string,
    host: string,
    all = false,
  ): Promise<{ containers: ContainerSummary[]; truncated?: boolean | undefined }> {
    const result = await call(this.caller, {
      invokeId,
      action: 'docker.container.list',
      host,
      args: { all },
    });
    return parseUpstream(containerListSchema, result);
  }

  async inspectContainer(invokeId: string, host: string, id: string): Promise<ContainerDetail> {
    const result = await call(this.caller, {
      invokeId,
      action: 'docker.container.inspect',
      host,
      args: { id },
    });
    return parseUpstream(containerDetailSchema, result);
  }

  startContainer(invokeId: string, host: string, id: string): Promise<ContainerActionResult> {
    return this.write('docker.container.start', invokeId, host, id);
  }

  stopContainer(invokeId: string, host: string, id: string): Promise<ContainerActionResult> {
    return this.write('docker.container.stop', invokeId, host, id);
  }

  restartContainer(invokeId: string, host: string, id: string): Promise<ContainerActionResult> {
    return this.write('docker.container.restart', invokeId, host, id);
  }

  private async write(
    action: DockerExecutorAction,
    invokeId: string,
    host: string,
    id: string,
  ): Promise<ContainerActionResult> {
    const result = await call(this.caller, { invokeId, action, host, args: { id } });
    return parseUpstream(containerActionResultSchema, result);
  }
}
