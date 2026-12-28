import {
  Controller,
  Get,
  HttpException,
  Logger,
  NotFoundException,
  Param,
  Query,
  Req,
  Res,
  UnauthorizedException,
} from '@nestjs/common';
import { type ServerResponse } from 'node:http';
import { SkipAudit } from '../audit/audit.decorators.js';
import { AuditService } from '../audit/audit.service.js';
import { Roles } from '../auth/decorators.js';
import { type AuthRequest, type AuthenticatedUser } from '../auth/request.js';
import { containerIdSchema, hostSchema, logsQuerySchema } from '../docker/dto.js';
import { ExecutorActionError, ExecutorClient, type LogFrame } from '../executor/executor.client.js';
import { pumpLogs } from '../streams/log-pump.js';
import { LogStreamLimiter } from '../streams/log-stream-limiter.js';
import { CapabilityRegistryService } from './capability-registry.service.js';
import { parseInput, resourceIdParamSchema, resourceKindSchema } from './dto.js';

/** Capability a plugin must provide for a kind to get a log stream. */
export const LOGS_CAPABILITY = 'container.logs';

interface StreamTarget {
  /** Executor stream action; documented here, the executor client method is fixed per kind. */
  action: string;
  /** Splits and validates the resource id; undefined if it is not a valid id of this kind. */
  parse(id: string): { host: string; container: string } | undefined;
}

/**
 * The fixed table of resource kinds the core can stream logs for: kind ->
 * executor stream action plus the parser of the resource id. This is the only
 * integration knowledge the generic log route has; a new kind (for example
 * `kubernetes.pod`) is a new entry with its own parser, never a generic
 * pass-through.
 */
export const STREAM_ACTIONS: Readonly<Record<string, StreamTarget>> = {
  'docker.container': {
    action: 'docker.container.logs',
    parse(id) {
      // `<host>:<container>`; the host pattern has no colon, so the split is unambiguous.
      const at = id.indexOf(':');
      if (at <= 0) return undefined;
      const host = hostSchema.safeParse(id.slice(0, at));
      const container = containerIdSchema.safeParse(id.slice(at + 1));
      return host.success && container.success
        ? { host: host.data, container: container.data }
        : undefined;
    },
  },
};

const NOT_FOUND = { statusCode: 404, code: 'not_found', message: 'Resource not found' } as const;

/**
 * `GET /api/resources/:kind/:id/logs` as Server-Sent Events (events `log`,
 * `end`, `error`; see {@link pumpLogs}). The gate runs before the limiter: a
 * kind without a running, enabled plugin that provides `container.logs` (or
 * without an entry in {@link STREAM_ACTIONS}) is a 404. The stream uses the
 * existing executor stream path; limits are the shared {@link LogStreamLimiter}.
 *
 * GET is not audited by the interceptor; this controller writes
 * `plugin.resource_logs_start` and `plugin.resource_logs_end` itself with
 * metadata only (counts, duration, reason) - log lines never reach the audit
 * log, the server log or an error text.
 */
@Controller('resources')
@Roles('viewer')
export class ResourceLogsController {
  private readonly logger = new Logger(ResourceLogsController.name);

  constructor(
    private readonly registry: CapabilityRegistryService,
    private readonly executor: ExecutorClient,
    private readonly audit: AuditService,
    private readonly limiter: LogStreamLimiter,
  ) {}

  @SkipAudit(
    'read-only stream; the controller writes plugin.resource_logs_start/_end itself with metadata only',
  )
  @Get(':kind/:id/logs')
  async logs(
    @Req() request: AuthRequest,
    @Res() res: ServerResponse,
    @Param('kind') kindParam: string,
    @Param('id') idParam: string,
    @Query() query: unknown,
  ): Promise<void> {
    if (!request.user) throw new UnauthorizedException();
    const actor = request.user;
    const kind = parseInput(resourceKindSchema, kindParam);
    const id = parseInput(resourceIdParamSchema, idParam);

    // Gate first (404), limiter second: a refused request never takes a slot.
    const target = Object.hasOwn(STREAM_ACTIONS, kind) ? STREAM_ACTIONS[kind] : undefined;
    if (!target || !(await this.registry.hasCapability(kind, LOGS_CAPABILITY))) {
      throw new NotFoundException(NOT_FOUND);
    }
    const parsed = target.parse(id);
    if (!parsed) throw new NotFoundException(NOT_FOUND);
    const options = parseInput(logsQuerySchema, query);
    const release = this.limiter.acquire(actor.sessionId);

    const abort = new AbortController();
    let closed = false;
    const onClose = () => {
      closed = true;
      abort.abort();
    };
    res.once('close', onClose);

    let stream: AsyncGenerator<LogFrame, void> | undefined;
    try {
      stream = await this.open(
        actor,
        parsed.host,
        {
          id: parsed.container,
          follow: options.follow,
          tail: options.tail,
          since: options.since,
        },
        abort.signal,
      );
      if (closed) return;
      await pumpLogs({
        res,
        stream,
        abort,
        isClosed: () => closed,
        onStart: () =>
          this.record(actor, kind, id, 'plugin.resource_logs_start', 'success', {
            action: target.action,
            host: parsed.host,
            follow: options.follow,
            tail: options.tail,
            since: options.since,
          }),
        onEnd: (outcome, stats) =>
          this.record(actor, kind, id, 'plugin.resource_logs_end', outcome.result, {
            action: target.action,
            host: parsed.host,
            ...(outcome.reason ? { reason: outcome.reason } : {}),
            ...(outcome.code ? { code: outcome.code } : {}),
            durationMs: stats.durationMs,
            frames: stats.frames,
            bytes: stats.bytes,
          }),
      });
    } catch (error) {
      // Once streaming, an exception would make the global filters write into
      // an open response; end it instead. Before that, rethrow (JSON error).
      if (!res.headersSent) throw error;
      if (!res.writableEnded) res.end();
    } finally {
      res.off('close', onClose);
      abort.abort();
      // Not awaited: it may still wait for a pending read.
      stream?.return(undefined).catch(() => undefined);
      release();
    }
  }

  /** Opens the executor stream; failures before the first byte become fixed-text HTTP errors. */
  private async open(
    actor: AuthenticatedUser,
    host: string,
    options: { id: string; follow: boolean; tail: number; since?: number | undefined },
    signal: AbortSignal,
  ): Promise<AsyncGenerator<LogFrame, void>> {
    try {
      return await this.executor.streamContainerLogs(actor, host, options, signal);
    } catch (error) {
      if (error instanceof HttpException) throw error;
      if (error instanceof ExecutorActionError) {
        const message = error.code === 'not_found' ? NOT_FOUND.message : error.message;
        throw new HttpException(
          { statusCode: error.status, code: error.code, message },
          error.status,
        );
      }
      throw new HttpException(
        { statusCode: 500, code: 'internal_error', message: 'Internal server error' },
        500,
      );
    }
  }

  /** Fail open like the interceptor (ADR 0012); logs the action and error type only. */
  private async record(
    actor: AuthenticatedUser,
    kind: string,
    id: string,
    action: string,
    result: 'success' | 'failure',
    details: Record<string, unknown>,
  ): Promise<void> {
    try {
      await this.audit.record({
        actor: actor.id,
        action,
        target: { type: kind, id },
        result,
        details,
      });
    } catch (error) {
      this.logger.error(
        `AUDIT WRITE FAILED action=${action} error=${
          error instanceof Error ? error.name : 'unknown'
        } (failures so far: ${this.audit.writeFailures})`,
      );
    }
  }
}
