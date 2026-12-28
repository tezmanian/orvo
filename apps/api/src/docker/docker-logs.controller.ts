import {
  Controller,
  Get,
  Logger,
  Param,
  Query,
  Req,
  Res,
  UnauthorizedException,
} from '@nestjs/common';
import { type ServerResponse } from 'node:http';
import { AuditService } from '../audit/audit.service.js';
import { Roles } from '../auth/decorators.js';
import { type AuthRequest, type AuthenticatedUser } from '../auth/request.js';
import { type LogFrame } from '../executor/executor.client.js';
import { LogStreamLimiter } from '../streams/log-stream-limiter.js';
import { HEARTBEAT_INTERVAL_MS, MAX_STREAM_MS, pumpLogs } from '../streams/log-pump.js';
import { containerIdSchema, hostSchema, logsQuerySchema, parseInput } from './dto.js';
import { DockerService } from './docker.service.js';

export { HEARTBEAT_INTERVAL_MS, MAX_STREAM_MS };

const TARGET = 'docker.container';

/**
 * `GET /docker/hosts/:host/containers/:id/logs` as Server-Sent Events.
 *
 * Events: `log` (`{stream, ts?, line}`), `end` (`{reason}`) and `error`
 * (`{code}`, fixed code, no detail). Everything is validated before the
 * upstream is opened; the SSE headers are only sent after the executor
 * accepted the stream, so errors before the first byte are normal JSON errors.
 *
 * GET is not audited by the interceptor; this controller writes
 * `docker.container_logs_start` and `docker.container_logs_end` itself with
 * metadata only (counts, duration, reason) - log lines never reach the audit
 * log, the server log or any error text. Once streaming, nothing is thrown:
 * the global interceptor and exception filters must not write to a response
 * that is already open.
 */
@Controller('docker')
@Roles('viewer')
export class DockerLogsController {
  private readonly logger = new Logger(DockerLogsController.name);

  constructor(
    private readonly docker: DockerService,
    private readonly audit: AuditService,
    private readonly limiter: LogStreamLimiter,
  ) {}

  @Get('hosts/:host/containers/:id/logs')
  async logs(
    @Req() request: AuthRequest,
    @Res() res: ServerResponse,
    @Param('host') hostParam: string,
    @Param('id') idParam: string,
    @Query() query: unknown,
  ): Promise<void> {
    const actor = actorOf(request);
    const host = parseInput(hostSchema, hostParam);
    const id = parseInput(containerIdSchema, idParam);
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
      // Throws an HttpException with fixed text before any byte is written.
      stream = await this.docker.streamLogs(
        actor,
        host,
        { id, follow: options.follow, tail: options.tail, since: options.since },
        abort.signal,
      );
      if (closed) return;
      await this.pump(actor, res, stream, abort, () => closed, {
        host,
        id,
        follow: options.follow,
        tail: options.tail,
        since: options.since,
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

  private pump(
    actor: AuthenticatedUser,
    res: ServerResponse,
    stream: AsyncGenerator<LogFrame, void>,
    abort: AbortController,
    isClosed: () => boolean,
    meta: { host: string; id: string; follow: boolean; tail: number; since?: number },
  ): Promise<void> {
    return pumpLogs({
      res,
      stream,
      abort,
      isClosed,
      onStart: () =>
        this.record(actor, meta.id, 'docker.container_logs_start', 'success', {
          host: meta.host,
          follow: meta.follow,
          tail: meta.tail,
          since: meta.since,
        }),
      onEnd: (outcome, stats) =>
        this.record(actor, meta.id, 'docker.container_logs_end', outcome.result, {
          host: meta.host,
          ...(outcome.reason ? { reason: outcome.reason } : {}),
          ...(outcome.code ? { code: outcome.code } : {}),
          durationMs: stats.durationMs,
          frames: stats.frames,
          bytes: stats.bytes,
        }),
    });
  }

  /** Fail open like the interceptor (ADR 0012); logs the action and error type only. */
  private async record(
    actor: AuthenticatedUser,
    id: string,
    action: string,
    result: 'success' | 'failure',
    details: Record<string, unknown>,
  ): Promise<void> {
    try {
      await this.audit.record({
        actor: actor.id,
        action,
        target: { type: TARGET, id },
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

/** The acting user comes from the session, never from the request. */
function actorOf(request: AuthRequest): AuthenticatedUser {
  if (!request.user) throw new UnauthorizedException();
  return request.user;
}
