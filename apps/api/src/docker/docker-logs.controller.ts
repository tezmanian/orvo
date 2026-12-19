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
import { ExecutorActionError, type LogFrame } from '../executor/executor.client.js';
import { containerIdSchema, hostSchema, logsQuerySchema, parseInput } from './dto.js';
import { LogStreamLimiter } from './docker-logs.limiter.js';
import { DockerService } from './docker.service.js';

/** Comment frame that keeps proxies and the browser connection alive. */
export const HEARTBEAT_INTERVAL_MS = 15_000;
/** Same limit as the executor; the API enforces it too and then ends the stream with reason `timeout`. */
export const MAX_STREAM_MS = 5 * 60_000;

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

  private async pump(
    actor: AuthenticatedUser,
    res: ServerResponse,
    stream: AsyncGenerator<LogFrame, void>,
    abort: AbortController,
    isClosed: () => boolean,
    meta: { host: string; id: string; follow: boolean; tail: number; since?: number },
  ): Promise<void> {
    res.statusCode = 200;
    res.setHeader('Content-Type', 'text/event-stream; charset=utf-8');
    res.setHeader('Cache-Control', 'no-cache, no-transform');
    res.setHeader('X-Accel-Buffering', 'no');
    res.setHeader('Connection', 'keep-alive');
    res.flushHeaders();

    const startedAt = Date.now();
    let frames = 0;
    let bytes = 0;
    let outcome: { result: 'success' | 'failure'; reason?: string; code?: string } = {
      result: 'success',
      reason: 'client_disconnect',
    };
    let timedOut = false;

    await this.record(actor, meta.id, 'docker.container_logs_start', 'success', {
      host: meta.host,
      follow: meta.follow,
      tail: meta.tail,
      since: meta.since,
    });

    const heartbeat = setInterval(() => {
      if (!isClosed() && !res.writableEnded) res.write(': ping\n\n');
    }, HEARTBEAT_INTERVAL_MS);
    const deadline = setTimeout(() => {
      timedOut = true;
      abort.abort();
    }, MAX_STREAM_MS);
    const aborted = new Promise<'aborted'>((resolve) => {
      abort.signal.addEventListener('abort', () => resolve('aborted'), { once: true });
    });

    try {
      for (;;) {
        const next = await Promise.race([stream.next(), aborted]);
        if (next === 'aborted' || next.done) break;
        const frame = next.value;
        if (frame.type === 'end') {
          outcome = { result: 'success', reason: frame.reason };
          if (!(await send(res, 'end', { reason: frame.reason }, isClosed))) break;
          break;
        }
        frames += 1;
        bytes += Buffer.byteLength(frame.line);
        const data = {
          stream: frame.stream,
          ...(frame.ts ? { ts: frame.ts } : {}),
          line: frame.line,
        };
        if (!(await send(res, 'log', data, isClosed))) break;
      }
      if (timedOut && !isClosed()) {
        outcome = { result: 'success', reason: 'timeout' };
        await send(res, 'end', { reason: 'timeout' }, isClosed);
      }
    } catch (error) {
      // Only the fixed code of an ExecutorActionError is passed on; the error
      // itself and its message are dropped.
      const code = error instanceof ExecutorActionError ? error.code : 'internal_error';
      outcome = { result: 'failure', code };
      if (!isClosed()) await send(res, 'error', { code }, isClosed);
    } finally {
      clearInterval(heartbeat);
      clearTimeout(deadline);
      if (!res.writableEnded && !res.destroyed) res.end();
      await this.record(actor, meta.id, 'docker.container_logs_end', outcome.result, {
        host: meta.host,
        ...(outcome.reason ? { reason: outcome.reason } : {}),
        ...(outcome.code ? { code: outcome.code } : {}),
        durationMs: Date.now() - startedAt,
        frames,
        bytes,
      });
    }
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

/**
 * Writes one SSE event and waits for `drain` when the socket buffer is full
 * (backpressure: the next frame is only pulled afterwards). Resolves false if
 * the response is closed, also while waiting.
 */
async function send(
  res: ServerResponse,
  event: string,
  data: unknown,
  isClosed: () => boolean,
): Promise<boolean> {
  if (isClosed() || res.writableEnded || res.destroyed) return false;
  if (res.write(`event: ${event}\ndata: ${JSON.stringify(data)}\n\n`)) return true;
  await new Promise<void>((resolve) => {
    const done = () => {
      res.off('drain', done);
      res.off('close', done);
      resolve();
    };
    res.once('drain', done);
    res.once('close', done);
  });
  return !isClosed();
}
