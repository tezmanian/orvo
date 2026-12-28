import { type ServerResponse } from 'node:http';
import { ExecutorActionError, type LogFrame } from '../executor/executor.client.js';

/** Comment frame that keeps proxies and the browser connection alive. */
export const HEARTBEAT_INTERVAL_MS = 15_000;
/** Same limit as the executor; the API enforces it too and then ends the stream with reason `timeout`. */
export const MAX_STREAM_MS = 5 * 60_000;

export interface PumpOutcome {
  result: 'success' | 'failure';
  reason?: string;
  code?: string;
}

export interface PumpStats {
  durationMs: number;
  frames: number;
  bytes: number;
}

export interface PumpOptions {
  res: ServerResponse;
  stream: AsyncGenerator<LogFrame, void>;
  abort: AbortController;
  isClosed: () => boolean;
  /** Called once the SSE headers are sent, before the first frame. */
  onStart: () => Promise<void>;
  /** Called once when the stream is over; never receives log lines. */
  onEnd: (outcome: PumpOutcome, stats: PumpStats) => Promise<void>;
}

/**
 * Pumps executor log frames to an SSE response: events `log`
 * (`{stream, ts?, line}`), `end` (`{reason}`) and `error` (`{code}`, fixed
 * code only), heartbeat comments and the maximum duration. Shared by the
 * legacy Docker route and the generic resource route. Never throws once the
 * headers are sent; log lines reach nothing but the response.
 */
export async function pumpLogs(options: PumpOptions): Promise<void> {
  const { res, stream, abort, isClosed } = options;
  res.statusCode = 200;
  res.setHeader('Content-Type', 'text/event-stream; charset=utf-8');
  res.setHeader('Cache-Control', 'no-cache, no-transform');
  res.setHeader('X-Accel-Buffering', 'no');
  res.setHeader('Connection', 'keep-alive');
  res.flushHeaders();

  const startedAt = Date.now();
  let frames = 0;
  let bytes = 0;
  let outcome: PumpOutcome = { result: 'success', reason: 'client_disconnect' };
  let timedOut = false;

  await options.onStart();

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
        await send(res, 'end', { reason: frame.reason }, isClosed);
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
    await options.onEnd(outcome, { durationMs: Date.now() - startedAt, frames, bytes });
  }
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
