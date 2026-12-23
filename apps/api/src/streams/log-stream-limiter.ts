import { HttpException, Injectable } from '@nestjs/common';

export const MAX_LOG_STREAMS_PER_SESSION = 4;
export const MAX_LOG_STREAMS_GLOBAL = 32;

/**
 * Caps concurrent log streams per session and globally. Each stream holds an
 * upstream connection to the executor, so excess requests are refused (429)
 * before the upstream is opened.
 */
@Injectable()
export class LogStreamLimiter {
  private readonly perSession = new Map<string, number>();
  private total = 0;

  /** Returns a release function (idempotent) or throws 429. */
  acquire(sessionId: string): () => void {
    const current = this.perSession.get(sessionId) ?? 0;
    if (current >= MAX_LOG_STREAMS_PER_SESSION || this.total >= MAX_LOG_STREAMS_GLOBAL) {
      throw new HttpException(
        { statusCode: 429, code: 'too_many_streams', message: 'Too many open log streams' },
        429,
      );
    }
    this.perSession.set(sessionId, current + 1);
    this.total += 1;
    let released = false;
    return () => {
      if (released) return;
      released = true;
      this.total -= 1;
      const left = (this.perSession.get(sessionId) ?? 1) - 1;
      if (left <= 0) this.perSession.delete(sessionId);
      else this.perSession.set(sessionId, left);
    };
  }
}
