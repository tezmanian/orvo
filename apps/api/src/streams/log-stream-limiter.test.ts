import { describe, expect, it } from 'vitest';
import {
  LogStreamLimiter,
  MAX_LOG_STREAMS_GLOBAL,
  MAX_LOG_STREAMS_PER_SESSION,
} from './log-stream-limiter.js';

const refused = (limiter: LogStreamLimiter, session: string) => {
  try {
    limiter.acquire(session);
  } catch (error) {
    return (error as { getStatus(): number; getResponse(): { code: string } }).getStatus() === 429
      ? (error as { getResponse(): { code: string } }).getResponse().code
      : 'other';
  }
  return undefined;
};

describe('LogStreamLimiter', () => {
  it('keeps the limits of the Docker log route', () => {
    expect(MAX_LOG_STREAMS_PER_SESSION).toBe(4);
    expect(MAX_LOG_STREAMS_GLOBAL).toBe(32);
  });

  it('refuses the fifth stream of one session with 429 too_many_streams', () => {
    const limiter = new LogStreamLimiter();
    for (let i = 0; i < MAX_LOG_STREAMS_PER_SESSION; i++) limiter.acquire('s1');
    expect(refused(limiter, 's1')).toBe('too_many_streams');
    expect(refused(limiter, 's2')).toBeUndefined();
  });

  it('refuses streams over the global limit', () => {
    const limiter = new LogStreamLimiter();
    for (let s = 0; s < MAX_LOG_STREAMS_GLOBAL / MAX_LOG_STREAMS_PER_SESSION; s++) {
      for (let i = 0; i < MAX_LOG_STREAMS_PER_SESSION; i++) limiter.acquire(`s${s}`);
    }
    expect(refused(limiter, 'extra')).toBe('too_many_streams');
  });

  it('frees a slot on release, and release is idempotent', () => {
    const limiter = new LogStreamLimiter();
    const releases = Array.from({ length: MAX_LOG_STREAMS_PER_SESSION }, () =>
      limiter.acquire('s1'),
    );
    releases[0]!();
    releases[0]!();
    expect(refused(limiter, 's1')).toBeUndefined();
    expect(refused(limiter, 's1')).toBe('too_many_streams');
  });
});
