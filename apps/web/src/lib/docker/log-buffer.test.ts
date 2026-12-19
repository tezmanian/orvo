import { describe, expect, it } from 'vitest';
import type { LogLine } from '../api/schemas';
import {
  LogBuffer,
  RECONNECT_MAX_ATTEMPTS,
  RECONNECT_MAX_MS,
  backoffDelay,
  initialReconnectState,
  nextReconnect,
  sanitizeLine,
  type ReconnectState,
  type StreamEvent,
} from './log-buffer';

const line = (text: string, ts?: string): LogLine => ({ stream: 'stdout', line: text, ts });

describe('sanitizeLine', () => {
  it('strips ANSI colour, cursor and OSC sequences', () => {
    expect(sanitizeLine('\u001b[31mred\u001b[0m')).toBe('red');
    expect(sanitizeLine('a\u001b[2K\u001b[1;5Hb')).toBe('ab');
    expect(sanitizeLine('\u001b]0;title\u0007text')).toBe('text');
    expect(sanitizeLine('x\u001bcy')).toBe('xy');
  });

  it('removes control characters but keeps tabs and markup as text', () => {
    expect(sanitizeLine('a\tb\u0000c\r')).toBe('a\tbc');
    expect(sanitizeLine('<img src=x onerror=alert(1)>')).toBe('<img src=x onerror=alert(1)>');
  });

  it('truncates very long lines', () => {
    expect(sanitizeLine('a'.repeat(100_000)).length).toBeLessThan(20_000);
  });
});

describe('LogBuffer', () => {
  it('keeps the newest lines and counts dropped ones', () => {
    const buffer = new LogBuffer(3);
    for (let i = 1; i <= 5; i++) buffer.push(line(String(i)));
    expect(buffer.lines().map((l) => l.text)).toEqual(['3', '4', '5']);
    expect(buffer.dropped).toBe(2);
  });

  it('holds lines back while paused and shows them on resume', () => {
    const buffer = new LogBuffer(10);
    buffer.push(line('a'));
    buffer.pause();
    buffer.push(line('b'));
    buffer.push(line('c'));
    expect(buffer.lines().map((l) => l.text)).toEqual(['a']);
    expect(buffer.pendingCount).toBe(2);
    buffer.resume();
    expect(buffer.lines().map((l) => l.text)).toEqual(['a', 'b', 'c']);
    expect(buffer.pendingCount).toBe(0);
  });

  it('caps the pause buffer too', () => {
    const buffer = new LogBuffer(10, 2);
    buffer.pause();
    for (const t of ['1', '2', '3', '4']) buffer.push(line(t));
    expect(buffer.pendingCount).toBe(2);
    expect(buffer.dropped).toBe(2);
    buffer.resume();
    expect(buffer.lines().map((l) => l.text)).toEqual(['3', '4']);
  });

  it('sanitises on push and clears', () => {
    const buffer = new LogBuffer();
    buffer.push(line('\u001b[1mbold\u001b[0m'));
    expect(buffer.lines()[0]?.text).toBe('bold');
    buffer.clear();
    expect(buffer.lines()).toEqual([]);
  });

  it('derives since from the last timestamp and skips replayed lines once', () => {
    const buffer = new LogBuffer();
    expect(buffer.sinceSeconds()).toBeUndefined();
    buffer.push(line('a', '2026-12-19T12:00:00.100Z'));
    buffer.push(line('b', '2026-12-19T12:00:01.200Z'));
    buffer.push(line('c', '2026-12-19T12:00:01.900Z'));
    expect(buffer.sinceSeconds()).toBe(Date.parse('2026-12-19T12:00:01Z') / 1000);
    buffer.prepareReconnect();
    buffer.push(line('b', '2026-12-19T12:00:01.200Z'));
    buffer.push(line('c', '2026-12-19T12:00:01.900Z'));
    buffer.push(line('d', '2026-12-19T12:00:02.000Z'));
    buffer.push(line('b', '2026-12-19T12:00:01.200Z'));
    expect(buffer.lines().map((l) => l.text)).toEqual(['a', 'b', 'c', 'd', 'b']);
  });
});

function feed(events: StreamEvent[], from: ReconnectState = initialReconnectState) {
  let state = from;
  let decision = nextReconnect(state, { type: 'opened' }).decision;
  for (const event of events) {
    const next = nextReconnect(state, event);
    state = next.state;
    decision = next.decision;
  }
  return { state, decision };
}

describe('reconnect policy', () => {
  it('backs off exponentially up to a cap', () => {
    expect(backoffDelay(1)).toBe(1000);
    expect(backoffDelay(2)).toBe(2000);
    expect(backoffDelay(3)).toBe(4000);
    expect(backoffDelay(20)).toBe(RECONNECT_MAX_MS);
  });

  it('retries connection losses with growing delays, then offers a resume', () => {
    const lost: StreamEvent = { type: 'connection-lost' };
    expect(feed([lost]).decision).toEqual({ action: 'reconnect', delayMs: 1000 });
    expect(feed([lost, lost]).decision).toEqual({ action: 'reconnect', delayMs: 2000 });
    const many = Array.from({ length: RECONNECT_MAX_ATTEMPTS + 1 }, () => lost);
    expect(feed(many).decision).toEqual({ action: 'offer-resume' });
  });

  it('resets the attempts when a connection opens', () => {
    const lost: StreamEvent = { type: 'connection-lost' };
    const { state } = feed([lost, lost, lost]);
    expect(nextReconnect(state, { type: 'opened' }).state.attempts).toBe(0);
  });

  it('does not reconnect after end reasons other than timeout', () => {
    for (const reason of ['exited', 'not_found', 'eof']) {
      expect(feed([{ type: 'end', reason }]).decision).toEqual({ action: 'stop' });
    }
  });

  it('does not reconnect after fatal error codes', () => {
    for (const code of ['forbidden', 'not_found', 'too_many_streams']) {
      expect(feed([{ type: 'error', code }]).decision).toEqual({ action: 'stop' });
    }
  });

  it('retries transient error codes', () => {
    expect(feed([{ type: 'error', code: 'upstream_unavailable' }]).decision.action).toBe(
      'reconnect',
    );
  });

  it('reconnects once after timeout, then offers a manual resume', () => {
    const timeout: StreamEvent = { type: 'end', reason: 'timeout' };
    const first = feed([timeout]);
    expect(first.decision.action).toBe('reconnect');
    expect(feed([timeout, timeout]).decision).toEqual({ action: 'offer-resume' });
  });

  it('manual resume reconnects immediately and re-arms the automatic retry', () => {
    const exhausted = feed([
      { type: 'end', reason: 'timeout' },
      { type: 'end', reason: 'timeout' },
    ]);
    const resumed = nextReconnect(exhausted.state, { type: 'manual-resume' });
    expect(resumed.decision).toEqual({ action: 'reconnect', delayMs: 0 });
    expect(resumed.state).toEqual(initialReconnectState);
  });
});
