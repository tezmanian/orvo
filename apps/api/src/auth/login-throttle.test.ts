import { describe, expect, it } from 'vitest';
import { InMemoryLoginThrottle } from './login-throttle.js';

function make() {
  let now = 1_000_000;
  const throttle = new InMemoryLoginThrottle(() => now);
  return { throttle, advance: (ms: number) => (now += ms) };
}

describe('InMemoryLoginThrottle', () => {
  it('allows the free attempts, then backs off exponentially', () => {
    const { throttle, advance } = make();
    const keys = ['user:alice'];
    for (let i = 0; i < 4; i++) throttle.recordFailure(keys);
    expect(throttle.check(keys)).toBe(0);
    throttle.recordFailure(keys); // 5th failure -> 1 s
    expect(throttle.check(keys)).toBe(1);
    advance(1_000);
    expect(throttle.check(keys)).toBe(0);
    throttle.recordFailure(keys); // 6th -> 2 s
    expect(throttle.check(keys)).toBe(2);
    advance(2_000);
    throttle.recordFailure(keys); // 7th -> 4 s
    expect(throttle.check(keys)).toBe(4);
  });

  it('caps the delay at 15 minutes', () => {
    const { throttle, advance } = make();
    for (let i = 0; i < 40; i++) {
      throttle.recordFailure(['ip:1.2.3.4']);
      advance(1);
    }
    expect(throttle.check(['ip:1.2.3.4'])).toBeLessThanOrEqual(900);
    expect(throttle.check(['ip:1.2.3.4'])).toBeGreaterThan(800);
  });

  it('tracks users and IPs independently; any locked key blocks', () => {
    const { throttle } = make();
    for (let i = 0; i < 5; i++) throttle.recordFailure(['user:alice', 'ip:1.1.1.1']);
    expect(throttle.check(['user:bob', 'ip:2.2.2.2'])).toBe(0);
    expect(throttle.check(['user:alice', 'ip:2.2.2.2'])).toBe(1);
    expect(throttle.check(['user:bob', 'ip:1.1.1.1'])).toBe(1);
  });

  it('resets on success and forgets old failures', () => {
    const { throttle, advance } = make();
    for (let i = 0; i < 5; i++) throttle.recordFailure(['user:alice']);
    throttle.recordSuccess(['user:alice']);
    expect(throttle.check(['user:alice'])).toBe(0);

    for (let i = 0; i < 4; i++) throttle.recordFailure(['user:bob']);
    advance(16 * 60_000);
    throttle.recordFailure(['user:bob']); // counter restarted: this is failure #1
    expect(throttle.check(['user:bob'])).toBe(0);
  });

  it('bounds its memory', () => {
    let now = 0;
    const throttle = new InMemoryLoginThrottle(() => now, {
      freeAttempts: 5,
      baseDelayMs: 1000,
      maxDelayMs: 1000,
      forgetAfterMs: 1000,
      maxEntries: 10,
    });
    for (let i = 0; i < 100; i++) {
      throttle.recordFailure([`user:${i}`]);
      now += 1;
    }
    // Oldest entries were dropped; the newest is still tracked.
    for (let i = 0; i < 4; i++) throttle.recordFailure(['user:99']);
    expect(throttle.check(['user:99'])).toBe(1);
  });
});
