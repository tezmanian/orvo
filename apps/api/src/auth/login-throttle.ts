/*
 * Login rate limiting with exponential backoff. Keys are free-form strings
 * (`user:<name>`, `ip:<address>`); a request is blocked while any of its keys
 * is locked. In memory and per instance: a restart clears it (acceptable for a
 * single-instance homelab, ADR 0010).
 */
export interface LoginThrottle {
  /** Seconds the caller must wait (rounded up), or 0 if allowed. */
  check(keys: string[]): number;
  recordFailure(keys: string[]): void;
  /** Clears the counters of the given keys. */
  recordSuccess(keys: string[]): void;
}

export const LOGIN_THROTTLE = Symbol('LOGIN_THROTTLE');

export interface ThrottleOptions {
  /** Failures allowed before the first lock. */
  freeAttempts: number;
  baseDelayMs: number;
  maxDelayMs: number;
  /** Counters reset after this much time without a failure. */
  forgetAfterMs: number;
  maxEntries: number;
}

export const DEFAULT_THROTTLE_OPTIONS: ThrottleOptions = {
  freeAttempts: 5,
  baseDelayMs: 1_000,
  maxDelayMs: 15 * 60_000,
  forgetAfterMs: 15 * 60_000,
  maxEntries: 10_000,
};

interface Entry {
  failures: number;
  lockedUntil: number;
  lastFailureAt: number;
}

export class InMemoryLoginThrottle implements LoginThrottle {
  private readonly entries = new Map<string, Entry>();

  constructor(
    private readonly nowMs: () => number = Date.now,
    private readonly options: ThrottleOptions = DEFAULT_THROTTLE_OPTIONS,
  ) {}

  check(keys: string[]): number {
    const now = this.nowMs();
    let waitMs = 0;
    for (const key of keys) {
      const entry = this.live(key, now);
      if (entry) {
        waitMs = Math.max(waitMs, entry.lockedUntil - now);
      }
    }
    return waitMs > 0 ? Math.ceil(waitMs / 1000) : 0;
  }

  recordFailure(keys: string[]): void {
    const now = this.nowMs();
    this.prune(now);
    for (const key of keys) {
      const entry = this.live(key, now) ?? { failures: 0, lockedUntil: 0, lastFailureAt: now };
      entry.failures += 1;
      entry.lastFailureAt = now;
      const excess = entry.failures - this.options.freeAttempts;
      if (excess >= 0) {
        const delay = Math.min(
          this.options.baseDelayMs * 2 ** Math.min(excess, 30),
          this.options.maxDelayMs,
        );
        entry.lockedUntil = now + delay;
      }
      this.entries.set(key, entry);
    }
  }

  recordSuccess(keys: string[]): void {
    for (const key of keys) {
      this.entries.delete(key);
    }
  }

  /** The entry for `key`, dropping it if it has been quiet for too long. */
  private live(key: string, now: number): Entry | undefined {
    const entry = this.entries.get(key);
    if (
      entry &&
      now - entry.lastFailureAt > this.options.forgetAfterMs &&
      entry.lockedUntil <= now
    ) {
      this.entries.delete(key);
      return undefined;
    }
    return entry;
  }

  private prune(now: number): void {
    if (this.entries.size < this.options.maxEntries) {
      return;
    }
    for (const [key, entry] of this.entries) {
      if (now - entry.lastFailureAt > this.options.forgetAfterMs && entry.lockedUntil <= now) {
        this.entries.delete(key);
      }
    }
    // Still full: drop the oldest entries (Map keeps insertion order).
    for (const key of this.entries.keys()) {
      if (this.entries.size < this.options.maxEntries) {
        break;
      }
      this.entries.delete(key);
    }
  }
}
