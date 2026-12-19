import type { LogLine } from '../api/schemas';

/*
 * DOM-free pieces of the live log viewer: sanitising, a bounded line buffer
 * with pause support and the reconnect policy. Log lines are untrusted: they
 * are only ever rendered as text, with ANSI escape sequences removed.
 */

export const MAX_LINES = 2000;
export const MAX_PENDING_LINES = 2000;
/** Longest line kept; the rest is cut so a single line cannot exhaust memory. */
export const MAX_LINE_LENGTH = 16_384;

// CSI sequences (colours, cursor moves), OSC sequences (title, hyperlinks) and lone ESC + char.
// eslint-disable-next-line no-control-regex
const ANSI = /\u001b(?:\[[0-?]*[ -/]*[@-~]|\][^\u0007\u001b]*(?:\u0007|\u001b\\)?|[@-Z\\-_a-z])/g;

/** Removes ANSI escape sequences and other control characters except tab. Never interprets them. */
export function sanitizeLine(line: string): string {
  const cut = line.length > MAX_LINE_LENGTH ? `${line.slice(0, MAX_LINE_LENGTH)}…` : line;
  // eslint-disable-next-line no-control-regex
  return cut.replace(ANSI, '').replace(/[\u0000-\u0008\u000b-\u001f\u007f]/g, '');
}

export interface DisplayLine {
  /** Monotonic, for React keys. */
  id: number;
  stream: 'stdout' | 'stderr';
  ts?: string;
  text: string;
}

/**
 * Keeps the newest `limit` lines; older ones are dropped and counted. While
 * paused, new lines go to a second bounded queue (also dropping the oldest)
 * that `resume()` appends to the visible lines.
 */
export class LogBuffer {
  private visible: DisplayLine[] = [];
  private pending: DisplayLine[] = [];
  private nextId = 1;
  private droppedCount = 0;
  private pausedFlag = false;
  private lastTimestamp: string | undefined;
  private skip = new Set<string>();

  constructor(
    private readonly limit = MAX_LINES,
    private readonly pendingLimit = MAX_PENDING_LINES,
  ) {}

  push(line: LogLine): void {
    const text = sanitizeLine(line.line);
    if (this.skip.size > 0) {
      const key = dedupeKey(line.ts, text);
      if (this.skip.delete(key)) return;
    }
    if (line.ts !== undefined) this.lastTimestamp = line.ts;
    const entry: DisplayLine = { id: this.nextId++, stream: line.stream, ts: line.ts, text };
    if (this.pausedFlag) {
      this.pending.push(entry);
      this.trim(this.pending, this.pendingLimit);
    } else {
      this.visible.push(entry);
      this.trim(this.visible, this.limit);
    }
  }

  private trim(list: DisplayLine[], max: number): void {
    const excess = list.length - max;
    if (excess > 0) {
      list.splice(0, excess);
      this.droppedCount += excess;
    }
  }

  pause(): void {
    this.pausedFlag = true;
  }

  resume(): void {
    this.pausedFlag = false;
    this.visible.push(...this.pending);
    this.pending = [];
    this.trim(this.visible, this.limit);
  }

  clear(): void {
    this.visible = [];
    this.pending = [];
  }

  get paused(): boolean {
    return this.pausedFlag;
  }

  /** Lines shown now (a copy, safe to hand to React state). */
  lines(): DisplayLine[] {
    return this.visible.slice();
  }

  /** Lines received while paused and not shown yet. */
  get pendingCount(): number {
    return this.pending.length;
  }

  /** Lines dropped because of the buffer limits since creation. */
  get dropped(): number {
    return this.droppedCount;
  }

  /**
   * Unix seconds of the newest received line for `?since=` on reconnect, or
   * `undefined` if nothing was received. `since` has second resolution, so the
   * lines of that second are replayed by the server; `prepareReconnect()`
   * drops those exact duplicates.
   */
  sinceSeconds(): number | undefined {
    if (this.lastTimestamp === undefined) return undefined;
    const ms = Date.parse(this.lastTimestamp);
    return Number.isNaN(ms) ? undefined : Math.floor(ms / 1000);
  }

  /** Call before reconnecting: lines already held from the replayed second are skipped once. */
  prepareReconnect(): void {
    this.skip = new Set();
    const since = this.sinceSeconds();
    if (since === undefined) return;
    for (const entry of [...this.visible, ...this.pending]) {
      if (entry.ts !== undefined && Math.floor(Date.parse(entry.ts) / 1000) === since) {
        this.skip.add(dedupeKey(entry.ts, entry.text));
      }
    }
  }
}

function dedupeKey(ts: string | undefined, text: string): string {
  return `${ts ?? ''}\u0000${text}`;
}

/* ---- Reconnect policy ------------------------------------------------- */

export const RECONNECT_BASE_MS = 1000;
export const RECONNECT_MAX_MS = 30_000;
export const RECONNECT_MAX_ATTEMPTS = 8;
/** Delay before the single automatic reconnect after the API's 5-minute `timeout` end. */
export const TIMEOUT_RECONNECT_MS = 500;

/** Error codes of the stream that a retry cannot fix. */
export const FATAL_ERROR_CODES: ReadonlySet<string> = new Set([
  'forbidden',
  'not_found',
  'too_many_streams',
  'invalid_request',
  'invalid_params',
  'unauthenticated',
  'rate_limited',
]);

export interface ReconnectState {
  /** Consecutive failed connection attempts (reset when a connection opens). */
  attempts: number;
  /** The one automatic reconnect after `timeout` was used. */
  timeoutRetried: boolean;
}

export const initialReconnectState: ReconnectState = { attempts: 0, timeoutRetried: false };

export type StreamEvent =
  | { type: 'opened' }
  | { type: 'end'; reason: string }
  | { type: 'error'; code: string }
  /** `EventSource.onerror`: connection lost or refused; the cause is not visible. */
  | { type: 'connection-lost' }
  /** The user pressed "Resume". */
  | { type: 'manual-resume' };

export type ReconnectDecision =
  | { action: 'reconnect'; delayMs: number }
  /** Stream is over for good (container exited, not found, forbidden, ...). */
  | { action: 'stop' }
  /** Automatic attempts are used up; offer a "Resume" button. */
  | { action: 'offer-resume' }
  | { action: 'none' };

export function backoffDelay(attempt: number): number {
  return Math.min(RECONNECT_BASE_MS * 2 ** Math.max(0, attempt - 1), RECONNECT_MAX_MS);
}

/**
 * Decides what to do after a stream event. After `end` with `timeout` (the
 * API's 5-minute limit) it reconnects once automatically, then offers a
 * manual resume. Other `end` reasons and fatal error codes never reconnect.
 * Connection losses retry with exponential backoff up to a maximum.
 */
export function nextReconnect(
  state: ReconnectState,
  event: StreamEvent,
): { state: ReconnectState; decision: ReconnectDecision } {
  switch (event.type) {
    case 'opened':
      return { state: { ...state, attempts: 0 }, decision: { action: 'none' } };
    case 'manual-resume':
      return {
        state: { attempts: 0, timeoutRetried: false },
        decision: { action: 'reconnect', delayMs: 0 },
      };
    case 'end':
      if (event.reason !== 'timeout') return { state, decision: { action: 'stop' } };
      return state.timeoutRetried
        ? { state, decision: { action: 'offer-resume' } }
        : {
            state: { ...state, timeoutRetried: true },
            decision: { action: 'reconnect', delayMs: TIMEOUT_RECONNECT_MS },
          };
    case 'error':
      return FATAL_ERROR_CODES.has(event.code)
        ? { state, decision: { action: 'stop' } }
        : retry(state);
    case 'connection-lost':
      return retry(state);
  }
}

function retry(state: ReconnectState): {
  state: ReconnectState;
  decision: ReconnectDecision;
} {
  const attempts = state.attempts + 1;
  if (attempts > RECONNECT_MAX_ATTEMPTS) {
    return { state: { ...state, attempts }, decision: { action: 'offer-resume' } };
  }
  return {
    state: { ...state, attempts },
    decision: { action: 'reconnect', delayMs: backoffDelay(attempts) },
  };
}
