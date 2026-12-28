import { request as httpRequest, type ClientRequest, type IncomingMessage } from 'node:http';
import { Logger } from '@nestjs/common';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { AuditHarness, type TestUser } from '../audit/test-support.js';
import { ExecutorActionError, ExecutorClient, type LogFrame } from '../executor/executor.client.js';
import { HEARTBEAT_INTERVAL_MS, MAX_STREAM_MS } from './docker-logs.controller.js';
import {
  MAX_LOG_STREAMS_GLOBAL,
  MAX_LOG_STREAMS_PER_SESSION,
} from '../streams/log-stream-limiter.js';
import { DockerModule } from './docker.module.js';

const SENTINEL = 'SENTINEL-logline-secret-91c2';
const executor = { streamContainerLogs: vi.fn() };

let h: AuditHarness;
beforeEach(async () => {
  executor.streamContainerLogs.mockReset();
  h = await new AuditHarness().start({
    imports: [DockerModule],
    configure: (builder) => builder.overrideProvider(ExecutorClient).useValue(executor),
  });
});
afterEach(async () => {
  vi.useRealTimers();
  await h.stop();
});

const path = '/api/docker/hosts/local/containers/aaa111/logs';

const logFrame = (line: string): LogFrame => ({ type: 'log', stream: 'stdout', ts: 't1', line });

/** Resolves when `signal` aborts; used by generators that wait for more output. */
function untilAbort(signal: AbortSignal): Promise<void> {
  return new Promise((resolve) => {
    if (signal.aborted) resolve();
    else signal.addEventListener('abort', () => resolve(), { once: true });
  });
}

/** Mock stream: yields `frames`, then throws `error` or hangs until aborted (`hang`). */
function mockStream(
  frames: LogFrame[],
  finish: { error?: Error; hang?: boolean } = {},
  seen?: { signal?: AbortSignal; returned?: boolean },
): void {
  executor.streamContainerLogs.mockImplementation(
    async (_actor: unknown, _host: string, _opts: unknown, signal: AbortSignal) => {
      if (seen) seen.signal = signal;
      return (async function* () {
        try {
          yield* frames;
          if (finish.error) throw finish.error;
          if (finish.hang) await untilAbort(signal);
        } finally {
          if (seen) seen.returned = true;
        }
      })();
    },
  );
}

interface Live {
  req: ClientRequest;
  res: IncomingMessage;
  text(): string;
  ended: Promise<void>;
}

function open(user: TestUser | undefined, url = path): Promise<Live> {
  return new Promise((resolve, reject) => {
    const req = httpRequest(
      {
        host: '127.0.0.1',
        port: h.port,
        path: url,
        agent: false,
        headers: user ? { cookie: user.cookie } : {},
      },
      (res) => {
        let text = '';
        res.setEncoding('utf8');
        res.on('data', (c: string) => (text += c));
        const ended = new Promise<void>((done) => {
          res.on('end', done);
          res.on('close', done);
        });
        resolve({ req, res, text: () => text, ended });
      },
    );
    req.on('error', reject);
    req.end();
  });
}

async function until(check: () => boolean): Promise<void> {
  for (let i = 0; i < 2000 && !check(); i++) await new Promise((r) => setImmediate(r));
  expect(check()).toBe(true);
}

function events(text: string): { event: string; data: unknown }[] {
  return text
    .split('\n\n')
    .filter((block) => block.startsWith('event:'))
    .map((block) => {
      const [event, data] = block.split('\n');
      return { event: event!.slice(7), data: JSON.parse(data!.slice(6)) };
    });
}

async function auditEntries() {
  const { items } = await h.audit.query({ limit: 100, offset: 0 });
  return items.filter((i) => i.action.startsWith('docker.container_logs'));
}

describe('stream', () => {
  it('forwards frames as SSE events and ends after the end frame', async () => {
    const viewer = await h.user('viewer');
    mockStream([
      logFrame('one'),
      { type: 'log', stream: 'stderr', line: 'two' },
      { type: 'end', reason: 'completed' },
    ]);
    const live = await open(viewer, `${path}?tail=5&follow=1&since=1700000000`);
    expect(live.res.statusCode).toBe(200);
    expect(live.res.headers['content-type']).toContain('text/event-stream');
    expect(live.res.headers['cache-control']).toBe('no-cache, no-transform');
    expect(live.res.headers['x-accel-buffering']).toBe('no');
    await live.ended;
    expect(events(live.text())).toEqual([
      { event: 'log', data: { stream: 'stdout', ts: 't1', line: 'one' } },
      { event: 'log', data: { stream: 'stderr', line: 'two' } },
      { event: 'end', data: { reason: 'completed' } },
    ]);
    expect(executor.streamContainerLogs).toHaveBeenCalledWith(
      expect.objectContaining({ id: viewer.id, role: 'viewer' }),
      'local',
      { id: 'aaa111', follow: true, tail: 5, since: 1700000000 },
      expect.any(AbortSignal),
    );
  });

  it('uses defaults tail=100, follow=false', async () => {
    const viewer = await h.user('viewer');
    mockStream([{ type: 'end', reason: 'completed' }]);
    await (
      await open(viewer)
    ).ended;
    expect(executor.streamContainerLogs.mock.calls[0]![2]).toEqual({
      id: 'aaa111',
      follow: false,
      tail: 100,
      since: undefined,
    });
  });

  it('sends an error event with the fixed code and closes', async () => {
    const viewer = await h.user('viewer');
    mockStream([logFrame('one')], { error: new ExecutorActionError('upstream_error') });
    const live = await open(viewer);
    await live.ended;
    expect(events(live.text()).at(-1)).toEqual({
      event: 'error',
      data: { code: 'upstream_error' },
    });
  });

  it('hides unexpected errors behind a fixed code', async () => {
    const viewer = await h.user('viewer');
    mockStream([], { error: new Error(`boom ${SENTINEL}`) });
    const live = await open(viewer);
    await live.ended;
    expect(events(live.text())).toEqual([{ event: 'error', data: { code: 'internal_error' } }]);
    expect(live.text()).not.toContain(SENTINEL);
  });

  it('aborts the upstream and ends the generator when the client disconnects', async () => {
    const viewer = await h.user('viewer');
    const seen: { signal?: AbortSignal; returned?: boolean } = {};
    mockStream([logFrame('one')], { hang: true }, seen);
    const live = await open(viewer);
    await until(() => live.text().includes('event: log'));
    live.req.destroy();
    await until(() => seen.signal?.aborted === true && seen.returned === true);
    let entries = await auditEntries();
    for (let i = 0; i < 200 && entries.length < 2; i++) {
      await new Promise((r) => setTimeout(r, 5));
      entries = await auditEntries();
    }
    const end = entries.find((e) => e.action === 'docker.container_logs_end');
    expect(end?.details).toMatchObject({ reason: 'client_disconnect', frames: 1 });
  });

  it('writes start and end audit entries with metadata only', async () => {
    const viewer = await h.user('viewer');
    mockStream([logFrame(SENTINEL), { type: 'end', reason: 'completed' }]);
    const live = await open(viewer, `${path}?tail=7`);
    await live.ended;
    let entries = await auditEntries();
    for (let i = 0; i < 200 && entries.length < 2; i++) {
      await new Promise((r) => setTimeout(r, 5));
      entries = await auditEntries();
    }
    const byAction = Object.fromEntries(entries.map((e) => [e.action, e]));
    const start = byAction['docker.container_logs_start']!;
    const end = byAction['docker.container_logs_end']!;
    expect([start.targetType, start.targetId, start.actorUserId, start.outcome]).toEqual([
      'docker.container',
      'aaa111',
      viewer.id,
      'success',
    ]);
    expect(start.details).toMatchObject({ host: 'local', follow: false, tail: 7 });
    expect(end.details).toMatchObject({
      host: 'local',
      reason: 'completed',
      frames: 1,
      bytes: SENTINEL.length,
    });
    expect(end.details).toHaveProperty('durationMs');
    expect(JSON.stringify(entries)).not.toContain(SENTINEL);
    expect(h.logs.join('\n')).not.toContain(SENTINEL);
  });

  it('never logs log lines, also on errors', async () => {
    const viewer = await h.user('viewer');
    const spies = (['log', 'error', 'warn', 'debug', 'verbose'] as const).map((m) =>
      vi.spyOn(Logger.prototype, m),
    );
    mockStream([logFrame(SENTINEL)], { error: new ExecutorActionError('upstream_error') });
    await (
      await open(viewer)
    ).ended;
    await new Promise((r) => setTimeout(r, 50));
    for (const spy of spies) expect(JSON.stringify(spy.mock.calls)).not.toContain(SENTINEL);
    expect(h.logs.join('\n')).not.toContain(SENTINEL);
    const entries = await auditEntries();
    expect(JSON.stringify(entries)).not.toContain(SENTINEL);
    vi.restoreAllMocks();
  });
});

describe('timers', () => {
  beforeEach(() => {
    vi.useFakeTimers({ toFake: ['setInterval', 'clearInterval', 'setTimeout', 'clearTimeout'] });
  });

  it('sends heartbeat comments and stops them on disconnect', async () => {
    const viewer = await h.user('viewer');
    const seen: { signal?: AbortSignal; returned?: boolean } = {};
    mockStream([], { hang: true }, seen);
    const live = await open(viewer);
    await until(() => seen.signal !== undefined);
    await vi.advanceTimersByTimeAsync(HEARTBEAT_INTERVAL_MS);
    await until(() => live.text().includes(': ping\n\n'));
    expect(live.text().match(/: ping/g)).toHaveLength(1);
    live.req.destroy();
    await until(() => seen.signal!.aborted && seen.returned === true);
    expect(vi.getTimerCount()).toBe(0);
  });

  it('ends with reason timeout after the maximum duration', async () => {
    const viewer = await h.user('viewer');
    const seen: { signal?: AbortSignal; returned?: boolean } = {};
    mockStream([logFrame('one')], { hang: true }, seen);
    const live = await open(viewer);
    await until(() => live.text().includes('event: log'));
    await vi.advanceTimersByTimeAsync(MAX_STREAM_MS);
    await live.ended;
    expect(events(live.text()).at(-1)).toEqual({ event: 'end', data: { reason: 'timeout' } });
    expect(seen.signal?.aborted).toBe(true);
    await until(() => seen.returned === true);
  });
});

describe('backpressure', () => {
  it('waits for drain before pulling the next frame', async () => {
    const viewer = await h.user('viewer');
    let pulled = 0;
    const big = 'x'.repeat(64 * 1024);
    executor.streamContainerLogs.mockImplementation(async () =>
      (async function* () {
        for (;;) {
          pulled += 1;
          yield logFrame(big);
        }
      })(),
    );
    const live = await open(viewer);
    live.res.pause(); // the client stops reading
    await until(() => pulled > 3);
    try {
      // Socket buffers fill up, then pulling stops: two windows show no growth.
      let last = -1;
      for (let i = 0; i < 40 && pulled !== last; i++) {
        last = pulled;
        await new Promise((r) => setTimeout(r, 100));
      }
      expect(pulled).toBe(last);
      const stalled = pulled;
      await new Promise((r) => setTimeout(r, 200));
      expect(pulled).toBe(stalled);
      // Reading again resumes the stream.
      live.res.resume();
      await until(() => pulled > stalled);
    } finally {
      live.req.destroy();
    }
  });
});

describe('access', () => {
  beforeEach(() => mockStream([{ type: 'end', reason: 'completed' }]));

  it.each(['viewer', 'operator', 'admin'] as const)('lets %s read', async (role) => {
    const user = await h.user(role);
    const live = await open(user);
    expect(live.res.statusCode).toBe(200);
    await live.ended;
  });

  it('answers 401 without a session', async () => {
    const live = await open(undefined);
    expect(live.res.statusCode).toBe(401);
    await live.ended;
    expect(executor.streamContainerLogs).not.toHaveBeenCalled();
  });

  it.each([
    '?tail=-1',
    '?tail=5001',
    '?tail=abc',
    '?tail=1.5',
    '?since=-1',
    '?since=4102444801',
    '?since=x',
    '?follow=maybe',
    '?unknown=1',
  ])('answers 400 for %s before opening the stream', async (query) => {
    const viewer = await h.user('viewer');
    const live = await open(viewer, path + query);
    expect(live.res.statusCode).toBe(400);
    await live.ended;
    expect(executor.streamContainerLogs).not.toHaveBeenCalled();
  });

  it('answers 400 for invalid host and id', async () => {
    const viewer = await h.user('viewer');
    for (const url of [
      '/api/docker/hosts/-bad/containers/aaa111/logs',
      '/api/docker/hosts/local/containers/-x/logs',
      `/api/docker/hosts/local/containers/${'a'.repeat(129)}/logs`,
    ]) {
      const live = await open(viewer, url);
      expect(live.res.statusCode, url).toBe(400);
      await live.ended;
    }
    expect(executor.streamContainerLogs).not.toHaveBeenCalled();
  });

  it.each([
    ['not_found', 404],
    ['forbidden', 403],
    ['upstream_unavailable', 502],
  ])('answers %s before the first frame as a JSON error', async (code, status) => {
    const viewer = await h.user('viewer');
    executor.streamContainerLogs.mockRejectedValue(new ExecutorActionError(code));
    const live = await open(viewer);
    expect(live.res.statusCode).toBe(status);
    expect(live.res.headers['content-type']).toContain('application/json');
    await live.ended;
    expect(live.text()).not.toContain('event:');
  });
});

describe('limits', () => {
  it('refuses streams over the per-session limit with 429 before the upstream is opened', async () => {
    const viewer = await h.user('viewer');
    mockStream([], { hang: true });
    const open4: Live[] = [];
    for (let i = 0; i < MAX_LOG_STREAMS_PER_SESSION; i++) open4.push(await open(viewer));
    const calls = executor.streamContainerLogs.mock.calls.length;
    const refused = await open(viewer);
    expect(refused.res.statusCode).toBe(429);
    await refused.ended;
    expect(executor.streamContainerLogs.mock.calls.length).toBe(calls);
    // Closing one frees a slot.
    open4[0]!.req.destroy();
    let status = 429;
    for (let i = 0; i < 200 && status === 429; i++) {
      await new Promise((r) => setTimeout(r, 10));
      const retry = await open(viewer);
      status = retry.res.statusCode ?? 0;
      retry.req.destroy();
    }
    expect(status).toBe(200);
    for (const live of open4) live.req.destroy();
  });

  it('refuses streams over the global limit', async () => {
    mockStream([], { hang: true });
    const lives: Live[] = [];
    const users: TestUser[] = [];
    for (let i = 0; i < MAX_LOG_STREAMS_GLOBAL / MAX_LOG_STREAMS_PER_SESSION; i++) {
      users.push(await h.user('viewer', `viewer${i}`));
    }
    for (const user of users) {
      for (let i = 0; i < MAX_LOG_STREAMS_PER_SESSION; i++) lives.push(await open(user));
    }
    const extra = await h.user('viewer', 'extra');
    const refused = await open(extra);
    expect(refused.res.statusCode).toBe(429);
    for (const live of lives) live.req.destroy();
  });
});
