import { request as httpRequest, type ClientRequest, type IncomingMessage } from 'node:http';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { AuditHarness, type TestUser } from '../audit/test-support.js';
import { DockerModule } from '../docker/docker.module.js';
import { ExecutorActionError, ExecutorClient, type LogFrame } from '../executor/executor.client.js';
import { HEARTBEAT_INTERVAL_MS, MAX_STREAM_MS } from '../streams/log-pump.js';
import {
  MAX_LOG_STREAMS_GLOBAL,
  MAX_LOG_STREAMS_PER_SESSION,
} from '../streams/log-stream-limiter.js';
import { PLUGIN_SPAWNER } from './plugin-process.js';
import { PluginsModule } from './plugins.module.js';
import { FakeSpawner, listerManifest, PluginFixture } from './test-support.js';

const SENTINEL = 'SENTINEL-logline-secret-77ab';
const executor = { streamContainerLogs: vi.fn() };

let h: AuditHarness;
let fixture: PluginFixture;
let spawner: FakeSpawner;
let admin: TestUser;

beforeEach(async () => {
  executor.streamContainerLogs.mockReset();
  spawner = new FakeSpawner();
  fixture = new PluginFixture();
  fixture.write('lister', listerManifest());
  h = await new AuditHarness().start({
    imports: [PluginsModule, DockerModule],
    env: { ORVO_PLUGINS_DIR: fixture.pluginsDir },
    configure: (builder) =>
      builder
        .overrideProvider(PLUGIN_SPAWNER)
        .useValue(spawner)
        .overrideProvider(ExecutorClient)
        .useValue(executor),
  });
  admin = await h.user('admin');
});
afterEach(async () => {
  vi.useRealTimers();
  await h.stop();
  fixture.cleanup();
});

async function enableLister(): Promise<void> {
  await h.send('POST', '/api/plugins/lister/approve', {
    as: admin,
    body: { permissions: ['resources.read', 'executor.invoke'] },
  });
  await h.send('POST', '/api/plugins/lister/enable', { as: admin, body: {} });
  for (let i = 0; i < 400; i++) {
    const res = await h.send('GET', '/api/plugin-registry/plugins', { as: admin });
    if (res.body.plugins?.some((p: { runtime: string }) => p.runtime === 'running')) return;
    await new Promise((r) => setTimeout(r, 5));
  }
  throw new Error('plugin did not start');
}

const path = '/api/resources/docker.container/local:aaa111/logs';
const legacy = '/api/docker/hosts/local/containers/aaa111/logs';
const logFrame = (line: string): LogFrame => ({ type: 'log', stream: 'stdout', ts: 't1', line });

function untilAbort(signal: AbortSignal): Promise<void> {
  return new Promise((resolve) => {
    if (signal.aborted) resolve();
    else signal.addEventListener('abort', () => resolve(), { once: true });
  });
}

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
  return items.filter((i) => i.action.startsWith('plugin.resource_logs'));
}

describe('gate', () => {
  it('answers 404 before the limiter while the plugin is not enabled', async () => {
    const viewer = await h.user('viewer');
    mockStream([{ type: 'end', reason: 'completed' }]);
    const live = await open(viewer);
    expect(live.res.statusCode).toBe(404);
    await live.ended;
    expect(executor.streamContainerLogs).not.toHaveBeenCalled();
  });

  it('answers 404 again after the plugin is disabled', async () => {
    const viewer = await h.user('viewer');
    mockStream([{ type: 'end', reason: 'completed' }]);
    await enableLister();
    const ok = await open(viewer);
    expect(ok.res.statusCode).toBe(200);
    await ok.ended;
    await h.send('POST', '/api/plugins/lister/disable', { as: admin, body: {} });
    const live = await open(viewer);
    expect(live.res.statusCode).toBe(404);
    await live.ended;
  });

  it('answers 404 for kinds without a stream action, also when a plugin declares them', async () => {
    const viewer = await h.user('viewer');
    await enableLister();
    const live = await open(viewer, '/api/resources/fake.item/a1/logs');
    expect(live.res.statusCode).toBe(404);
    await live.ended;
    const bad = await open(viewer, '/api/resources/docker.container/nocolon/logs');
    expect(bad.res.statusCode).toBe(404);
    await bad.ended;
    const invalid = await open(viewer, '/api/resources/docker.container/..%2Fx/logs');
    expect(invalid.res.statusCode).toBe(400);
    await invalid.ended;
    expect(executor.streamContainerLogs).not.toHaveBeenCalled();
  });

  it('answers 401 without a session', async () => {
    await enableLister();
    const live = await open(undefined);
    expect(live.res.statusCode).toBe(401);
    await live.ended;
  });
});

describe('stream', () => {
  beforeEach(enableLister);

  it('lets a viewer read, forwards frames and audits metadata only', async () => {
    const viewer = await h.user('viewer');
    mockStream([logFrame(SENTINEL), { type: 'end', reason: 'completed' }]);
    const live = await open(viewer, `${path}?tail=7`);
    expect(live.res.statusCode).toBe(200);
    expect(live.res.headers['content-type']).toContain('text/event-stream');
    await live.ended;
    expect(events(live.text())).toEqual([
      { event: 'log', data: { stream: 'stdout', ts: 't1', line: SENTINEL } },
      { event: 'end', data: { reason: 'completed' } },
    ]);
    expect(executor.streamContainerLogs).toHaveBeenCalledWith(
      expect.objectContaining({ id: viewer.id }),
      'local',
      { id: 'aaa111', follow: false, tail: 7, since: undefined },
      expect.any(AbortSignal),
    );
    let entries = await auditEntries();
    for (let i = 0; i < 200 && entries.length < 2; i++) {
      await new Promise((r) => setTimeout(r, 5));
      entries = await auditEntries();
    }
    const byAction = Object.fromEntries(entries.map((e) => [e.action, e]));
    const start = byAction['plugin.resource_logs_start']!;
    const end = byAction['plugin.resource_logs_end']!;
    expect([start.targetType, start.targetId, start.actorUserId, start.outcome]).toEqual([
      'docker.container',
      'local:aaa111',
      viewer.id,
      'success',
    ]);
    expect(end.details).toMatchObject({ reason: 'completed', frames: 1, bytes: SENTINEL.length });
    expect(JSON.stringify(entries)).not.toContain(SENTINEL);
    expect(h.logs.join('\n')).not.toContain(SENTINEL);
  });

  it('sends an error event with a fixed code', async () => {
    const viewer = await h.user('viewer');
    mockStream([logFrame('one')], { error: new ExecutorActionError('upstream_error') });
    const live = await open(viewer);
    await live.ended;
    expect(events(live.text()).at(-1)).toEqual({
      event: 'error',
      data: { code: 'upstream_error' },
    });
  });

  it('releases the limiter slot when the client disconnects', async () => {
    const viewer = await h.user('viewer');
    const seen: { signal?: AbortSignal; returned?: boolean } = {};
    mockStream([], { hang: true }, seen);
    const lives: Live[] = [];
    for (let i = 0; i < MAX_LOG_STREAMS_PER_SESSION; i++) lives.push(await open(viewer));
    expect((await open(viewer)).res.statusCode).toBe(429);
    lives[0]!.req.destroy();
    let status = 429;
    for (let i = 0; i < 200 && status === 429; i++) {
      await new Promise((r) => setTimeout(r, 10));
      const retry = await open(viewer);
      status = retry.res.statusCode ?? 0;
      retry.req.destroy();
    }
    expect(status).toBe(200);
    for (const live of lives) live.req.destroy();
  });
});

describe('timers', () => {
  beforeEach(async () => {
    await enableLister();
    vi.useFakeTimers({ toFake: ['setInterval', 'clearInterval', 'setTimeout', 'clearTimeout'] });
  });

  it('sends heartbeats and ends with reason timeout after five minutes', async () => {
    const viewer = await h.user('viewer');
    const seen: { signal?: AbortSignal; returned?: boolean } = {};
    mockStream([logFrame('one')], { hang: true }, seen);
    const live = await open(viewer);
    await until(() => live.text().includes('event: log'));
    await vi.advanceTimersByTimeAsync(HEARTBEAT_INTERVAL_MS);
    await until(() => live.text().includes(': ping\n\n'));
    await vi.advanceTimersByTimeAsync(MAX_STREAM_MS);
    await live.ended;
    expect(events(live.text()).at(-1)).toEqual({ event: 'end', data: { reason: 'timeout' } });
    await until(() => seen.returned === true);
  });
});

describe('shared limiter', () => {
  beforeEach(enableLister);

  it('counts the legacy Docker route and the resource route together', async () => {
    const viewer = await h.user('viewer');
    mockStream([], { hang: true });
    const lives: Live[] = [];
    for (let i = 0; i < MAX_LOG_STREAMS_PER_SESSION; i++) {
      lives.push(await open(viewer, i % 2 === 0 ? legacy : path));
    }
    expect((await open(viewer, legacy)).res.statusCode).toBe(429);
    expect((await open(viewer, path)).res.statusCode).toBe(429);
    for (const live of lives) live.req.destroy();
  });

  it('shares the global limit across both routes', async () => {
    mockStream([], { hang: true });
    const lives: Live[] = [];
    for (let u = 0; u < MAX_LOG_STREAMS_GLOBAL / MAX_LOG_STREAMS_PER_SESSION; u++) {
      const user = await h.user('viewer', `viewer${u}`);
      for (let i = 0; i < MAX_LOG_STREAMS_PER_SESSION; i++) {
        lives.push(await open(user, u % 2 === 0 ? legacy : path));
      }
    }
    const extra = await h.user('viewer', 'extra');
    expect((await open(extra, path)).res.statusCode).toBe(429);
    expect((await open(extra, legacy)).res.statusCode).toBe(429);
    for (const live of lives) live.req.destroy();
  });
});
