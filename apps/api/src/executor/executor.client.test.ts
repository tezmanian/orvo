import 'reflect-metadata';
import { type KeyObject, generateKeyPairSync, sign, X509Certificate } from 'node:crypto';
import { mkdtempSync, writeFileSync } from 'node:fs';
import { type Server, createServer } from 'node:https';
import type { ServerResponse } from 'node:http';
import type { AddressInfo } from 'node:net';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { afterEach, describe, expect, it } from 'vitest';
import type { AppConfig } from '../config/config.js';
import { ExecutorActionError, ExecutorClient, ExecutorClientError } from './executor.client.js';

// --- minimal DER encoder to create throw-away test certificates -------------
// Node has no certificate generation API and the API must not gain a
// dependency for tests, so the few X.509 structures needed are built by hand.

const der = (tag: number, ...parts: Buffer[]): Buffer => {
  const body = Buffer.concat(parts);
  const len =
    body.length < 0x80
      ? Buffer.from([body.length])
      : body.length < 0x100
        ? Buffer.from([0x81, body.length])
        : Buffer.from([0x82, body.length >> 8, body.length & 0xff]);
  return Buffer.concat([Buffer.from([tag]), len, body]);
};
const seq = (...p: Buffer[]) => der(0x30, ...p);
const set = (...p: Buffer[]) => der(0x31, ...p);
const oid = (...bytes: number[]) => der(0x06, Buffer.from(bytes));
const utf8 = (s: string) => der(0x0c, Buffer.from(s));
const utcTime = (d: Date) =>
  der(0x17, Buffer.from(d.toISOString().replace(/[-:T]/g, '').slice(2, 14) + 'Z'));
const OID_ECDSA_SHA256 = oid(0x2a, 0x86, 0x48, 0xce, 0x3d, 0x04, 0x03, 0x02);
const name = (cn: string) => seq(set(seq(oid(0x55, 0x04, 0x03), utf8(cn))));
const ext = (id: Buffer, value: Buffer, critical = false) =>
  seq(id, ...(critical ? [der(0x01, Buffer.from([0xff]))] : []), der(0x04, value));
const extBasic = (ca: boolean) =>
  ext(oid(0x55, 0x1d, 0x13), seq(...(ca ? [der(0x01, Buffer.from([0xff]))] : [])), true);
const extEku = (kind: 1 | 2) =>
  ext(oid(0x55, 0x1d, 0x25), seq(oid(0x2b, 0x06, 0x01, 0x05, 0x05, 0x07, 0x03, kind)));
const extSan = () =>
  ext(
    oid(0x55, 0x1d, 0x11),
    seq(der(0x82, Buffer.from('localhost')), der(0x87, Buffer.from([127, 0, 0, 1]))),
  );

interface Identity {
  key: KeyObject;
  certPem: string;
  keyPem: string;
}

let serialCounter = 1;

function issue(
  cn: string,
  kind: 'ca' | 'server' | 'client',
  issuer?: { cn: string; key: KeyObject },
): Identity {
  const { privateKey, publicKey } = generateKeyPairSync('ec', { namedCurve: 'P-256' });
  const now = Date.now();
  const extensions =
    kind === 'ca'
      ? [extBasic(true)]
      : kind === 'server'
        ? [extBasic(false), extEku(1), extSan()]
        : [extBasic(false), extEku(2)];
  const tbs = seq(
    der(0xa0, der(0x02, Buffer.from([2]))),
    der(0x02, Buffer.from([serialCounter++])),
    seq(OID_ECDSA_SHA256),
    name(issuer?.cn ?? cn),
    seq(utcTime(new Date(now - 3_600_000)), utcTime(new Date(now + 86_400_000))),
    name(cn),
    publicKey.export({ type: 'spki', format: 'der' }),
    der(0xa3, seq(...extensions)),
  );
  const signature = sign('sha256', tbs, { key: issuer?.key ?? privateKey, dsaEncoding: 'der' });
  const cert = seq(tbs, seq(OID_ECDSA_SHA256), der(0x03, Buffer.from([0]), signature));
  const certPem = `-----BEGIN CERTIFICATE-----\n${cert
    .toString('base64')
    .replace(/(.{64})/g, '$1\n')}\n-----END CERTIFICATE-----\n`;
  // Self-check: Node must be able to parse what was built.
  new X509Certificate(certPem);
  return {
    key: privateKey,
    certPem,
    keyPem: privateKey.export({ type: 'pkcs8', format: 'pem' }).toString(),
  };
}

function pki() {
  const ca = issue('Test CA', 'ca');
  const caRef = { cn: 'Test CA', key: ca.key };
  return {
    ca,
    server: issue('executor', 'server', caRef),
    client: issue('orvo-api', 'client', caRef),
  };
}

// --- tests -------------------------------------------------------------------

const cleanup: Array<() => void> = [];
afterEach(() => {
  while (cleanup.length > 0) cleanup.pop()?.();
});

function writeFiles(files: { cert: string; key: string; ca: string }): AppConfig {
  const dir = mkdtempSync(join(tmpdir(), 'orvo-exec-'));
  const paths = {
    executorClientCert: join(dir, 'api-client.crt'),
    executorClientKey: join(dir, 'api-client.key'),
    executorCaCert: join(dir, 'ca.crt'),
  };
  writeFileSync(paths.executorClientCert, files.cert);
  writeFileSync(paths.executorClientKey, files.key, { mode: 0o600 });
  writeFileSync(paths.executorCaCert, files.ca);
  return {
    host: '127.0.0.1',
    port: 4000,
    dataDir: dir,
    pluginsDir: join(dir, 'plugins'),
    databaseUrl: `file:${dir}/orvo.db`,
    webOrigin: 'http://127.0.0.1:3000',
    cookieSecure: true,
    sessionIdleMs: 30 * 60_000,
    sessionMaxMs: 12 * 3_600_000,
    setupTokenTtlMs: 60 * 60_000,
    auditRetentionMs: 365 * 86_400_000,
    executorUrl: 'https://127.0.0.1:1',
    ...paths,
  };
}

async function startMockExecutor(
  material: ReturnType<typeof pki>,
  seen: string[],
  maxVersion?: 'TLSv1.2',
): Promise<string> {
  const server: Server = createServer(
    {
      key: material.server.keyPem,
      cert: material.server.certPem,
      ca: material.ca.certPem,
      requestCert: true,
      rejectUnauthorized: true,
      ...(maxVersion ? { maxVersion } : { minVersion: 'TLSv1.3' as const }),
    },
    (req, res) => {
      const peer = req.socket as unknown as { getPeerCertificate(): { subject?: { CN?: string } } };
      seen.push(`${req.method} ${req.url} CN=${peer.getPeerCertificate().subject?.CN}`);
      res.setHeader('Content-Type', 'application/json');
      res.end(JSON.stringify({ status: 'ok', service: 'executor', version: 'test' }));
    },
  );
  await new Promise<void>((resolve) => server.listen(0, '127.0.0.1', resolve));
  cleanup.push(() => {
    server.closeAllConnections();
    server.close();
  });
  return `https://127.0.0.1:${(server.address() as AddressInfo).port}`;
}

describe('ExecutorClient', () => {
  it('talks to the executor with the configured client certificate, key and CA', async () => {
    const material = pki();
    const seen: string[] = [];
    const config = {
      ...writeFiles({
        cert: material.client.certPem,
        key: material.client.keyPem,
        ca: material.ca.certPem,
      }),
      executorUrl: await startMockExecutor(material, seen),
    };
    const client = new ExecutorClient(config);
    cleanup.push(() => client.onModuleDestroy());

    await expect(client.health()).resolves.toEqual({
      status: 'ok',
      service: 'executor',
      version: 'test',
    });
    expect(seen).toEqual(['GET /health CN=orvo-api']);
  });

  it('does not trust servers signed by another CA', async () => {
    const material = pki();
    const other = pki();
    const config = {
      ...writeFiles({
        cert: material.client.certPem,
        key: material.client.keyPem,
        ca: other.ca.certPem, // not the CA that signed the mock server
      }),
      executorUrl: await startMockExecutor(material, []),
    };
    const client = new ExecutorClient(config);
    cleanup.push(() => client.onModuleDestroy());
    await expect(client.health()).rejects.toThrow();
  });

  it('requires TLS 1.3', async () => {
    const material = pki();
    const config = {
      ...writeFiles({
        cert: material.client.certPem,
        key: material.client.keyPem,
        ca: material.ca.certPem,
      }),
      executorUrl: await startMockExecutor(material, [], 'TLSv1.2'),
    };
    const client = new ExecutorClient(config);
    cleanup.push(() => client.onModuleDestroy());
    await expect(client.health()).rejects.toThrow();
  });

  it('fails fast with a readable message when a file is missing, without leaking key material', () => {
    const material = pki();
    const config = writeFiles({
      cert: material.client.certPem,
      key: material.client.keyPem,
      ca: material.ca.certPem,
    });
    const missing = { ...config, executorClientKey: join(config.dataDir, 'nope.key') };
    let message = '';
    try {
      new ExecutorClient(missing);
    } catch (error) {
      expect(error).toBeInstanceOf(ExecutorClientError);
      message = (error as Error).message;
    }
    expect(message).toContain('ORVO_EXECUTOR_CLIENT_KEY');
    expect(message).toContain('nope.key');
    expect(message).toContain('ENOENT');
    expect(message).not.toContain('PRIVATE KEY');
  });

  it('exposes only narrow typed methods, no generic request', () => {
    const methods = Object.getOwnPropertyNames(ExecutorClient.prototype).filter(
      (m) => m !== 'constructor' && !m.startsWith('#'),
    );
    expect(
      methods.filter(
        (m) =>
          ![
            'health',
            'onModuleDestroy',
            'getJson',
            'postJson',
            'postStream',
            'streamContainerLogs',
            'runAction',
            'createCredential',
            'replaceCredential',
            'deleteCredential',
            'listCredentials',
            'createAgentToken',
            'listAgents',
            'revokeAgent',
            'listHosts',
            'hostInfo',
            'listContainers',
            'inspectContainer',
            'requestConfirmation',
            'startContainer',
            'stopContainer',
            'restartContainer',
            'listUnifiSites',
            'listUnifiDevices',
            'listUnifiClients',
            'requestUnifiRestartConfirmation',
            'restartUnifiDevice',
          ].includes(m),
      ),
    ).toEqual([]);
  });
});

describe('ExecutorClient credential actions', () => {
  const actor = { id: 'user-1', role: 'admin' };
  const SENTINEL = 'SENTINEL-secret-9f3a';
  const meta = {
    id: 'abc',
    type: 'proxmox.token',
    name: 'pve',
    created: '2026-01-01T00:00:00Z',
    updated: '2026-01-01T00:00:00Z',
  };

  interface Seen {
    path: string;
    body: Record<string, unknown>;
  }

  async function start(
    reply: (seen: Seen) => { status: number; body: unknown } | { raw: string },
  ): Promise<{ client: ExecutorClient; seen: Seen[] }> {
    const material = pki();
    const seen: Seen[] = [];
    const server: Server = createServer(
      {
        key: material.server.keyPem,
        cert: material.server.certPem,
        ca: material.ca.certPem,
        requestCert: true,
        rejectUnauthorized: true,
        minVersion: 'TLSv1.3',
      },
      (req, res) => {
        const chunks: Buffer[] = [];
        req.on('data', (c: Buffer) => chunks.push(c));
        req.on('end', () => {
          const entry = {
            path: `${req.method} ${req.url}`,
            body: JSON.parse(Buffer.concat(chunks).toString('utf8')) as Record<string, unknown>,
          };
          seen.push(entry);
          const out = reply(entry);
          res.setHeader('Content-Type', 'application/json');
          if ('raw' in out) {
            res.end(out.raw);
          } else {
            res.statusCode = out.status;
            res.end(JSON.stringify(out.body));
          }
        });
      },
    );
    await new Promise<void>((resolve) => server.listen(0, '127.0.0.1', resolve));
    cleanup.push(() => {
      server.closeAllConnections();
      server.close();
    });
    const config = {
      ...writeFiles({
        cert: material.client.certPem,
        key: material.client.keyPem,
        ca: material.ca.certPem,
      }),
      executorUrl: `https://127.0.0.1:${(server.address() as AddressInfo).port}`,
    };
    const client = new ExecutorClient(config);
    cleanup.push(() => client.onModuleDestroy());
    return { client, seen };
  }

  it('sends the create envelope and validates the metadata', async () => {
    const { client, seen } = await start(() => ({ status: 200, body: { result: meta } }));
    await expect(
      client.createCredential(actor, { type: 'proxmox.token', name: 'pve', secret: SENTINEL }),
    ).resolves.toEqual(meta);
    expect(seen).toEqual([
      {
        path: 'POST /actions',
        body: {
          user: 'user-1',
          role: 'admin',
          action: 'credentials.entry.create',
          target: 'proxmox.token',
          params: { name: 'pve', secret: SENTINEL },
        },
      },
    ]);
  });

  it('sends replace and list envelopes', async () => {
    const { client, seen } = await start((s) =>
      s.body.action === 'credentials.entry.list'
        ? { status: 200, body: { result: { entries: [meta] } } }
        : { status: 200, body: { result: meta } },
    );
    await client.replaceCredential(actor, 'abc', SENTINEL);
    await expect(client.listCredentials(actor)).resolves.toEqual([meta]);
    expect(seen.map((s) => s.body)).toEqual([
      {
        user: 'user-1',
        role: 'admin',
        action: 'credentials.entry.replace',
        target: 'abc',
        params: { secret: SENTINEL },
      },
      { user: 'user-1', role: 'admin', action: 'credentials.entry.list', target: 'all' },
    ]);
  });

  it('requests a confirmation token before deleting and sends it with the action', async () => {
    const { client, seen } = await start((s) =>
      s.path === 'POST /confirmations'
        ? { status: 200, body: { token: 'tok-1', expiresAt: 'x' } }
        : { status: 200, body: { result: { deleted: true } } },
    );
    await expect(client.deleteCredential(actor, 'abc')).resolves.toBeUndefined();
    expect(seen).toEqual([
      {
        path: 'POST /confirmations',
        body: { user: 'user-1', role: 'admin', action: 'credentials.entry.delete', target: 'abc' },
      },
      {
        path: 'POST /actions',
        body: {
          user: 'user-1',
          role: 'admin',
          action: 'credentials.entry.delete',
          target: 'abc',
          confirmationToken: 'tok-1',
        },
      },
    ]);
  });

  it('maps executor errors to fixed text without echoing the executor message', async () => {
    const { client } = await start(() => ({
      status: 422,
      body: { error: { code: 'invalid_params', message: `bad ${SENTINEL}` } },
    }));
    const error = await client
      .createCredential(actor, { type: 'proxmox.token', name: 'pve', secret: SENTINEL })
      .catch((e: unknown) => e);
    expect(error).toBeInstanceOf(ExecutorActionError);
    const failure = error as ExecutorActionError;
    expect([failure.status, failure.code]).toEqual([400, 'invalid_params']);
    expect(failure.message).not.toContain(SENTINEL);
    expect(JSON.stringify(failure)).not.toContain(SENTINEL);
  });

  it.each([
    ['not_found', 404, 404],
    ['upstream_timeout', 504, 504],
    ['upstream_error', 502, 502],
    ['confirmation_invalid', 403, 409],
    ['made_up_code', 500, 502],
  ])('maps executor code %s to HTTP %i -> %i', async (code, executorStatus, status) => {
    const { client } = await start(() => ({
      status: executorStatus,
      body: { error: { code, message: 'x' } },
    }));
    await expect(client.listCredentials(actor)).rejects.toMatchObject({ status });
  });

  it('rejects malformed or unexpected replies as upstream_error', async () => {
    const garbage = await start(() => ({ raw: 'not json' }));
    await expect(garbage.client.listCredentials(actor)).rejects.toMatchObject({
      code: 'upstream_error',
      status: 502,
    });
    const wrongShape = await start(() => ({ status: 200, body: { result: { entries: [{}] } } }));
    await expect(wrongShape.client.listCredentials(actor)).rejects.toMatchObject({
      code: 'upstream_error',
    });
  });

  it('sends the agent token and list envelopes and validates the answers', async () => {
    const token = { name: 'host-a', token: 'tok-secret', expiresAt: '2026-01-01T00:15:00Z' };
    const agents = {
      agents: [
        { id: 'a'.repeat(32), name: 'h', status: 'revoked', enrolledAt: 'x', revokedAt: 'y' },
      ],
      openTokens: 2,
    };
    const { client, seen } = await start((s) =>
      s.body.action === 'agents.agent.list'
        ? { status: 200, body: { result: agents } }
        : { status: 200, body: { result: token } },
    );
    await expect(client.createAgentToken(actor, 'host-a')).resolves.toEqual(token);
    await expect(client.listAgents(actor)).resolves.toEqual(agents);
    expect(seen.map((s) => s.body)).toEqual([
      {
        user: 'user-1',
        role: 'admin',
        action: 'agents.token.create',
        target: 'all',
        params: { name: 'host-a' },
      },
      { user: 'user-1', role: 'admin', action: 'agents.agent.list', target: 'all' },
    ]);
  });

  it('requests a confirmation token before revoking an agent', async () => {
    const id = 'b'.repeat(32);
    const { client, seen } = await start((s) =>
      s.path === 'POST /confirmations'
        ? { status: 200, body: { token: 'tok-1', expiresAt: 'x' } }
        : { status: 200, body: { result: { revoked: true } } },
    );
    await expect(client.revokeAgent(actor, id)).resolves.toBeUndefined();
    expect(seen).toEqual([
      {
        path: 'POST /confirmations',
        body: { user: 'user-1', role: 'admin', action: 'agents.agent.revoke', target: id },
      },
      {
        path: 'POST /actions',
        body: {
          user: 'user-1',
          role: 'admin',
          action: 'agents.agent.revoke',
          target: id,
          confirmationToken: 'tok-1',
        },
      },
    ]);
  });

  it('fails closed on unexpected agent answers and maps errors without the token', async () => {
    const bad = await start(() => ({ status: 200, body: { result: { name: 'a', token: '' } } }));
    await expect(bad.client.createAgentToken(actor, 'a')).rejects.toMatchObject({
      code: 'upstream_error',
    });
    const badStatus = await start(() => ({
      status: 200,
      body: {
        result: {
          agents: [{ id: 'x', name: 'n', status: 'weird', enrolledAt: 'e' }],
          openTokens: 0,
        },
      },
    }));
    await expect(badStatus.client.listAgents(actor)).rejects.toMatchObject({
      code: 'upstream_error',
    });
    const denied = await start(() => ({
      status: 403,
      body: { error: { code: 'forbidden', message: `no ${SENTINEL}` } },
    }));
    const error = await denied.client.createAgentToken(actor, 'a').catch((e: unknown) => e);
    expect(error).toMatchObject({ status: 403, code: 'forbidden' });
    expect(JSON.stringify(error)).not.toContain(SENTINEL);
    const notRevoked = await start((s) =>
      s.path === 'POST /confirmations'
        ? { status: 200, body: { token: 't' } }
        : { status: 200, body: { result: { revoked: false } } },
    );
    await expect(notRevoked.client.revokeAgent(actor, 'c'.repeat(32))).rejects.toMatchObject({
      code: 'upstream_error',
    });
  });

  it('reports an unreachable executor as upstream_unavailable', async () => {
    const material = pki();
    const client = new ExecutorClient(
      writeFiles({
        cert: material.client.certPem,
        key: material.client.keyPem,
        ca: material.ca.certPem,
      }),
    );
    cleanup.push(() => client.onModuleDestroy());
    await expect(client.listCredentials(actor)).rejects.toMatchObject({
      code: 'upstream_unavailable',
    });
  });

  it('refuses to send a request larger than 128 KiB', async () => {
    const { client, seen } = await start(() => ({ status: 200, body: { result: meta } }));
    await expect(
      client.createCredential(actor, {
        type: 'kubeconfig',
        name: 'k',
        secret: 'a'.repeat(129 * 1024),
      }),
    ).rejects.toMatchObject({ code: 'invalid_params' });
    expect(seen).toEqual([]);
  });
});

describe('ExecutorClient docker actions', () => {
  const actor = { id: 'user-2', role: 'operator' };
  const TOKEN = 'TOKEN-confirm-77aa';

  interface Seen {
    path: string;
    body: Record<string, unknown>;
  }

  async function start(
    reply: (seen: Seen) => { status: number; body: unknown } | { raw: string },
  ): Promise<{ client: ExecutorClient; seen: Seen[] }> {
    const material = pki();
    const seen: Seen[] = [];
    const server: Server = createServer(
      {
        key: material.server.keyPem,
        cert: material.server.certPem,
        ca: material.ca.certPem,
        requestCert: true,
        rejectUnauthorized: true,
        minVersion: 'TLSv1.3',
      },
      (req, res) => {
        const chunks: Buffer[] = [];
        req.on('data', (c: Buffer) => chunks.push(c));
        req.on('end', () => {
          const entry = {
            path: `${req.method} ${req.url}`,
            body: JSON.parse(Buffer.concat(chunks).toString('utf8')) as Record<string, unknown>,
          };
          seen.push(entry);
          const out = reply(entry);
          res.setHeader('Content-Type', 'application/json');
          if ('raw' in out) {
            res.end(out.raw);
          } else {
            res.statusCode = out.status;
            res.end(JSON.stringify(out.body));
          }
        });
      },
    );
    await new Promise<void>((resolve) => server.listen(0, '127.0.0.1', resolve));
    cleanup.push(() => {
      server.closeAllConnections();
      server.close();
    });
    const config = {
      ...writeFiles({
        cert: material.client.certPem,
        key: material.client.keyPem,
        ca: material.ca.certPem,
      }),
      executorUrl: `https://127.0.0.1:${(server.address() as AddressInfo).port}`,
    };
    const client = new ExecutorClient(config);
    cleanup.push(() => client.onModuleDestroy());
    return { client, seen };
  }

  const summary = {
    id: 'aaa111',
    name: 'web',
    image: 'nginx:1.27',
    state: 'running',
    status: 'Up 2 hours',
    created: '2026-01-01T00:00:00Z',
    ports: null,
    labels: null,
  };
  const detail = {
    id: 'aaa111',
    name: 'web',
    image: 'nginx:1.27',
    created: '2026-01-01T00:00:00Z',
    state: { status: 'running', running: true, paused: false, restarting: false, exitCode: 0 },
    restartPolicy: { name: 'no', maximumRetryCount: 0 },
    ports: [],
    mounts: [],
    networks: [],
    labels: {},
  };
  const verbResult = { id: 'aaa111', action: 'start', state: 'running' };

  it('lists hosts with the fixed placeholder target', async () => {
    const { client, seen } = await start(() => ({
      status: 200,
      body: { result: { hosts: [{ name: 'local' }, { name: 'nas' }] } },
    }));
    await expect(client.listHosts(actor)).resolves.toEqual([{ name: 'local' }, { name: 'nas' }]);
    expect(seen).toEqual([
      {
        path: 'POST /actions',
        body: { user: 'user-2', role: 'operator', action: 'docker.host.list', target: '_hosts' },
      },
    ]);
  });

  it('sends host info, list and inspect envelopes and validates the results', async () => {
    const info = {
      name: 'local',
      serverVersion: '27',
      apiVersion: '1.46',
      os: 'Debian',
      osType: 'linux',
      architecture: 'x86_64',
      kernelVersion: '6.1',
      cpus: 4,
      memoryBytes: 1024,
      containers: { total: 1, running: 1, paused: 0, stopped: 0 },
      images: 3,
    };
    const replies = [info, { containers: [summary] }, detail];
    const { client, seen } = await start(() => ({
      status: 200,
      body: { result: replies.shift() },
    }));
    await expect(client.hostInfo(actor, 'local')).resolves.toEqual(info);
    const list = await client.listContainers(actor, 'local', true);
    expect(list.containers).toEqual([{ ...summary, ports: [], labels: {} }]);
    await expect(client.inspectContainer(actor, 'local', 'aaa111')).resolves.toEqual(detail);
    expect(seen.map((s) => s.body)).toEqual([
      { user: 'user-2', role: 'operator', action: 'docker.host.info', target: 'local' },
      {
        user: 'user-2',
        role: 'operator',
        action: 'docker.container.list',
        target: 'local',
        params: { all: true },
      },
      {
        user: 'user-2',
        role: 'operator',
        action: 'docker.container.inspect',
        target: 'local',
        params: { id: 'aaa111' },
      },
    ]);
  });

  it('sends start without and stop/restart with a confirmation token', async () => {
    const { client, seen } = await start(() => ({ status: 200, body: { result: verbResult } }));
    await client.startContainer(actor, 'local', 'aaa111');
    await client.stopContainer(actor, 'local', 'aaa111', TOKEN);
    await client.restartContainer(actor, 'local', 'aaa111', TOKEN);
    expect(seen.map((s) => s.body)).toEqual([
      {
        user: 'user-2',
        role: 'operator',
        action: 'docker.container.start',
        target: 'local',
        params: { id: 'aaa111' },
      },
      {
        user: 'user-2',
        role: 'operator',
        action: 'docker.container.stop',
        target: 'local',
        params: { id: 'aaa111' },
        confirmationToken: TOKEN,
      },
      {
        user: 'user-2',
        role: 'operator',
        action: 'docker.container.restart',
        target: 'local',
        params: { id: 'aaa111' },
        confirmationToken: TOKEN,
      },
    ]);
  });

  it('requests a confirmation bound to the action, host and container', async () => {
    const { client, seen } = await start(() => ({
      status: 200,
      body: { token: TOKEN, expiresAt: '2026-01-01T00:01:00Z' },
    }));
    await expect(client.requestConfirmation(actor, 'stop', 'local', 'aaa111')).resolves.toEqual({
      token: TOKEN,
      expiresAt: '2026-01-01T00:01:00Z',
    });
    expect(seen).toEqual([
      {
        path: 'POST /confirmations',
        body: {
          user: 'user-2',
          role: 'operator',
          action: 'docker.container.stop',
          target: 'local',
          params: { id: 'aaa111' },
        },
      },
    ]);
  });

  it('rejects results that do not match the schema', async () => {
    const { client } = await start(() => ({ status: 200, body: { result: { containers: 'x' } } }));
    await expect(client.listContainers(actor, 'local', false)).rejects.toMatchObject({
      code: 'upstream_error',
    });
    await expect(client.startContainer(actor, 'local', 'aaa111')).rejects.toMatchObject({
      code: 'upstream_error',
    });
  });

  it.each([
    ['forbidden', 403, 403],
    ['not_found', 404, 404],
    ['confirmation_required', 409, 409],
    ['invalid_params', 400, 400],
    ['upstream_unavailable', 502, 502],
    ['upstream_timeout', 504, 504],
  ])('maps executor code %s to API status %i', async (code, executorStatus, status) => {
    const { client } = await start(() => ({
      status: executorStatus,
      body: { error: { code, message: `leak ${TOKEN}` } },
    }));
    const error = await client
      .stopContainer(actor, 'local', 'aaa111', TOKEN)
      .catch((e: unknown) => e);
    expect(error).toMatchObject({ status, code });
    expect(JSON.stringify(error)).not.toContain(TOKEN);
    expect((error as Error).message).not.toContain(TOKEN);
  });

  it('accepts container lists above 64 KiB but not above 2 MiB', async () => {
    const big = (n: number) => ({
      status: 200,
      body: { result: { containers: [{ ...summary, labels: { pad: 'x'.repeat(n) } }] } },
    });
    const ok = await start(() => big(200 * 1024));
    await expect(ok.client.listContainers(actor, 'local', true)).resolves.toBeDefined();
    const tooBig = await start(() => big(2 * 1024 * 1024 + 10));
    await expect(tooBig.client.listContainers(actor, 'local', true)).rejects.toMatchObject({
      code: 'upstream_error',
    });
  });

  it('keeps the 64 KiB limit for non-list docker actions', async () => {
    const { client } = await start(() => ({
      status: 200,
      body: { result: { ...detail, labels: { pad: 'x'.repeat(100 * 1024) } } },
    }));
    await expect(client.inspectContainer(actor, 'local', 'aaa111')).rejects.toMatchObject({
      code: 'upstream_error',
    });
  });
});

describe('ExecutorClient container log stream', () => {
  const actor = { id: 'user-3', role: 'viewer' };
  const SENTINEL = 'SENTINEL-logline-4f7b';
  const options = { id: 'aaa111', follow: true, tail: 20, since: 1700000000 };

  interface Upstream {
    body: Record<string, unknown>;
    url: string;
    res: ServerResponse;
    closed: Promise<void>;
  }

  async function start(
    handler: (upstream: Upstream) => void,
  ): Promise<{ client: ExecutorClient; seen: Upstream[] }> {
    const material = pki();
    const seen: Upstream[] = [];
    const server: Server = createServer(
      {
        key: material.server.keyPem,
        cert: material.server.certPem,
        ca: material.ca.certPem,
        requestCert: true,
        rejectUnauthorized: true,
        minVersion: 'TLSv1.3',
      },
      (req, res) => {
        const chunks: Buffer[] = [];
        req.on('data', (c: Buffer) => chunks.push(c));
        req.on('end', () => {
          const upstream: Upstream = {
            body: JSON.parse(Buffer.concat(chunks).toString('utf8')) as Record<string, unknown>,
            url: `${req.method} ${req.url}`,
            res,
            closed: new Promise((resolve) => res.on('close', resolve)),
          };
          seen.push(upstream);
          handler(upstream);
        });
      },
    );
    await new Promise<void>((resolve) => server.listen(0, '127.0.0.1', resolve));
    cleanup.push(() => {
      server.closeAllConnections();
      server.close();
    });
    const client = new ExecutorClient({
      ...writeFiles({
        cert: material.client.certPem,
        key: material.client.keyPem,
        ca: material.ca.certPem,
      }),
      executorUrl: `https://127.0.0.1:${(server.address() as AddressInfo).port}`,
    });
    cleanup.push(() => client.onModuleDestroy());
    return { client, seen };
  }

  const ndjson = (res: ServerResponse) =>
    res.writeHead(200, { 'Content-Type': 'application/x-ndjson' });

  async function collect(stream: AsyncGenerator<unknown>): Promise<unknown[]> {
    const out: unknown[] = [];
    for await (const frame of stream) out.push(frame);
    return out;
  }

  it('sends the logs action and yields frames across chunk boundaries and per-chunk lines', async () => {
    const { client, seen } = await start(({ res }) => {
      ndjson(res);
      const a = JSON.stringify({ stream: 'stdout', ts: 't1', line: 'one' });
      const b = JSON.stringify({ stream: 'stderr', line: 'two' });
      res.write(`${a.slice(0, 10)}`);
      setTimeout(() => {
        res.write(`${a.slice(10)}\n${b}\n{"end"`);
        setTimeout(() => res.end(':{"reason":"completed"}}\n'), 10);
      }, 10);
    });
    const stream = await client.streamContainerLogs(
      actor,
      'local',
      options,
      new AbortController().signal,
    );
    expect(await collect(stream)).toEqual([
      { type: 'log', stream: 'stdout', ts: 't1', line: 'one' },
      { type: 'log', stream: 'stderr', line: 'two' },
      { type: 'end', reason: 'completed' },
    ]);
    expect(seen[0]!.url).toBe('POST /actions/stream');
    expect(seen[0]!.body).toEqual({
      user: 'user-3',
      role: 'viewer',
      action: 'docker.container.logs',
      target: 'local',
      params: { id: 'aaa111', follow: true, tail: 20, since: 1700000000 },
    });
  });

  it('stops after the end frame', async () => {
    const { client } = await start(({ res }) => {
      ndjson(res);
      res.end('{"end":{"reason":"max_bytes"}}\n{"stream":"stdout","line":"late"}\n');
    });
    const stream = await client.streamContainerLogs(
      actor,
      'local',
      options,
      new AbortController().signal,
    );
    expect(await collect(stream)).toEqual([{ type: 'end', reason: 'max_bytes' }]);
  });

  it.each([
    ['an error frame', `{"error":{"code":"upstream_error"}}\n`],
    ['invalid JSON', `not json ${SENTINEL}\n`],
    ['an unknown frame shape', `{"foo":"${SENTINEL}"}\n`],
    ['a connection that ends without an end frame', `{"stream":"stdout","line":"x"}\n`],
    ['an over-long line', `${'a'.repeat(200 * 1024)}`],
  ])('fails with fixed text on %s', async (_name, payload) => {
    const { client } = await start(({ res }) => {
      ndjson(res);
      res.end(payload);
    });
    const stream = await client.streamContainerLogs(
      actor,
      'local',
      options,
      new AbortController().signal,
    );
    const error = await collect(stream).then(
      () => undefined,
      (e: unknown) => e,
    );
    expect(error).toBeInstanceOf(ExecutorActionError);
    expect(String((error as Error).message)).not.toContain(SENTINEL);
    expect(JSON.stringify(error)).not.toContain(SENTINEL);
  });

  it.each([
    [404, 'not_found', 404],
    [403, 'forbidden', 403],
    [422, 'invalid_params', 400],
  ])('maps a %i JSON error before the first byte', async (status, code, expected) => {
    const { client } = await start(({ res }) => {
      res.writeHead(status, { 'Content-Type': 'application/json' });
      res.end(JSON.stringify({ error: { code, message: SENTINEL } }));
    });
    const error = await client
      .streamContainerLogs(actor, 'local', options, new AbortController().signal)
      .catch((e: unknown) => e);
    expect(error).toBeInstanceOf(ExecutorActionError);
    expect((error as ExecutorActionError).status).toBe(expected);
    expect((error as Error).message).not.toContain(SENTINEL);
  });

  it('destroys the upstream request when the signal aborts', async () => {
    let upstream!: Upstream;
    const { client } = await start((u) => {
      upstream = u;
      ndjson(u.res);
      u.res.write('{"stream":"stdout","line":"one"}\n');
    });
    const controller = new AbortController();
    const stream = await client.streamContainerLogs(actor, 'local', options, controller.signal);
    const first = await stream.next();
    expect(first.value).toEqual({ type: 'log', stream: 'stdout', line: 'one' });
    const pending = stream.next();
    controller.abort();
    expect((await pending).done).toBe(true);
    await upstream.closed;
  });

  it('destroys the upstream request when the consumer returns early', async () => {
    let upstream!: Upstream;
    const { client } = await start((u) => {
      upstream = u;
      ndjson(u.res);
      u.res.write('{"stream":"stdout","line":"one"}\n');
    });
    const stream = await client.streamContainerLogs(
      actor,
      'local',
      options,
      new AbortController().signal,
    );
    await stream.next();
    await stream.return(undefined);
    await upstream.closed;
  });

  it('rejects at once when the signal is already aborted', async () => {
    const { client, seen } = await start(({ res }) => res.end());
    const controller = new AbortController();
    controller.abort();
    await expect(
      client.streamContainerLogs(actor, 'local', options, controller.signal),
    ).rejects.toBeInstanceOf(ExecutorActionError);
    expect(seen).toHaveLength(0);
  });
});

describe('ExecutorClient unifi actions', () => {
  const actor = { id: 'user-3', role: 'operator' };
  const TOKEN = 'TOKEN-unifi-55bb';

  interface Seen {
    path: string;
    body: Record<string, unknown>;
  }

  async function start(
    reply: (seen: Seen) => { status: number; body: unknown } | { raw: string },
  ): Promise<{ client: ExecutorClient; seen: Seen[] }> {
    const material = pki();
    const seen: Seen[] = [];
    const server: Server = createServer(
      {
        key: material.server.keyPem,
        cert: material.server.certPem,
        ca: material.ca.certPem,
        requestCert: true,
        rejectUnauthorized: true,
        minVersion: 'TLSv1.3',
      },
      (req, res) => {
        const chunks: Buffer[] = [];
        req.on('data', (c: Buffer) => chunks.push(c));
        req.on('end', () => {
          const entry = {
            path: `${req.method} ${req.url}`,
            body: JSON.parse(Buffer.concat(chunks).toString('utf8')) as Record<string, unknown>,
          };
          seen.push(entry);
          const out = reply(entry);
          res.setHeader('Content-Type', 'application/json');
          if ('raw' in out) {
            res.end(out.raw);
          } else {
            res.statusCode = out.status;
            res.end(JSON.stringify(out.body));
          }
        });
      },
    );
    await new Promise<void>((resolve) => server.listen(0, '127.0.0.1', resolve));
    cleanup.push(() => {
      server.closeAllConnections();
      server.close();
    });
    const config = {
      ...writeFiles({
        cert: material.client.certPem,
        key: material.client.keyPem,
        ca: material.ca.certPem,
      }),
      executorUrl: `https://127.0.0.1:${(server.address() as AddressInfo).port}`,
    };
    const client = new ExecutorClient(config);
    cleanup.push(() => client.onModuleDestroy());
    return { client, seen };
  }

  const device = {
    id: 'd1',
    name: 'AP',
    model: 'U6',
    ip: '10.0.0.2',
    mac: 'aa:bb:cc:dd:ee:01',
    status: 'connected',
    uptimeSeconds: 12,
    firmware: '6.0',
  };

  it('lists sites, devices and clients with explicit site and no token', async () => {
    const { client, seen } = await start(({ body }) => {
      const result =
        body.action === 'unifi.site.list'
          ? { sites: [{ id: 's1', name: 'default', description: 'Home' }] }
          : body.action === 'unifi.device.list'
            ? { site: 'default', devices: [device], truncated: true }
            : {
                site: 'default',
                clients: [
                  { name: 'pc', ip: '10.0.0.9', mac: 'aa:bb:cc:dd:ee:09', connection: 'wired' },
                ],
              };
      return { status: 200, body: { result } };
    });
    expect((await client.listUnifiSites(actor, 'home')).sites).toHaveLength(1);
    expect(await client.listUnifiDevices(actor, 'home', 'default')).toEqual({
      site: 'default',
      devices: [device],
      truncated: true,
    });
    expect((await client.listUnifiClients(actor, 'home', 'default')).clients[0]?.connection).toBe(
      'wired',
    );
    expect(seen.map((s) => s.body)).toEqual([
      { user: 'user-3', role: 'operator', action: 'unifi.site.list', target: 'home' },
      {
        user: 'user-3',
        role: 'operator',
        action: 'unifi.device.list',
        target: 'home',
        params: { site: 'default' },
      },
      {
        user: 'user-3',
        role: 'operator',
        action: 'unifi.client.list',
        target: 'home',
        params: { site: 'default' },
      },
    ]);
  });

  it('treats null lists as empty and rejects invalid or oversized answers', async () => {
    let mode = 0;
    const { client } = await start(() => {
      mode++;
      if (mode === 1) return { status: 200, body: { result: { site: 'default', devices: null } } };
      if (mode === 2) {
        return {
          status: 200,
          body: { result: { site: 'default', clients: [{ name: 'x', connection: 'carrier' }] } },
        };
      }
      return { raw: JSON.stringify({ result: { sites: [], pad: 'x'.repeat(3 * 1024 * 1024) } }) };
    });
    expect((await client.listUnifiDevices(actor, 'home', 'default')).devices).toEqual([]);
    await expect(client.listUnifiClients(actor, 'home', 'default')).rejects.toMatchObject({
      code: 'upstream_error',
    });
    await expect(client.listUnifiSites(actor, 'home')).rejects.toMatchObject({
      code: 'upstream_error',
    });
  });

  it('requests the token and restarts with identical, lower-cased params', async () => {
    const { client, seen } = await start(({ path }) =>
      path === 'POST /confirmations'
        ? { status: 200, body: { token: TOKEN, expiresAt: 'later' } }
        : {
            status: 200,
            body: {
              result: {
                site: 'default',
                mac: 'aa:bb:cc:dd:ee:01',
                action: 'restart',
                state: 'restarting',
              },
            },
          },
    );
    const { token } = await client.requestUnifiRestartConfirmation(
      actor,
      'home',
      'default',
      'AA:BB:CC:DD:EE:01',
    );
    const result = await client.restartUnifiDevice(
      actor,
      'home',
      'default',
      'AA:BB:CC:DD:EE:01',
      token,
    );
    expect(result).toEqual({
      site: 'default',
      mac: 'aa:bb:cc:dd:ee:01',
      action: 'restart',
      state: 'restarting',
    });
    expect(seen[0]).toMatchObject({
      path: 'POST /confirmations',
      body: {
        action: 'unifi.device.restart',
        target: 'home',
        params: { site: 'default', mac: 'aa:bb:cc:dd:ee:01' },
      },
    });
    expect(seen[1]?.body).toMatchObject({
      action: 'unifi.device.restart',
      target: 'home',
      params: seen[0]?.body.params,
      confirmationToken: TOKEN,
    });
  });

  it('rejects invalid site or mac before anything is sent', async () => {
    const { client, seen } = await start(() => ({ status: 200, body: {} }));
    await expect(client.listUnifiDevices(actor, 'home', '../x')).rejects.toMatchObject({
      code: 'invalid_params',
    });
    await expect(
      client.requestUnifiRestartConfirmation(actor, 'home', 'default', 'nope'),
    ).rejects.toMatchObject({ code: 'invalid_params' });
    await expect(
      client.restartUnifiDevice(actor, 'home', 'default', 'nope', TOKEN),
    ).rejects.toMatchObject({ code: 'invalid_params' });
    expect(seen).toHaveLength(0);
  });

  it('maps executor error codes to fixed errors without the token', async () => {
    const { client } = await start(() => ({
      status: 409,
      body: { error: { code: 'confirmation_invalid', message: `bad ${TOKEN}` } },
    }));
    const error = await client
      .restartUnifiDevice(actor, 'home', 'default', 'aa:bb:cc:dd:ee:01', TOKEN)
      .catch((e: unknown) => e);
    expect(error).toBeInstanceOf(ExecutorActionError);
    expect(error).toMatchObject({ code: 'confirmation_invalid', status: 409 });
    expect(String((error as Error).message)).not.toContain(TOKEN);
  });
});
