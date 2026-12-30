import 'reflect-metadata';
import { type KeyObject, generateKeyPairSync, sign, X509Certificate } from 'node:crypto';
import { mkdtempSync, writeFileSync } from 'node:fs';
import { type Server, createServer } from 'node:https';
import type { ServerResponse } from 'node:http';
import type { AddressInfo } from 'node:net';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { inspect } from 'node:util';
import { afterEach, describe, expect, it } from 'vitest';
import type { AppConfig } from '../config/config.js';
import {
  ExecutorActionError,
  ExecutorClient,
  ExecutorClientError,
  PROXMOX_POWER_TIMEOUT_MS,
} from './executor.client.js';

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
            'getProxmoxClusterStatus',
            'listProxmoxNodes',
            'listProxmoxGuests',
            'getProxmoxGuestStatus',
            'requestProxmoxPowerConfirmation',
            'startProxmoxGuest',
            'shutdownProxmoxGuest',
            'rebootProxmoxGuest',
            'stopProxmoxGuest',
            'proxmoxPower',
            'listKubernetesClusters',
            'listKubernetesNamespaces',
            'listKubernetesWorkloads',
            'listKubernetesPods',
            'requestKubernetesRestartConfirmation',
            'restartKubernetesWorkload',
            'requestKubernetesScaleConfirmation',
            'scaleKubernetesWorkload',
            'listWireGuardInterfaces',
            'listWireGuardPeers',
            'addWireGuardPeer',
            'requestWireGuardPeerRemoveConfirmation',
            'removeWireGuardPeer',
            'getDococdHealth',
            'listDococdRuns',
            'getDococdRun',
            'listDococdProjects',
            'getDococdProject',
            'listDococdJobs',
            'listDococdSyncWindows',
            'startDococdProject',
            'triggerDococdPoll',
            'requestDococdConfirmation',
            'runDococdDestructive',
            'dococdRead',
            'dococdWrite',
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

interface Seen {
  path: string;
  body: Record<string, unknown>;
}

async function start(
  reply: (seen: Seen) => { status: number; body: unknown } | { raw: string } | { hang: true },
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
        if ('hang' in out) return; // never answers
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

describe('ExecutorClient unifi actions', () => {
  const actor = { id: 'user-3', role: 'operator' };
  const TOKEN = 'TOKEN-unifi-55bb';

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

describe('ExecutorClient proxmox actions', () => {
  const actor = { id: 'user-4', role: 'operator' };
  const TOKEN = 'TOKEN-proxmox-77cc';
  const power = { vmid: 101, node: 'pve1', type: 'qemu', action: 'reboot', status: 'completed' };

  it('reads cluster, nodes and guests as the Go DTOs shape them', async () => {
    const guest = {
      vmid: 101,
      name: 'web',
      node: 'pve1',
      type: 'qemu',
      status: 'running',
      cpu: 0.5,
      mem: 1,
      maxmem: 2,
      uptimeSeconds: 3,
      template: false,
    };
    const { client, seen } = await start(({ body }) => {
      const result =
        body.action === 'proxmox.cluster.status'
          ? {
              name: 'lab',
              clustered: true,
              quorate: true,
              nodes: [{ name: 'pve1', online: true, local: true }],
            }
          : body.action === 'proxmox.node.list'
            ? {
                nodes: [
                  {
                    name: 'pve1',
                    status: 'online',
                    cpu: 0.1,
                    maxcpu: 4,
                    mem: 1,
                    maxmem: 2,
                    uptimeSeconds: 5,
                  },
                ],
              }
            : body.action === 'proxmox.guest.list'
              ? { guests: [guest] }
              : { ...guest, cpus: 2, template: undefined };
      return { status: 200, body: { result } };
    });
    expect((await client.getProxmoxClusterStatus(actor, 'lab')).nodes).toHaveLength(1);
    expect((await client.listProxmoxNodes(actor, 'lab')).nodes[0]?.maxcpu).toBe(4);
    expect(await client.listProxmoxGuests(actor, 'lab')).toEqual({ guests: [guest] });
    await client.listProxmoxGuests(actor, 'lab', { type: 'all', node: 'pve1' });
    expect((await client.getProxmoxGuestStatus(actor, 'lab', 'pve1', 'qemu', 101)).cpus).toBe(2);
    expect(seen.map((s) => s.body)).toEqual([
      { user: 'user-4', role: 'operator', action: 'proxmox.cluster.status', target: 'lab' },
      { user: 'user-4', role: 'operator', action: 'proxmox.node.list', target: 'lab' },
      { user: 'user-4', role: 'operator', action: 'proxmox.guest.list', target: 'lab' },
      {
        user: 'user-4',
        role: 'operator',
        action: 'proxmox.guest.list',
        target: 'lab',
        params: { type: 'all', node: 'pve1' },
      },
      {
        user: 'user-4',
        role: 'operator',
        action: 'proxmox.guest.status',
        target: 'lab',
        params: { node: 'pve1', type: 'qemu', vmid: 101 },
      },
    ]);
  });

  it('treats null lists as empty and rejects unknown fields and bad values', async () => {
    let mode = 0;
    const { client } = await start(() => {
      mode++;
      if (mode === 1) return { status: 200, body: { result: { nodes: null } } };
      if (mode === 2) return { status: 200, body: { result: { guests: [], extra: 1 } } };
      if (mode === 3) {
        return { status: 200, body: { result: { ...power, status: 'queued' } } };
      }
      return { status: 200, body: { result: { ...power, surprise: true } } };
    });
    expect((await client.listProxmoxNodes(actor, 'lab')).nodes).toEqual([]);
    await expect(client.listProxmoxGuests(actor, 'lab')).rejects.toMatchObject({
      code: 'upstream_error',
    });
    await expect(client.startProxmoxGuest(actor, 'lab', 'pve1', 'qemu', 101)).rejects.toMatchObject(
      { code: 'upstream_error' },
    );
    await expect(client.startProxmoxGuest(actor, 'lab', 'pve1', 'qemu', 101)).rejects.toMatchObject(
      { code: 'upstream_error' },
    );
  });

  it('requests the token and acts with identical params; vmid is a number', async () => {
    const { client, seen } = await start(({ path }) =>
      path === 'POST /confirmations'
        ? { status: 200, body: { token: TOKEN, expiresAt: 'later' } }
        : { status: 200, body: { result: { ...power, upid: 'UPID:pve1:1' } } },
    );
    const { token } = await client.requestProxmoxPowerConfirmation(
      actor,
      'lab',
      'reboot',
      'pve1',
      'qemu',
      101,
    );
    const result = await client.rebootProxmoxGuest(actor, 'lab', 'pve1', 'qemu', 101, token);
    expect(result).toEqual({ ...power, upid: 'UPID:pve1:1' });
    expect(seen[0]).toMatchObject({
      path: 'POST /confirmations',
      body: {
        action: 'proxmox.guest.reboot',
        target: 'lab',
        params: { node: 'pve1', type: 'qemu', vmid: 101 },
      },
    });
    expect(seen[1]?.body).toMatchObject({
      action: 'proxmox.guest.reboot',
      target: 'lab',
      params: seen[0]?.body.params,
      confirmationToken: TOKEN,
    });
    expect(typeof (seen[1]?.body.params as { vmid: unknown }).vmid).toBe('number');
  });

  it('start needs no token; shutdown and stop send theirs', async () => {
    const { client, seen } = await start(() => ({ status: 200, body: { result: power } }));
    await client.startProxmoxGuest(actor, 'lab', 'pve1', 'lxc', 200);
    await client.shutdownProxmoxGuest(actor, 'lab', 'pve1', 'lxc', 200, TOKEN);
    await client.stopProxmoxGuest(actor, 'lab', 'pve1', 'lxc', 200, TOKEN);
    expect(seen.map((s) => s.body.action)).toEqual([
      'proxmox.guest.start',
      'proxmox.guest.shutdown',
      'proxmox.guest.stop',
    ]);
    expect(seen[0]?.body).not.toHaveProperty('confirmationToken');
    expect(seen[1]?.body.confirmationToken).toBe(TOKEN);
  });

  it('rejects invalid node, type, vmid or a missing token before anything is sent', async () => {
    const { client, seen } = await start(() => ({ status: 200, body: {} }));
    const bad = [
      client.getProxmoxGuestStatus(actor, 'lab', '../x', 'qemu', 101),
      client.getProxmoxGuestStatus(actor, 'lab', 'pve1', 'all', 101),
      client.getProxmoxGuestStatus(actor, 'lab', 'pve1', 'qemu', 99),
      client.getProxmoxGuestStatus(actor, 'lab', 'pve1', 'qemu', 1.5),
      client.getProxmoxGuestStatus(actor, 'lab', 'pve1', 'qemu', 1_000_000_000),
      client.listProxmoxGuests(actor, 'lab', { type: 'vm' }),
      client.listProxmoxGuests(actor, 'lab', { node: 'a/b' }),
      client.requestProxmoxPowerConfirmation(actor, 'lab', 'stop', 'pve1', 'qemu', 0),
      client.stopProxmoxGuest(actor, 'lab', 'pve1', 'qemu', 101, ''),
    ];
    for (const p of bad) await expect(p).rejects.toMatchObject({ code: 'invalid_params' });
    expect(seen).toEqual([]);
  });

  it('the power timeout lies between the executor deadline (25 s) and the invoke deadline (30 s)', () => {
    expect(PROXMOX_POWER_TIMEOUT_MS).toBeGreaterThan(25_000);
    expect(PROXMOX_POWER_TIMEOUT_MS).toBeLessThan(30_000);
  });

  it('a timed-out power action is upstream_timeout and is not retried', async () => {
    const { client, seen } = await start(() => ({ hang: true }));
    // Test hook: shorten the (real) 27 s timeout.
    (client as unknown as { powerTimeoutMs: number }).powerTimeoutMs = 150;
    await expect(
      client.stopProxmoxGuest(actor, 'lab', 'pve1', 'qemu', 101, TOKEN),
    ).rejects.toMatchObject({ code: 'upstream_timeout' });
    await new Promise((r) => setTimeout(r, 300));
    expect(seen).toHaveLength(1);
  });
});

describe('ExecutorClient kubernetes actions', () => {
  const actor = { id: 'user-5', role: 'operator' };
  const TOKEN = 'TOKEN-k8s-55ee';
  const workload = {
    name: 'web',
    namespace: 'shop',
    kind: 'deployment',
    replicas: 3,
    ready: 2,
    createdAt: '2026-01-01T00:00:00Z',
  };
  const pod = {
    name: 'web-1',
    namespace: 'shop',
    phase: 'Running',
    node: 'n1',
    ready: 1,
    containers: 2,
    restarts: 0,
  };

  it('reads clusters, namespaces, workloads and pods as the Go DTOs shape them', async () => {
    const { client, seen } = await start(({ body }) => {
      const result =
        body.action === 'k8s.cluster.list'
          ? { clusters: [{ name: 'prod' }] }
          : body.action === 'k8s.namespace.list'
            ? { namespaces: [{ name: 'shop', phase: 'Active' }], truncated: false }
            : body.action === 'k8s.workload.list'
              ? { workloads: [workload], truncated: true }
              : { pods: [pod], truncated: false };
      return { status: 200, body: { result } };
    });
    expect(await client.listKubernetesClusters(actor)).toEqual({ clusters: [{ name: 'prod' }] });
    expect((await client.listKubernetesNamespaces(actor, 'prod')).namespaces).toHaveLength(1);
    expect(await client.listKubernetesWorkloads(actor, 'prod', 'shop', 'deployment')).toEqual({
      workloads: [workload],
      truncated: true,
    });
    expect((await client.listKubernetesPods(actor, 'prod', 'shop')).pods[0]?.containers).toBe(2);
    expect(seen.map((s) => s.body)).toEqual([
      { user: 'user-5', role: 'operator', action: 'k8s.cluster.list', target: '_clusters' },
      { user: 'user-5', role: 'operator', action: 'k8s.namespace.list', target: 'prod' },
      {
        user: 'user-5',
        role: 'operator',
        action: 'k8s.workload.list',
        target: 'prod',
        params: { namespace: 'shop', kind: 'deployment' },
      },
      {
        user: 'user-5',
        role: 'operator',
        action: 'k8s.pod.list',
        target: 'prod',
        params: { namespace: 'shop' },
      },
    ]);
  });

  it('treats null lists as empty and rejects unknown fields and wrong types', async () => {
    let mode = 0;
    const { client } = await start(() => {
      mode++;
      if (mode === 1) return { status: 200, body: { result: { clusters: null } } };
      if (mode === 2) {
        return { status: 200, body: { result: { namespaces: [], truncated: false, extra: 1 } } };
      }
      if (mode === 3) {
        return {
          status: 200,
          body: { result: { workloads: [{ ...workload, replicas: '3' }], truncated: false } },
        };
      }
      if (mode === 4) {
        return {
          status: 200,
          body: { result: { pods: [{ ...pod, secret: 'x' }], truncated: false } },
        };
      }
      if (mode === 5) {
        return {
          status: 200,
          body: { result: { clusters: [{ name: 'a', server: 'https://x' }] } },
        };
      }
      return {
        status: 200,
        body: { result: { kind: 'deployment', namespace: 'shop', name: 'web', replicas: 1, x: 1 } },
      };
    });
    expect((await client.listKubernetesClusters(actor)).clusters).toEqual([]);
    const bad = { code: 'upstream_error' };
    await expect(client.listKubernetesNamespaces(actor, 'prod')).rejects.toMatchObject(bad);
    await expect(
      client.listKubernetesWorkloads(actor, 'prod', 'shop', 'deployment'),
    ).rejects.toMatchObject(bad);
    await expect(client.listKubernetesPods(actor, 'prod', 'shop')).rejects.toMatchObject(bad);
    await expect(client.listKubernetesClusters(actor)).rejects.toMatchObject(bad);
    await expect(
      client.scaleKubernetesWorkload(actor, 'prod', 'shop', 'deployment', 'web', 1, TOKEN),
    ).rejects.toMatchObject(bad);
  });

  it.each([
    ['restart', undefined],
    ['scale', 5],
  ] as const)(
    '%s: token request and action carry identical params; replicas is a number',
    async (verb, replicas) => {
      const { client, seen } = await start(({ path }) =>
        path === 'POST /confirmations'
          ? { status: 200, body: { token: TOKEN, expiresAt: 'later' } }
          : {
              status: 200,
              body: {
                result:
                  verb === 'restart'
                    ? {
                        kind: 'statefulset',
                        namespace: 'shop',
                        name: 'db',
                        restartedAt: '2026-01-01T00:00:00Z',
                      }
                    : { kind: 'statefulset', namespace: 'shop', name: 'db', replicas: 5 },
              },
            },
      );
      if (verb === 'restart') {
        const { token } = await client.requestKubernetesRestartConfirmation(
          actor,
          'prod',
          'shop',
          'statefulset',
          'db',
        );
        await client.restartKubernetesWorkload(actor, 'prod', 'shop', 'statefulset', 'db', token);
      } else {
        const { token } = await client.requestKubernetesScaleConfirmation(
          actor,
          'prod',
          'shop',
          'statefulset',
          'db',
          5,
        );
        await client.scaleKubernetesWorkload(actor, 'prod', 'shop', 'statefulset', 'db', 5, token);
      }
      expect(seen[0]).toMatchObject({
        path: 'POST /confirmations',
        body: { action: `k8s.workload.${verb}`, target: 'prod' },
      });
      expect(seen[1]?.body).toMatchObject({
        action: `k8s.workload.${verb}`,
        target: 'prod',
        params: seen[0]?.body.params,
        confirmationToken: TOKEN,
      });
      expect(seen[1]?.body.params).toEqual({
        namespace: 'shop',
        kind: 'statefulset',
        name: 'db',
        ...(replicas !== undefined ? { replicas } : {}),
      });
      if (replicas !== undefined) {
        expect(typeof (seen[1]?.body.params as { replicas: unknown }).replicas).toBe('number');
      }
    },
  );

  it('rejects invalid values or a missing token before anything is sent', async () => {
    const { client, seen } = await start(() => ({ status: 200, body: {} }));
    const bad = [
      client.listKubernetesNamespaces(actor, '_clusters'),
      client.listKubernetesWorkloads(actor, 'prod', 'Shop', 'deployment'),
      client.listKubernetesWorkloads(actor, 'prod', 'shop', 'pod'),
      client.listKubernetesPods(actor, 'prod', '../x'),
      client.requestKubernetesRestartConfirmation(actor, 'prod', 'shop', 'deployment', 'a/b'),
      client.requestKubernetesScaleConfirmation(actor, 'prod', 'shop', 'daemonset', 'web', 1),
      client.requestKubernetesScaleConfirmation(actor, 'prod', 'shop', 'deployment', 'web', 51),
      client.requestKubernetesScaleConfirmation(actor, 'prod', 'shop', 'deployment', 'web', -1),
      client.requestKubernetesScaleConfirmation(actor, 'prod', 'shop', 'deployment', 'web', 1.5),
      client.restartKubernetesWorkload(actor, 'prod', 'shop', 'deployment', 'web', ''),
      client.scaleKubernetesWorkload(actor, 'prod', 'shop', 'deployment', 'web', 1, ''),
    ];
    for (const promise of bad) {
      await expect(promise).rejects.toMatchObject({ code: 'invalid_params' });
    }
    expect(seen).toEqual([]);
  });

  it('never puts the token into an error', async () => {
    const { client } = await start(() => ({
      status: 409,
      body: { error: { code: 'confirmation_invalid', message: TOKEN } },
    }));
    const error = await client
      .restartKubernetesWorkload(actor, 'prod', 'shop', 'deployment', 'web', TOKEN)
      .catch((e: unknown) => e as Error);
    expect(error).toBeInstanceOf(ExecutorActionError);
    expect(JSON.stringify([(error as Error).message, error])).not.toContain(TOKEN);
  });
});

describe('ExecutorClient wireguard actions', () => {
  const actor = { id: 'user-6', role: 'operator' };
  const AGENT = 'a'.repeat(32);
  const KEY = Buffer.alloc(32, 7).toString('base64');
  const PRIVATE = Buffer.alloc(32, 9).toString('base64');
  const TOKEN = 'TOKEN-wg-77aa';
  const added = {
    interface: 'wg0',
    publicKey: KEY,
    allowedIps: ['10.8.0.2/32'],
    privateKey: PRIVATE,
    config: `[Interface]\nPrivateKey = ${PRIVATE}\n`,
  };

  it('reads interfaces and peers; the interface is sent along when given', async () => {
    const { client, seen } = await start(({ body }) => ({
      status: 200,
      body: {
        result:
          body.action === 'wireguard.interface.list'
            ? {
                interfaces: [
                  { name: 'wg0', publicKey: KEY, listenPort: 51820, fwmark: 0, peerCount: 1 },
                ],
              }
            : {
                interface: 'wg0',
                peers: [
                  {
                    publicKey: KEY,
                    endpoint: '',
                    allowedIps: ['10.8.0.2/32'],
                    latestHandshake: 0,
                    transferRx: 1,
                    transferTx: 2,
                    persistentKeepalive: 0,
                  },
                ],
              },
      },
    }));
    expect((await client.listWireGuardInterfaces(actor, AGENT, 'wg0')).interfaces).toHaveLength(1);
    expect((await client.listWireGuardPeers(actor, AGENT, 'wg0')).peers[0]?.publicKey).toBe(KEY);
    expect(seen.map((s) => s.body)).toEqual([
      {
        user: 'user-6',
        role: 'operator',
        action: 'wireguard.interface.list',
        target: AGENT,
        params: { interface: 'wg0' },
      },
      {
        user: 'user-6',
        role: 'operator',
        action: 'wireguard.peer.list',
        target: AGENT,
        params: { interface: 'wg0' },
      },
    ]);
  });

  it('rejects unknown fields and wrong types in the answers', async () => {
    let mode = 0;
    const { client } = await start(() => {
      mode++;
      if (mode === 1) return { status: 200, body: { result: { interfaces: [], extra: 1 } } };
      if (mode === 2) return { status: 200, body: { result: { interface: 'wg0', peers: 'x' } } };
      if (mode === 3) {
        return { status: 200, body: { result: { ...added, presharedKey: 'x' } } };
      }
      return { status: 200, body: { result: { removed: false } } };
    });
    const bad = { code: 'upstream_error' };
    await expect(client.listWireGuardInterfaces(actor, AGENT)).rejects.toMatchObject(bad);
    await expect(client.listWireGuardPeers(actor, AGENT, 'wg0')).rejects.toMatchObject(bad);
    await expect(
      client.addWireGuardPeer(actor, AGENT, { interface: 'wg0', allowedIps: '10.8.0.2/32' }),
    ).rejects.toMatchObject(bad);
    await expect(client.removeWireGuardPeer(actor, AGENT, 'wg0', KEY, TOKEN)).rejects.toMatchObject(
      bad,
    );
  });

  it('add sends validated params and returns the secrets only to the caller', async () => {
    const { client, seen } = await start(() => ({ status: 200, body: { result: added } }));
    const result = await client.addWireGuardPeer(actor, AGENT, {
      interface: 'wg0',
      allowedIps: '10.8.0.2/32,fd00::/64',
      endpoint: 'vpn.example.com:51820',
    });
    expect(result.privateKey).toBe(PRIVATE);
    expect(seen[0]?.body).toEqual({
      user: 'user-6',
      role: 'operator',
      action: 'wireguard.peer.add',
      target: AGENT,
      params: {
        interface: 'wg0',
        allowedIps: '10.8.0.2/32,fd00::/64',
        endpoint: 'vpn.example.com:51820',
      },
    });
    // The data is intact (JSON for the caller), but formatting does not leak it.
    expect(JSON.stringify(result)).toContain(PRIVATE);
    for (const text of [String(result), `${String(result)}`, inspect(result, { depth: 5 })]) {
      expect(text).not.toContain(PRIVATE);
    }
  });

  it('add failures carry a fixed text without any result content', async () => {
    const { client } = await start(() => ({ status: 200, body: { result: { ...added, x: 1 } } }));
    const error = await client
      .addWireGuardPeer(actor, AGENT, { interface: 'wg0', allowedIps: '10.8.0.2/32' })
      .catch((e: unknown) => e as Error);
    expect(error).toBeInstanceOf(ExecutorActionError);
    expect(JSON.stringify([(error as Error).message, error])).not.toContain(PRIVATE);
  });

  it('remove: token request and action carry identical params; the token only goes to the action', async () => {
    const { client, seen } = await start(({ path }) =>
      path === 'POST /confirmations'
        ? { status: 200, body: { token: TOKEN, expiresAt: 'later' } }
        : { status: 200, body: { result: { removed: true } } },
    );
    const { token } = await client.requestWireGuardPeerRemoveConfirmation(actor, AGENT, 'wg0', KEY);
    expect(await client.removeWireGuardPeer(actor, AGENT, 'wg0', KEY, token)).toEqual({
      removed: true,
    });
    expect(seen.map((s) => s.path)).toEqual(['POST /confirmations', 'POST /actions']);
    expect(seen[0]?.body).toEqual({
      user: 'user-6',
      role: 'operator',
      action: 'wireguard.peer.remove',
      target: AGENT,
      params: { interface: 'wg0', publicKey: KEY },
    });
    expect(seen[1]?.body).toMatchObject({
      action: 'wireguard.peer.remove',
      target: AGENT,
      params: seen[0]?.body.params,
      confirmationToken: TOKEN,
    });
  });

  it('checks params before anything is sent', async () => {
    const { client, seen } = await start(() => ({ status: 200, body: { result: added } }));
    const invalid = { code: 'invalid_params' };
    await expect(client.listWireGuardPeers(actor, AGENT, '../x')).rejects.toMatchObject(invalid);
    await expect(client.listWireGuardPeers(actor, 'a/b', 'wg0')).rejects.toMatchObject(invalid);
    await expect(
      client.addWireGuardPeer(actor, AGENT, { interface: 'wg0', allowedIps: '0.0.0.0/0' }),
    ).rejects.toMatchObject(invalid);
    await expect(
      client.addWireGuardPeer(actor, AGENT, {
        interface: 'wg0',
        allowedIps: '10.8.0.2/32',
        endpoint: 'host:0',
      }),
    ).rejects.toMatchObject(invalid);
    await expect(
      client.requestWireGuardPeerRemoveConfirmation(actor, AGENT, 'wg0', 'short'),
    ).rejects.toMatchObject(invalid);
    await expect(client.removeWireGuardPeer(actor, AGENT, 'wg0', KEY, '')).rejects.toMatchObject(
      invalid,
    );
    expect(seen).toEqual([]);
  });
});

describe('ExecutorClient doco-cd actions', () => {
  const actor = { id: 'user-5', role: 'operator' };
  const TOKEN = 'TOKEN-dococd-55aa';

  it('reads with exact params, omits unset optionals and strips unknown fields', async () => {
    const { client, seen } = await start(({ body }) => {
      const result =
        body.action === 'dococd.api.health'
          ? { status: 'ok', extra: 1 }
          : body.action === 'dococd.run.list'
            ? { runs: [{ id: 'r1', status: 'failed', deployments: null, secret: 'x' }] }
            : body.action === 'dococd.run.get'
              ? { id: 'r1', status: 'running', deployments: [{ stack: 'web', context: 'main' }] }
              : body.action === 'dococd.project.list'
                ? { projects: [{ name: 'web', status: 'running(1)' }] }
                : body.action === 'dococd.project.get'
                  ? { name: 'web', containers: [{ name: 'web-1', service: 'app', exitCode: 0 }] }
                  : body.action === 'dococd.job.list'
                    ? { jobs: [{ name: 'nightly', enabled: true }] }
                    : {
                        time: 'now',
                        syncWindows: [{ name: 'w', manualSync: true, active: false }],
                      };
      return { status: 200, body: { result } };
    });
    expect(await client.getDococdHealth(actor, 'doco')).toEqual({ status: 'ok' });
    expect(await client.listDococdRuns(actor, 'doco')).toEqual({
      runs: [{ id: 'r1', status: 'failed', deployments: [] }],
    });
    await client.listDococdRuns(actor, 'doco', { limit: 5, status: 'failed', trigger: 'poll' });
    expect((await client.getDococdRun(actor, 'doco', 'r1')).deployments).toHaveLength(1);
    expect((await client.listDococdProjects(actor, 'doco')).projects[0]?.name).toBe('web');
    await client.listDococdProjects(actor, 'doco', 'main');
    expect((await client.getDococdProject(actor, 'doco', 'web', 'main')).containers).toHaveLength(
      1,
    );
    expect((await client.listDococdJobs(actor, 'doco')).jobs[0]?.enabled).toBe(true);
    expect((await client.listDococdSyncWindows(actor, 'doco')).syncWindows).toHaveLength(1);
    expect(seen.map((r) => r.body)).toEqual([
      { user: 'user-5', role: 'operator', action: 'dococd.api.health', target: 'doco' },
      { user: 'user-5', role: 'operator', action: 'dococd.run.list', target: 'doco' },
      {
        user: 'user-5',
        role: 'operator',
        action: 'dococd.run.list',
        target: 'doco',
        params: { limit: 5, status: 'failed', trigger: 'poll' },
      },
      {
        user: 'user-5',
        role: 'operator',
        action: 'dococd.run.get',
        target: 'doco',
        params: { id: 'r1' },
      },
      { user: 'user-5', role: 'operator', action: 'dococd.project.list', target: 'doco' },
      {
        user: 'user-5',
        role: 'operator',
        action: 'dococd.project.list',
        target: 'doco',
        params: { context: 'main' },
      },
      {
        user: 'user-5',
        role: 'operator',
        action: 'dococd.project.get',
        target: 'doco',
        params: { name: 'web', context: 'main' },
      },
      { user: 'user-5', role: 'operator', action: 'dococd.job.list', target: 'doco' },
      { user: 'user-5', role: 'operator', action: 'dococd.syncwindow.list', target: 'doco' },
    ]);
  });

  it('maps a malformed answer to upstream_error and an executor error to its code', async () => {
    const { client } = await start(({ body }) =>
      body.action === 'dococd.job.list'
        ? { status: 200, body: { result: { jobs: [{ enabled: true }] } } }
        : { status: 403, body: { error: { code: 'forbidden' } } },
    );
    await expect(client.listDococdJobs(actor, 'doco')).rejects.toMatchObject({
      code: 'upstream_error',
    });
    await expect(client.getDococdHealth(actor, 'doco')).rejects.toMatchObject({
      code: 'forbidden',
    });
  });

  it('requests the token and acts with identical params, optionals omitted', async () => {
    const { client, seen } = await start(({ path }) =>
      path === 'POST /confirmations'
        ? { status: 200, body: { token: TOKEN, expiresAt: 'later' } }
        : { status: 200, body: { result: { status: 'done', name: 'web', jobId: 'j1' } } },
    );
    for (const [action, params] of [
      ['dococd.project.stop', { name: 'web', context: 'main', timeout: 10 }],
      ['dococd.project.recreate', { name: 'web', context: 'main', service: 'app' }],
      [
        'dococd.job.run',
        { name: 'nightly', context: 'main', stack: 'web', wait: true, timeout: 5 },
      ],
      ['dococd.project.restart', { name: 'web' }],
    ] as const) {
      const { token } = await client.requestDococdConfirmation(actor, action, 'doco', params);
      const result = await client.runDococdDestructive(actor, action, 'doco', params, token);
      expect(result).toEqual({ status: 'done', name: 'web', jobId: 'j1' });
      const [confirmation, run] = seen.slice(-2);
      expect(confirmation?.body).toEqual({
        user: 'user-5',
        role: 'operator',
        action,
        target: 'doco',
        params,
      });
      expect(run?.body).toEqual({
        user: 'user-5',
        role: 'operator',
        action,
        target: 'doco',
        params,
        confirmationToken: TOKEN,
      });
    }
  });

  it('start and poll.trigger send no token; undefined fields are not sent', async () => {
    const { client, seen } = await start(() => ({
      status: 200,
      body: { result: { status: 'accepted', repository: 'org/repo' } },
    }));
    await client.startDococdProject(actor, 'doco', {
      name: 'web',
      context: undefined,
      timeout: undefined,
    });
    expect(await client.triggerDococdPoll(actor, 'doco', 'org/repo')).toEqual({
      status: 'accepted',
      repository: 'org/repo',
    });
    expect(seen.map((r) => r.body)).toEqual([
      {
        user: 'user-5',
        role: 'operator',
        action: 'dococd.project.start',
        target: 'doco',
        params: { name: 'web' },
      },
      {
        user: 'user-5',
        role: 'operator',
        action: 'dococd.poll.trigger',
        target: 'doco',
        params: { name: 'org/repo' },
      },
    ]);
  });

  it('rejects a missing token and a bad endpoint before anything is sent', async () => {
    const { client, seen } = await start(() => ({ status: 200, body: {} }));
    await expect(
      client.runDococdDestructive(actor, 'dococd.project.stop', 'doco', { name: 'web' }, ''),
    ).rejects.toMatchObject({ code: 'invalid_params' });
    await expect(client.getDococdHealth(actor, '../x')).rejects.toMatchObject({
      code: 'invalid_params',
    });
    await expect(
      client.requestDococdConfirmation(actor, 'dococd.project.stop', 'a b', { name: 'web' }),
    ).rejects.toMatchObject({ code: 'invalid_params' });
    expect(seen).toEqual([]);
  });
});
