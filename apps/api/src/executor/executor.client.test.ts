import 'reflect-metadata';
import { type KeyObject, generateKeyPairSync, sign, X509Certificate } from 'node:crypto';
import { mkdtempSync, writeFileSync } from 'node:fs';
import { type Server, createServer } from 'node:https';
import type { AddressInfo } from 'node:net';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { afterEach, describe, expect, it } from 'vitest';
import type { AppConfig } from '../config/config.js';
import { ExecutorClient, ExecutorClientError } from './executor.client.js';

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
    expect(methods.filter((m) => !['health', 'onModuleDestroy', 'getJson'].includes(m))).toEqual(
      [],
    );
  });
});
