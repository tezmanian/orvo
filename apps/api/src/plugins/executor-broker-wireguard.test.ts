import 'reflect-metadata';
import { Logger } from '@nestjs/common';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { ExecutorActionError } from '../executor/executor.client.js';
import {
  MAX_EXECUTOR_CALLS_PER_INVOKE,
  parseWireGuardInterfaceResource,
  parseWireGuardPeerResource,
  wireGuardKeyFromResourceKey,
  wireGuardKeyToResourceKey,
  type InvokeContext,
} from './executor-broker.js';
import { MAX_INVOKE_RESULT_BYTES } from './rpc/protocol.js';
import {
  dockerManifest,
  FAKE_WG_CONFIG,
  FAKE_WG_PRIVATE_KEY,
  PluginStack,
  wireguardManifest,
} from './test-support.js';

let s: PluginStack;
const actor = { id: 'u-op', role: 'operator' };
const AGENT = 'a'.repeat(32);
const KEY = Buffer.alloc(32, 5).toString('base64');
const OTHER_KEY = Buffer.alloc(32, 6).toString('base64');
const RES_KEY = wireGuardKeyToResourceKey(KEY) ?? '';

beforeEach(async () => {
  s = await new PluginStack().start({ wireguard: wireguardManifest(), docker: dockerManifest() });
  await s.enable('wireguard');
  await s.enable('docker');
});
afterEach(() => {
  vi.restoreAllMocks();
  return s.stop();
});

const ifaceContext = (over: Partial<InvokeContext> = {}): InvokeContext => ({
  pluginId: 'wireguard',
  actor,
  resourceKind: 'wireguard.interface',
  resourceId: `${AGENT}:wg0`,
  destructive: false,
  confirmed: false,
  deadline: s.time.now().getTime() + 30_000,
  ...over,
});
const peerContext = (over: Partial<InvokeContext> = {}): InvokeContext =>
  ifaceContext({
    resourceKind: 'wireguard.peer',
    resourceId: `${AGENT}:wg0:${RES_KEY}`,
    ...over,
  });
const confirmedPeer = () => peerContext({ destructive: true, confirmed: true });

const call = (invokeId: string, action: string, args: object = {}, host = AGENT) => ({
  invokeId,
  action,
  host,
  args,
});

async function code(promise: Promise<unknown>): Promise<{ code: number; message: string }> {
  try {
    await promise;
  } catch (error) {
    return error as { code: number; message: string };
  }
  throw new Error('expected a rejection');
}

const handle = (params: unknown) => s.broker.handle('wireguard', 'core.executor.invoke', params);
const executorCalls = (): number =>
  Object.values(s.executor).reduce((n, fn) => n + fn.mock.calls.length, 0);

describe('WireGuard resource ids', () => {
  it('round-trips the key between standard base64 and base64url without padding', () => {
    for (const byte of [0, 1, 0xfb, 0xff, 0x3e, 0x3f]) {
      const key = Buffer.alloc(32, byte).toString('base64');
      const url = wireGuardKeyToResourceKey(key);
      expect(url).toHaveLength(43);
      expect(url).not.toMatch(/[+/=]/);
      expect(wireGuardKeyFromResourceKey(url ?? '')).toBe(key);
    }
    // A key full of `+` and `/` characters.
    const odd = Buffer.from(Array.from({ length: 32 }, (_, i) => (i % 2 ? 0xff : 0xfb)));
    const url = wireGuardKeyToResourceKey(odd.toString('base64'));
    expect(url).toMatch(/[-_]/);
    expect(wireGuardKeyFromResourceKey(url ?? '')).toBe(odd.toString('base64'));
  });

  it('rejects anything that is not exactly 32 bytes after decoding', () => {
    expect(wireGuardKeyFromResourceKey('A'.repeat(42))).toBeUndefined();
    expect(wireGuardKeyFromResourceKey('A'.repeat(44))).toBeUndefined();
    expect(wireGuardKeyFromResourceKey(`${'A'.repeat(42)}!`)).toBeUndefined();
    // Non-zero trailing bits: a second spelling of the same key.
    expect(wireGuardKeyFromResourceKey(`${'A'.repeat(42)}B`)).toBeUndefined();
    expect(wireGuardKeyToResourceKey(KEY.slice(0, 43))).toBeUndefined();
  });

  it('parses interface and peer ids', () => {
    expect(parseWireGuardInterfaceResource(`${AGENT}:wg0`)).toEqual({
      host: AGENT,
      interface: 'wg0',
    });
    expect(parseWireGuardPeerResource(`${AGENT}:wg0:${RES_KEY}`)).toEqual({
      host: AGENT,
      interface: 'wg0',
      publicKey: KEY,
    });
    for (const bad of [
      '',
      AGENT,
      `${AGENT}:`,
      `${AGENT}:..`,
      `${AGENT}:a/b`,
      `:wg0`,
      `${AGENT}:wg0:x`,
    ]) {
      expect(parseWireGuardInterfaceResource(bad), bad).toBeUndefined();
    }
    for (const bad of [
      `${AGENT}:wg0`,
      `${AGENT}:wg0:${KEY}`,
      `${AGENT}:wg0:${RES_KEY}:x`,
      `${AGENT}:..:${RES_KEY}`,
      `${AGENT}:wg0:${'A'.repeat(42)}B`,
    ]) {
      expect(parseWireGuardPeerResource(bad), bad).toBeUndefined();
    }
  });
});

describe('allowed WireGuard calls', () => {
  it('maps the reads to the executor client; reads are not audited', async () => {
    const { invokeId } = s.broker.begin(ifaceContext());
    await handle(call(invokeId, 'wireguard.interface.list', { interface: 'wg0' }));
    await handle(call(invokeId, 'wireguard.peer.list', { interface: 'wg0' }));
    expect(s.executor.listWireGuardInterfaces).toHaveBeenCalledWith(actor, AGENT, 'wg0');
    expect(s.executor.listWireGuardPeers).toHaveBeenCalledWith(actor, AGENT, 'wg0');
    expect(await s.auditLog('plugin.executor_invoke')).toEqual([]);
  });

  it('interface.list without an interface is limited to the resource interface in the request', async () => {
    const { invokeId } = s.broker.begin(ifaceContext());
    await handle(call(invokeId, 'wireguard.interface.list'));
    expect(s.executor.listWireGuardInterfaces).toHaveBeenCalledWith(actor, AGENT, 'wg0');
    const peer = s.broker.begin(peerContext());
    await handle(call(peer.invokeId, 'wireguard.interface.list'));
    expect(s.executor.listWireGuardInterfaces).toHaveBeenLastCalledWith(actor, AGENT, 'wg0');
  });

  it('peers can list their interface', async () => {
    const { invokeId } = s.broker.begin(peerContext());
    await handle(call(invokeId, 'wireguard.peer.list', { interface: 'wg0' }));
    expect(s.executor.listWireGuardPeers).toHaveBeenCalledWith(actor, AGENT, 'wg0');
  });

  it('adds a peer on the interface resource and audits it without the result', async () => {
    const { invokeId } = s.broker.begin(ifaceContext());
    const result = (await handle(
      call(invokeId, 'wireguard.peer.add', {
        interface: 'wg0',
        allowedIps: '10.8.0.2/32',
        endpoint: 'vpn.example.com:51820',
      }),
    )) as { privateKey: string; config: string };
    expect(s.executor.addWireGuardPeer).toHaveBeenCalledWith(actor, AGENT, {
      interface: 'wg0',
      allowedIps: '10.8.0.2/32',
      endpoint: 'vpn.example.com:51820',
    });
    // The caller gets it, unchanged.
    expect(result.privateKey).toBe(FAKE_WG_PRIVATE_KEY);
    expect(result.config).toBe(FAKE_WG_CONFIG);
    expect(await s.auditLog('plugin.executor_invoke')).toMatchObject([
      {
        actor: 'u-op',
        outcome: 'success',
        details: {
          executorAction: 'wireguard.peer.add',
          host: AGENT,
          interface: 'wg0',
          allowedIps: '10.8.0.2/32',
          resourceKind: 'wireguard.interface',
          resourceId: `${AGENT}:wg0`,
        },
      },
    ]);
  });

  it('removes the own peer with a confirmation; the token never reaches the plugin or the audit', async () => {
    const { invokeId } = s.broker.begin(confirmedPeer());
    const result = await handle(
      call(invokeId, 'wireguard.peer.remove', { interface: 'wg0', publicKey: KEY }),
    );
    expect(s.executor.requestWireGuardPeerRemoveConfirmation).toHaveBeenCalledWith(
      actor,
      AGENT,
      'wg0',
      KEY,
    );
    expect(s.executor.removeWireGuardPeer).toHaveBeenCalledWith(
      actor,
      AGENT,
      'wg0',
      KEY,
      'tok-secret',
    );
    expect(result).toEqual({ removed: true });
    expect(JSON.stringify(result)).not.toContain('tok-secret');
    expect(await s.auditLog('plugin.executor_invoke')).toMatchObject([
      {
        outcome: 'success',
        details: {
          executorAction: 'wireguard.peer.remove',
          host: AGENT,
          interface: 'wg0',
          publicKey: KEY,
          resourceKind: 'wireguard.peer',
        },
      },
    ]);
    expect(JSON.stringify(await s.auditLog('plugin.'))).not.toContain('tok-secret');
  });

  it('a failed removal is audited with the error code only', async () => {
    s.executor.removeWireGuardPeer.mockRejectedValueOnce(new ExecutorActionError('upstream_error'));
    const { invokeId } = s.broker.begin(confirmedPeer());
    expect(
      await code(
        handle(call(invokeId, 'wireguard.peer.remove', { interface: 'wg0', publicKey: KEY })),
      ),
    ).toMatchObject({ code: -32010, message: 'executor_error:upstream_error' });
    expect(await s.auditLog('plugin.executor_invoke')).toMatchObject([
      { outcome: 'failure', details: { error: 'upstream_error' } },
    ]);
  });
});

describe('WireGuard refusals (permission_denied, audited, executor untouched)', () => {
  async function expectDenied(
    params: unknown,
    reason: string,
    ctx = ifaceContext(),
  ): Promise<void> {
    const { invokeId } = s.broker.begin(ctx);
    (params as { invokeId: string }).invokeId = invokeId;
    const before = executorCalls();
    const count = async () =>
      (await s.auditLog('plugin.executor_invoke')).filter(
        (e) =>
          e.outcome === 'failure' &&
          (e.details as { reason?: string }).reason === reason &&
          (e.details as { denied?: boolean }).denied === true,
      ).length;
    const entries = await count();
    expect(await code(handle(params))).toMatchObject({
      code: -32001,
      message: 'permission_denied',
    });
    expect(executorCalls()).toBe(before);
    expect(await count()).toBe(entries + 1);
  }

  it('another agent', async () => {
    const other = 'b'.repeat(32);
    await expectDenied(call('x', 'wireguard.interface.list', {}, other), 'out_of_scope');
    await expectDenied(
      call('x', 'wireguard.peer.list', { interface: 'wg0' }, other),
      'out_of_scope',
    );
    await expectDenied(
      call('x', 'wireguard.peer.add', { interface: 'wg0', allowedIps: '10.8.0.2/32' }, other),
      'out_of_scope',
    );
    await expectDenied(
      call('x', 'wireguard.peer.remove', { interface: 'wg0', publicKey: KEY }, other),
      'out_of_scope',
      confirmedPeer(),
    );
  });

  it('another interface', async () => {
    await expectDenied(call('x', 'wireguard.interface.list', { interface: 'wg1' }), 'out_of_scope');
    await expectDenied(call('x', 'wireguard.peer.list', { interface: 'wg1' }), 'out_of_scope');
    await expectDenied(
      call('x', 'wireguard.peer.add', { interface: 'wg1', allowedIps: '10.8.0.2/32' }),
      'out_of_scope',
    );
    await expectDenied(
      call('x', 'wireguard.peer.remove', { interface: 'wg1', publicKey: KEY }),
      'out_of_scope',
      confirmedPeer(),
    );
  });

  it('another public key, and remove on an interface resource', async () => {
    await expectDenied(
      call('x', 'wireguard.peer.remove', { interface: 'wg0', publicKey: OTHER_KEY }),
      'out_of_scope',
      confirmedPeer(),
    );
    await expectDenied(
      call('x', 'wireguard.peer.remove', { interface: 'wg0', publicKey: KEY }),
      'out_of_scope',
      ifaceContext({ destructive: true, confirmed: true }),
    );
  });

  it('add on a peer resource (the peer does not exist yet, so only the interface may add)', async () => {
    await expectDenied(
      call('x', 'wireguard.peer.add', { interface: 'wg0', allowedIps: '10.8.0.2/32' }),
      'out_of_scope',
      peerContext(),
    );
  });

  it('invalid or missing arguments', async () => {
    await expectDenied(call('x', 'wireguard.peer.list', {}), 'invalid_args');
    await expectDenied(call('x', 'wireguard.peer.add', { interface: 'wg0' }), 'invalid_args');
    await expectDenied(
      call('x', 'wireguard.peer.add', { allowedIps: '10.8.0.2/32' }),
      'invalid_args',
    );
    await expectDenied(
      call('x', 'wireguard.peer.add', {
        interface: 'wg0',
        allowedIps: '10.8.0.2/32',
        publicKey: KEY,
      }),
      'invalid_args',
    );
    await expectDenied(
      call('x', 'wireguard.peer.remove', { interface: 'wg0' }),
      'invalid_args',
      confirmedPeer(),
    );
    await expectDenied(
      call('x', 'wireguard.peer.remove', { publicKey: KEY }),
      'invalid_args',
      confirmedPeer(),
    );
    await expectDenied(
      call('x', 'wireguard.peer.remove', {
        interface: 'wg0',
        publicKey: KEY,
        allowedIps: '10.8.0.2/32',
      }),
      'invalid_args',
      confirmedPeer(),
    );
    await expectDenied(
      call('x', 'wireguard.interface.list', { interface: 'wg0', publicKey: KEY }),
      'invalid_args',
    );
  });

  it.each(['0.0.0.0/0', '::/0', '10.8.0.2/24', 'fd00:0:0::/64', '10.8.0.2/32,10.8.0.2/32'])(
    'allowed ips %s',
    async (allowedIps) => {
      await expectDenied(
        call('x', 'wireguard.peer.add', { interface: 'wg0', allowedIps }),
        'invalid_args',
      );
    },
  );

  it.each(['vpn:0', 'vpn:65536', 'vpn', 'a..b:1', '2001:db8::1:51820'])(
    'endpoint %s',
    async (endpoint) => {
      await expectDenied(
        call('x', 'wireguard.peer.add', { interface: 'wg0', allowedIps: '10.8.0.2/32', endpoint }),
        'invalid_args',
      );
    },
  );

  it('remove without confirm or for a non-destructive invoke; no token is requested', async () => {
    for (const ctx of [
      peerContext(),
      peerContext({ destructive: true }),
      peerContext({ confirmed: true }),
    ]) {
      await expectDenied(
        call('x', 'wireguard.peer.remove', { interface: 'wg0', publicKey: KEY }),
        'confirmation_missing',
        ctx,
      );
    }
    expect(s.executor.requestWireGuardPeerRemoveConfirmation).not.toHaveBeenCalled();
    expect(s.executor.removeWireGuardPeer).not.toHaveBeenCalled();
  });

  it('wrong resource kinds, and Docker actions on a wireguard resource', async () => {
    await expectDenied(
      call('x', 'wireguard.interface.list'),
      'resource_without_host',
      ifaceContext({ resourceKind: 'fake.box' }),
    );
    await expectDenied(
      call('x', 'wireguard.interface.list'),
      'resource_without_host',
      ifaceContext({ resourceId: `${AGENT}:..` }),
    );
    await expectDenied(
      call('x', 'wireguard.peer.list', { interface: 'wg0' }),
      'resource_without_host',
      peerContext({ resourceId: `${AGENT}:wg0` }),
    );
    await expectDenied(
      call('x', 'wireguard.interface.list'),
      'out_of_scope',
      ifaceContext({ resourceKind: 'docker.container', resourceId: `${AGENT}:c1` }),
    );
    await expectDenied(call('x', 'docker.container.list', {}), 'out_of_scope');
    await expectDenied(call('x', 'docker.container.start', { id: 'c1' }), 'out_of_scope');
    await expectDenied(call('x', 'k8s.cluster.list', {}), 'out_of_scope');
  });

  it('other wireguard actions, foreign families and foreign fields are invalid params', async () => {
    const { invokeId } = s.broker.begin(ifaceContext());
    for (const params of [
      call(invokeId, 'wireguard.peer.update', { interface: 'wg0' }),
      call(invokeId, 'wireguard.config.get', { interface: 'wg0' }),
      call(invokeId, 'wireguard.interface.create', { interface: 'wg1' }),
      call(invokeId, 'wireguard.peer.list', { interface: 'wg0', id: 'c1' }),
      call(invokeId, 'wireguard.peer.list', { interface: 'wg0', site: 'default' }),
      call(invokeId, 'wireguard.peer.list', { interface: 'wg0', node: 'pve1' }),
      call(invokeId, 'docker.container.list', { interface: 'wg0' }),
      call(invokeId, 'unifi.site.list', { publicKey: KEY }),
      call(invokeId, 'wireguard.peer.list', { interface: 'a/b' }),
      call(invokeId, 'wireguard.peer.add', {
        interface: 'wg0',
        allowedIps: Array.from({ length: 9 }, (_, i) => `10.8.0.${i}/32`).join(','),
      }),
      call(invokeId, 'wireguard.peer.list', { interface: '..' }),
      call(invokeId, 'wireguard.peer.list', { interface: 'a'.repeat(16) }),
      call(invokeId, 'wireguard.peer.remove', { interface: 'wg0', publicKey: KEY.slice(1) }),
      call(invokeId, 'wireguard.peer.remove', {
        interface: 'wg0',
        publicKey: `${'A'.repeat(42)}B=`,
      }),
    ]) {
      expect(await code(handle(params)), JSON.stringify(params)).toMatchObject({ code: -32602 });
    }
    expect(executorCalls()).toBe(0);
  });

  it('call limit applies', async () => {
    const { invokeId } = s.broker.begin(ifaceContext());
    for (let i = 0; i < MAX_EXECUTOR_CALLS_PER_INVOKE; i++) {
      await handle(call(invokeId, 'wireguard.interface.list', { interface: 'wg0' }));
    }
    expect(
      await code(handle(call(invokeId, 'wireguard.interface.list', { interface: 'wg0' }))),
    ).toMatchObject({ code: -32002 });
  });
});

describe('secrets of the add result', () => {
  type Spied = ReturnType<typeof vi.spyOn>;

  /** Captures the Nest logger, the console and everything the API stores. */
  function capture(): { text: () => Promise<string> } {
    const spies: Spied[] = [];
    for (const method of ['log', 'error', 'warn', 'debug', 'verbose', 'fatal'] as const) {
      spies.push(vi.spyOn(Logger.prototype, method).mockImplementation(() => undefined));
      spies.push(vi.spyOn(Logger, method).mockImplementation(() => undefined));
    }
    for (const method of ['log', 'info', 'warn', 'error', 'debug'] as const) {
      spies.push(vi.spyOn(console, method).mockImplementation(() => undefined));
    }
    return {
      text: async () => {
        const logged = spies.flatMap((spy) => spy.mock.calls).map((args) => JSON.stringify(args));
        const audit = JSON.stringify(await s.auditRepo.list());
        // Everything in the database, table by table.
        const tables = s.db.handle.client
          .prepare("SELECT name FROM sqlite_master WHERE type = 'table'")
          .all() as { name: string }[];
        const rows = tables.map((t) =>
          JSON.stringify(s.db.handle.client.prepare(`SELECT * FROM "${t.name}"`).all()),
        );
        return [...logged, audit, ...rows].join('\n');
      },
    };
  }

  const secrets = [
    FAKE_WG_PRIVATE_KEY,
    'SENTINELPRIVATEKEY',
    'Address = 10.8.0.2/32',
    'tok-secret',
  ];

  it('reaches the caller but no audit entry, log line or table', async () => {
    const seen = capture();
    const { invokeId } = s.broker.begin(ifaceContext());
    const result = await handle(
      call(invokeId, 'wireguard.peer.add', { interface: 'wg0', allowedIps: '10.8.0.2/32' }),
    );
    expect(JSON.stringify(result)).toContain(FAKE_WG_PRIVATE_KEY);
    const text = await seen.text();
    expect((await s.auditLog('plugin.executor_invoke')).length).toBe(1);
    for (const secret of secrets) expect(text, secret).not.toContain(secret);
  });

  it('stays out of everything when the executor fails', async () => {
    s.executor.addWireGuardPeer.mockRejectedValueOnce(new ExecutorActionError('upstream_error'));
    const seen = capture();
    const { invokeId } = s.broker.begin(ifaceContext());
    await code(
      handle(call(invokeId, 'wireguard.peer.add', { interface: 'wg0', allowedIps: '10.8.0.2/32' })),
    );
    const text = await seen.text();
    expect(text).toContain('upstream_error');
    for (const secret of secrets) expect(text, secret).not.toContain(secret);
  });

  it('is also kept out of a denied call and of the remove path', async () => {
    const seen = capture();
    const { invokeId } = s.broker.begin(peerContext());
    await code(
      handle(call(invokeId, 'wireguard.peer.remove', { interface: 'wg0', publicKey: KEY })),
    );
    const confirmed = s.broker.begin(confirmedPeer());
    await handle(
      call(confirmed.invokeId, 'wireguard.peer.remove', { interface: 'wg0', publicKey: KEY }),
    );
    const text = await seen.text();
    for (const secret of secrets) expect(text, secret).not.toContain(secret);
  });

  it('fits into the plugin RPC limits (4 KiB config)', () => {
    const config = `[Interface]\nPrivateKey = ${FAKE_WG_PRIVATE_KEY}\n${'#'.repeat(4096 - 80)}\n`;
    expect(config.length).toBeLessThanOrEqual(4096);
    const result = {
      interface: 'wg0',
      publicKey: KEY,
      allowedIps: ['10.8.0.2/32'],
      privateKey: KEY,
      config,
    };
    // Escaped newlines grow the JSON; it must stay far below one RPC message and the invoke result.
    expect(JSON.stringify({ data: result }).length).toBeLessThan(MAX_INVOKE_RESULT_BYTES / 2);
  });
});
