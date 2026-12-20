import { describe, expect, it } from 'vitest';
import {
  CORE_METHODS,
  MAX_INVOKE_RESULT_BYTES,
  PLUGIN_METHODS,
  PROTOCOL_VERSION,
  SUPPORTED_MANIFEST_VERSIONS,
  executorInvokeParamsSchema,
  invokeParamsSchema,
  invokeResultSchema,
  isCoreMethod,
  isPluginMethod,
  parseMessage,
} from './protocol.js';

describe('parseMessage', () => {
  it('accepts requests, notifications and both kinds of responses', () => {
    expect(parseMessage({ jsonrpc: '2.0', id: 1, method: 'core.health' })).toBeDefined();
    expect(parseMessage({ jsonrpc: '2.0', method: 'x', params: { a: 1 } })).toBeDefined();
    expect(parseMessage({ jsonrpc: '2.0', id: 'a', result: { status: 'ok' } })).toBeDefined();
    expect(
      parseMessage({ jsonrpc: '2.0', id: null, error: { code: -32700, message: 'bad' } }),
    ).toBeDefined();
  });

  it.each([
    ['wrong version', { jsonrpc: '1.0', id: 1, method: 'x' }],
    ['no version', { id: 1, method: 'x' }],
    ['missing method and result', { jsonrpc: '2.0', id: 1 }],
    ['extra field', { jsonrpc: '2.0', id: 1, method: 'x', extra: true }],
    ['fractional id', { jsonrpc: '2.0', id: 1.5, method: 'x' }],
    ['object id', { jsonrpc: '2.0', id: {}, method: 'x' }],
    ['result and error', { jsonrpc: '2.0', id: 1, result: 1, error: { code: 1, message: 'x' } }],
    ['error without code', { jsonrpc: '2.0', id: 1, error: { message: 'x' } }],
    ['array', []],
    ['string', 'hello'],
    ['null', null],
  ])('rejects %s', (_name, value) => {
    expect(parseMessage(value)).toBeUndefined();
  });
});

describe('method whitelist', () => {
  it('contains only lifecycle methods and no exec or http method', () => {
    expect([...CORE_METHODS]).toEqual([
      'core.handshake',
      'core.health',
      'core.shutdown',
      'plugin.invoke',
    ]);
    expect([...PLUGIN_METHODS]).toEqual(['core.executor.invoke']);
    for (const method of CORE_METHODS) expect(method).not.toMatch(/exec|http|shell|command|fetch/);
  });

  it('does not accept unknown methods', () => {
    expect(isCoreMethod('core.health')).toBe(true);
    for (const m of ['exec', 'core.exec', 'http.request', 'core.health ', '']) {
      expect(isCoreMethod(m)).toBe(false);
    }
  });

  it('supports the current manifest version', () => {
    expect(SUPPORTED_MANIFEST_VERSIONS).toContain(1);
    expect(SUPPORTED_MANIFEST_VERSIONS).not.toContain(0);
  });
});

describe('invoke schemas', () => {
  const invoke = {
    invokeId: 'abc-123',
    action: 'inspect',
    resourceKind: 'docker.container',
    resourceId: 'local:abc',
    input: { note: 'x' },
  };

  it('uses a new protocol version and knows the one plugin method', () => {
    expect(PROTOCOL_VERSION).toBe(2);
    expect(isPluginMethod('core.executor.invoke')).toBe(true);
    for (const m of ['core.health', 'exec', 'docker.container.stop', '']) {
      expect(isPluginMethod(m)).toBe(false);
    }
    expect([...PLUGIN_METHODS]).toHaveLength(1);
  });

  it('accepts valid plugin.invoke params and rejects unknown fields or bad ids', () => {
    expect(invokeParamsSchema.safeParse(invoke).success).toBe(true);
    expect(invokeParamsSchema.safeParse({ ...invoke, extra: 1 }).success).toBe(false);
    expect(invokeParamsSchema.safeParse({ ...invoke, resourceId: '../x' }).success).toBe(false);
    expect(invokeParamsSchema.safeParse({ ...invoke, resourceId: 'a'.repeat(101) }).success).toBe(
      false,
    );
    expect(invokeParamsSchema.safeParse({ ...invoke, input: 'x' }).success).toBe(false);
  });

  it('limits the size of a plugin.invoke result', () => {
    expect(invokeResultSchema.safeParse({ data: { a: 1 } }).success).toBe(true);
    expect(
      invokeResultSchema.safeParse({ data: { a: 'x'.repeat(MAX_INVOKE_RESULT_BYTES) } }).success,
    ).toBe(false);
    expect(invokeResultSchema.safeParse({ other: 1 }).success).toBe(false);
  });

  it('accepts only fixed executor actions with strict arguments', () => {
    const call = {
      invokeId: 'i1',
      action: 'docker.container.stop',
      host: 'local',
      args: { id: 'a1' },
    };
    expect(executorInvokeParamsSchema.safeParse(call).success).toBe(true);
    expect(executorInvokeParamsSchema.parse({ ...call, args: undefined }).args).toEqual({});
    for (const bad of [
      { ...call, action: 'docker.container.exec' },
      { ...call, action: 'http.request' },
      { ...call, host: '../etc' },
      { ...call, user: 'admin' },
      { ...call, args: { id: 'a1', cmd: 'sh' } },
      { ...call, args: { id: '; rm' } },
    ]) {
      expect(executorInvokeParamsSchema.safeParse(bad).success, JSON.stringify(bad)).toBe(false);
    }
  });

  describe('Proxmox actions', () => {
    const base = { invokeId: 'i1', host: 'lab' };
    const guest = { node: 'pve1', type: 'qemu', vmid: 101 };
    const ok = (action: string, args: object) =>
      executorInvokeParamsSchema.safeParse({ ...base, action, args }).success;

    it('accepts the eight Proxmox actions with their args', () => {
      expect(ok('proxmox.cluster.status', {})).toBe(true);
      expect(ok('proxmox.node.list', {})).toBe(true);
      expect(ok('proxmox.guest.list', {})).toBe(true);
      expect(ok('proxmox.guest.list', { type: 'all', node: 'pve1' })).toBe(true);
      for (const verb of ['status', 'start', 'shutdown', 'reboot', 'stop']) {
        expect(ok(`proxmox.guest.${verb}`, guest), verb).toBe(true);
      }
    });

    it('checks node, type and vmid bounds', () => {
      for (const args of [
        { ...guest, node: '' },
        { ...guest, node: '-pve' },
        { ...guest, node: 'pve/1' },
        { ...guest, node: 'a'.repeat(64) },
        { ...guest, type: 'vm' },
        { ...guest, vmid: 99 },
        { ...guest, vmid: 1_000_000_000 },
        { ...guest, vmid: 1.5 },
        { ...guest, vmid: '101' },
      ]) {
        expect(ok('proxmox.guest.start', args), JSON.stringify(args)).toBe(false);
      }
      expect(ok('proxmox.guest.start', { ...guest, vmid: 100 })).toBe(true);
      expect(ok('proxmox.guest.start', { ...guest, vmid: 999_999_999 })).toBe(true);
      expect(ok('proxmox.guest.start', { ...guest, node: 'a'.repeat(63) })).toBe(true);
    });

    it("allows type 'all' only for proxmox.guest.list", () => {
      expect(ok('proxmox.guest.status', { ...guest, type: 'all' })).toBe(false);
      expect(ok('proxmox.guest.stop', { ...guest, type: 'all' })).toBe(false);
    });

    it('rejects foreign families and unknown fields, and Proxmox fields elsewhere', () => {
      expect(ok('proxmox.guest.status', { ...guest, id: 'c1' })).toBe(false);
      expect(ok('proxmox.guest.status', { ...guest, site: 'default' })).toBe(false);
      expect(ok('proxmox.guest.status', { ...guest, cmd: 'x' })).toBe(false);
      expect(ok('docker.container.list', { node: 'pve1' })).toBe(false);
      expect(ok('docker.container.start', { id: 'c1', vmid: 101 })).toBe(false);
      expect(ok('unifi.site.list', { type: 'qemu' })).toBe(false);
      expect(ok('proxmox.guest.nuke', guest)).toBe(false);
    });
  });

  describe('UniFi actions', () => {
    const base = { invokeId: 'i1', host: 'home' };
    const mac = 'aa:bb:cc:dd:ee:01';

    it('accepts the four UniFi actions with site/mac and lower-cases the mac', () => {
      for (const [action, args] of [
        ['unifi.site.list', {}],
        ['unifi.device.list', { site: 'default' }],
        ['unifi.client.list', { site: 'default' }],
        ['unifi.device.restart', { site: 'default', mac }],
      ] as const) {
        expect(executorInvokeParamsSchema.safeParse({ ...base, action, args }).success).toBe(true);
      }
      const upper = executorInvokeParamsSchema.parse({
        ...base,
        action: 'unifi.device.restart',
        args: { site: 'default', mac: 'AA:BB:CC:DD:EE:01' },
      });
      expect(upper.args.mac).toBe(mac);
    });

    it('rejects unknown fields, invalid site/mac and Docker fields', () => {
      for (const [action, args] of [
        ['unifi.device.list', { site: '../x' }],
        ['unifi.device.list', { site: '' }],
        ['unifi.device.restart', { site: 'default', mac: 'aabbccddee01' }],
        ['unifi.device.restart', { site: 'default', mac: 'aa:bb:cc:dd:ee' }],
        ['unifi.device.restart', { site: 'default', mac: 'zz:bb:cc:dd:ee:01' }],
        ['unifi.device.list', { site: 'default', cmd: 'x' }],
        ['unifi.device.list', { site: 'default', id: 'c1' }],
        ['unifi.site.list', { all: true }],
      ] as const) {
        expect(
          executorInvokeParamsSchema.safeParse({ ...base, action, args }).success,
          JSON.stringify({ action, args }),
        ).toBe(false);
      }
    });

    it('rejects UniFi fields on Docker actions and keeps Docker calls unchanged', () => {
      for (const args of [{ site: 'default' }, { id: 'c1', mac }]) {
        expect(
          executorInvokeParamsSchema.safeParse({ ...base, action: 'docker.container.start', args })
            .success,
        ).toBe(false);
      }
      expect(
        executorInvokeParamsSchema.parse({
          ...base,
          action: 'docker.container.list',
          args: { all: true },
        }),
      ).toEqual({ ...base, action: 'docker.container.list', args: { all: true } });
      expect(
        executorInvokeParamsSchema.parse({
          ...base,
          action: 'docker.container.inspect',
          args: { id: 'c1' },
        }),
      ).toEqual({ ...base, action: 'docker.container.inspect', args: { id: 'c1' } });
    });
  });
});
