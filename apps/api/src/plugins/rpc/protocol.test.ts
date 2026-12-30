import { readFileSync, readdirSync } from 'node:fs';
import { describe, expect, it } from 'vitest';
import {
  CORE_METHODS,
  EXECUTOR_ACTIONS,
  MAX_RESOURCE_LIST_BYTES,
  READ_ONLY_EXECUTOR_ACTIONS,
  listParamsSchema,
  listResultSchema,
  MAX_INVOKE_RESULT_BYTES,
  PLUGIN_METHODS,
  PROTOCOL_VERSION,
  SUPPORTED_MANIFEST_VERSIONS,
  executorInvokeParamsSchema,
  invokeParamsSchema,
  invokeResultSchema,
  isCoreMethod,
  isPluginMethod,
  isWireGuardEndpoint,
  parseMessage,
  parseWireGuardAllowedIps,
  resourceIdSchema,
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
      'plugin.resources.list',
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
    expect(PROTOCOL_VERSION).toBe(3);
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

describe('Kubernetes actions and resource ids', () => {
  const base = { invokeId: 'i1', host: 'prod' };
  const parse = (action: string, args: object) =>
    executorInvokeParamsSchema.safeParse({ ...base, action, args });

  it('accepts the six k8s actions with their args and not k8s.pod.logs', () => {
    expect(parse('k8s.cluster.list', {}).success).toBe(true);
    expect(parse('k8s.namespace.list', {}).success).toBe(true);
    expect(parse('k8s.workload.list', { namespace: 'shop', kind: 'daemonset' }).success).toBe(true);
    expect(parse('k8s.pod.list', { namespace: 'shop' }).success).toBe(true);
    expect(
      parse('k8s.workload.restart', { namespace: 'shop', kind: 'deployment', name: 'web.v1' })
        .success,
    ).toBe(true);
    expect(
      parse('k8s.workload.scale', {
        namespace: 'shop',
        kind: 'statefulset',
        name: 'db',
        replicas: 0,
      }).success,
    ).toBe(true);
    expect(parse('k8s.pod.logs', { namespace: 'shop' }).success).toBe(false);
    expect(parse('k8s.workload.exec', {}).success).toBe(false);
  });

  it('rejects malformed k8s args', () => {
    for (const args of [
      { namespace: 'Shop' },
      { namespace: 'a'.repeat(64) },
      { namespace: 'shop', kind: 'pod' },
      { namespace: 'shop', name: '-x' },
      { namespace: 'shop', name: 'a'.repeat(254) },
      { namespace: 'shop', name: 'a..b' },
      { namespace: 'shop', replicas: 1.5 },
      { namespace: 'shop', replicas: '3' },
      { namespace: 'shop', extra: 1 },
    ]) {
      expect(parse('k8s.workload.scale', args).success, JSON.stringify(args)).toBe(false);
    }
  });

  it('allows k8s fields only on k8s actions and other fields not on k8s actions', () => {
    for (const action of [
      'docker.container.list',
      'unifi.site.list',
      'proxmox.node.list',
    ] as const) {
      for (const args of [
        { namespace: 'shop' },
        { kind: 'deployment' },
        { name: 'x' },
        { replicas: 1 },
      ]) {
        expect(parse(action, args).success, `${action} ${JSON.stringify(args)}`).toBe(false);
      }
    }
    for (const args of [
      { id: 'c1' },
      { all: true },
      { site: 'default' },
      { mac: 'aa:bb:cc:dd:ee:01' },
      { node: 'pve1' },
      { type: 'qemu' },
      { vmid: 101 },
    ]) {
      expect(parse('k8s.workload.list', args).success, JSON.stringify(args)).toBe(false);
    }
  });

  it('accepts Kubernetes resource ids and keeps the old ids unchanged', () => {
    const ok = (resourceId: string) =>
      invokeParamsSchema.safeParse({
        invokeId: 'abc',
        action: 'restart',
        resourceKind: 'kubernetes.workload',
        resourceId,
        input: {},
      }).success;
    expect(ok('prod:shop/deployment/web')).toBe(true);
    expect(ok(`prod:shop/deployment/${'a'.repeat(253)}`)).toBe(true);
    // Ids without `/` keep their old behaviour, including the limit of 100.
    for (const id of ['local:abc', 'lab:pve1:qemu:101', 'ep:default:aa:bb:cc:dd:ee:01', 'a..b']) {
      expect(ok(id), id).toBe(true);
    }
    expect(ok('a'.repeat(100))).toBe(true);
    expect(ok('a'.repeat(101))).toBe(false);
    for (const id of ['../x', 'a b', 'a\\b', 'a?b', 'a%2Fb', ':x', '-x', '']) {
      expect(ok(id), id).toBe(false);
    }
  });

  it('rejects dangerous slash forms', () => {
    const ok = (resourceId: string) => resourceIdSchema.safeParse(resourceId).success;
    for (const id of [
      'a/../b',
      'a/..',
      '..',
      'a//b',
      '/a/b',
      'a/b/',
      'a/b/c/d',
      'a/./b',
      'a/b/c/',
      `a:b/c/${'d'.repeat(300)}`,
    ]) {
      expect(ok(id), id).toBe(false);
    }
    expect(ok('a:b/c/d')).toBe(true);
    expect(ok('a/b')).toBe(true);
  });
});

describe('WireGuard actions and resource ids', () => {
  const KEY = Buffer.alloc(32, 3).toString('base64');
  const base = { invokeId: 'i1', host: 'a'.repeat(32) };
  const parse = (action: string, args: object) =>
    executorInvokeParamsSchema.safeParse({ ...base, action, args });

  it('accepts the four actions with their args and no other wireguard action', () => {
    expect(parse('wireguard.interface.list', {}).success).toBe(true);
    expect(parse('wireguard.interface.list', { interface: 'wg0' }).success).toBe(true);
    expect(parse('wireguard.peer.list', { interface: 'wg-0.x_1' }).success).toBe(true);
    expect(
      parse('wireguard.peer.add', {
        interface: 'wg0',
        allowedIps: '10.8.0.2/32,fd00::/64',
        endpoint: '[2001:db8::1]:51820',
      }).success,
    ).toBe(true);
    expect(parse('wireguard.peer.remove', { interface: 'wg0', publicKey: KEY }).success).toBe(true);
    expect(parse('wireguard.peer.update', {}).success).toBe(false);
    expect(parse('wireguard.config.get', {}).success).toBe(false);
  });

  it('rejects malformed args', () => {
    for (const args of [
      { interface: 'a/b' },
      { interface: '..' },
      { interface: '.' },
      { interface: 'all' },
      { interface: 'a'.repeat(16) },
      { interface: 'wg=0' },
      { interface: '-wg' },
      { publicKey: KEY.slice(0, 43) },
      { publicKey: `${KEY.slice(0, 42)}!=` },
      { publicKey: `${'A'.repeat(42)}B=` },
      { id: 'c1' },
      { site: 'default' },
      { node: 'pve1' },
      { namespace: 'shop' },
    ]) {
      expect(parse('wireguard.peer.remove', args).success, JSON.stringify(args)).toBe(false);
    }
  });

  it('allows wireguard fields only on wireguard actions', () => {
    for (const action of ['docker.container.list', 'unifi.site.list', 'k8s.namespace.list']) {
      expect(parse(action, { interface: 'wg0' }).success, action).toBe(false);
      expect(parse(action, { publicKey: KEY }).success, action).toBe(false);
    }
  });

  it('parseWireGuardAllowedIps mirrors the executor', () => {
    expect(parseWireGuardAllowedIps('10.8.0.0/24,fd00::/64')).toEqual(['10.8.0.0/24', 'fd00::/64']);
    expect(parseWireGuardAllowedIps('10.8.0.2/32')).toEqual(['10.8.0.2/32']);
    for (const bad of [
      '0.0.0.0/0',
      '::/0',
      '10.8.0.2/24',
      '10.8.0.2',
      '10.8.0.2/33',
      '010.8.0.2/32',
      'FD00::/64',
      'fd00:0:0::/64',
      '::ffff:1.2.3.4/128',
      '10.8.0.2/32,10.8.0.2/32',
      '10.8.0.2/032',
      Array.from({ length: 9 }, (_, i) => `10.8.0.${i}/32`).join(','),
      '',
    ]) {
      expect(parseWireGuardAllowedIps(bad), bad).toBeUndefined();
    }
    expect(
      parseWireGuardAllowedIps(Array.from({ length: 8 }, (_, i) => `10.8.0.${i}/32`).join(',')),
    ).toHaveLength(8);
  });

  it('isWireGuardEndpoint accepts host:port with a valid port only', () => {
    for (const ok of ['vpn.example.com:51820', '1.2.3.4:1', '[2001:db8::1]:65535']) {
      expect(isWireGuardEndpoint(ok), ok).toBe(true);
    }
    for (const bad of [
      'vpn:0',
      'vpn:65536',
      'vpn:051',
      'vpn',
      '2001:db8::1:51820',
      'a..b:1',
      ':1',
      '[::1]',
    ]) {
      expect(isWireGuardEndpoint(bad), bad).toBe(false);
    }
  });

  it('resource ids with a base64url key pass; existing ids are unchanged', () => {
    const key = KEY.slice(0, 43).replace(/\+/g, '-').replace(/\//g, '_');
    const agent = 'a'.repeat(32);
    expect(resourceIdSchema.safeParse(`${agent}:wg0:${key}`).success).toBe(true);
    expect(resourceIdSchema.safeParse(`${agent}:wg0`).success).toBe(true);
    for (const id of [
      'home:c1',
      'home:default:aa:bb:cc:dd:ee:01',
      'lab:pve1:qemu:101',
      'prod:shop/deployment/web',
    ]) {
      expect(resourceIdSchema.safeParse(id).success, id).toBe(true);
    }
    for (const id of ['prod:shop/../web', 'prod:shop//web', 'a/b/c/d', `${agent}:wg0:${KEY}`]) {
      expect(resourceIdSchema.safeParse(id).success, id).toBe(false);
    }
  });
});

describe('plugin.resources.list schemas', () => {
  const params = { invokeId: 'abc-1', kind: 'docker.container', filter: { host: 'h1', all: true } };

  it('accepts a closed filter and rejects unknown keys or bad values', () => {
    expect(listParamsSchema.safeParse(params).success).toBe(true);
    expect(listParamsSchema.safeParse({ ...params, filter: undefined }).success).toBe(true);
    expect(listParamsSchema.safeParse({ ...params, filter: { cmd: 'x' } }).success).toBe(false);
    expect(listParamsSchema.safeParse({ ...params, filter: { host: '../x' } }).success).toBe(false);
    expect(listParamsSchema.safeParse({ ...params, extra: 1 }).success).toBe(false);
    expect(listParamsSchema.safeParse({ ...params, kind: 'Bad Kind' }).success).toBe(false);
  });

  it('accepts scalar fields only and limits the size', () => {
    expect(
      listResultSchema.safeParse({ items: [{ id: 'a', name: 'x', n: 1, b: true, z: null }] })
        .success,
    ).toBe(true);
    expect(listResultSchema.safeParse({ items: [{ id: 'a', name: { x: 1 } }] }).success).toBe(
      false,
    );
    expect(listResultSchema.safeParse({ items: [{ id: 'a', name: ['x'] }] }).success).toBe(false);
    expect(listResultSchema.safeParse({ items: [{ name: 'x' }] }).success).toBe(false);
    const big = Array.from({ length: 80 }, (_, i) => ({ id: `a${i}`, name: 'x'.repeat(500) }));
    expect(JSON.stringify({ items: big }).length).toBeGreaterThan(MAX_RESOURCE_LIST_BYTES);
    expect(listResultSchema.safeParse({ items: big }).success).toBe(false);
  });
});

describe('read-only executor actions', () => {
  it('is exactly this list of reads', () => {
    expect([...READ_ONLY_EXECUTOR_ACTIONS].sort()).toEqual(
      [
        'docker.container.list',
        'dococd.api.health',
        'dococd.job.list',
        'dococd.project.get',
        'dococd.project.list',
        'dococd.run.get',
        'dococd.run.list',
        'dococd.syncwindow.list',
        'k8s.cluster.list',
        'k8s.namespace.list',
        'k8s.pod.list',
        'k8s.workload.list',
        'proxmox.cluster.status',
        'proxmox.guest.list',
        'proxmox.node.list',
        'unifi.client.list',
        'unifi.device.list',
        'unifi.site.list',
        'wireguard.interface.list',
        'wireguard.peer.list',
      ].sort(),
    );
    for (const action of READ_ONLY_EXECUTOR_ACTIONS) {
      expect(EXECUTOR_ACTIONS).toContain(action);
    }
  });
});

describe('plugin packages', () => {
  it('speak the same protocol version as the core', () => {
    const root = new URL('../../../../../plugins/', import.meta.url);
    const packages = readdirSync(root, { withFileTypes: true }).filter((d) => d.isDirectory());
    expect(packages.length).toBeGreaterThanOrEqual(3);
    for (const dir of packages) {
      const found = ['src/protocol.ts', 'src/rpc.ts']
        .map((f) => {
          try {
            return readFileSync(new URL(`${dir.name}/${f}`, root), 'utf8');
          } catch {
            return '';
          }
        })
        .map((text) => /export const PROTOCOL_VERSION = (\d+);/.exec(text)?.[1])
        .find((v) => v !== undefined);
      expect({ plugin: dir.name, version: found }).toEqual({
        plugin: dir.name,
        version: String(PROTOCOL_VERSION),
      });
    }
  });
});
