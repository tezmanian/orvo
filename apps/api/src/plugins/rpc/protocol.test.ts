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
});
