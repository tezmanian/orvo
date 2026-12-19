import { describe, expect, it } from 'vitest';
import {
  CORE_METHODS,
  SUPPORTED_MANIFEST_VERSIONS,
  isCoreMethod,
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
    expect([...CORE_METHODS]).toEqual(['core.handshake', 'core.health', 'core.shutdown']);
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
