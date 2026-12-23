import { describe, expect, it } from 'vitest';
import {
  MAX_DETAILS_BYTES,
  REDACTED,
  isSecretKey,
  redactDetails,
  redactSecrets,
} from './redact.js';

describe('isSecretKey', () => {
  it.each([
    'password',
    'Password',
    'newPassword',
    'PASSWD',
    'token',
    'sessionToken',
    'session_token',
    'x-csrf-token',
    'authorization',
    'Authorization',
    'cookie',
    'Set-Cookie',
    'apiKey',
    'api_key',
    'API-KEY',
    'totp',
    'totpCode',
    'secret',
    'clientSecret',
    'privateKey',
    'presharedKey',
    'preshared_key',
    'wgConfig',
    'clientConfig',
    'psk',
    'private_key',
    'credential',
    'code',
    'otp',
  ])('treats %s as secret', (key) => {
    expect(isSecretKey(key)).toBe(true);
  });

  it.each(['username', 'ip', 'reason', 'statusCode', 'method', 'route', 'step', 'role', 'count'])(
    'keeps %s',
    (key) => {
      expect(isSecretKey(key)).toBe(false);
    },
  );
});

describe('redactSecrets', () => {
  it('masks secret values and keeps harmless ones', () => {
    expect(
      redactSecrets({ username: 'alice', password: 'hunter2', apiKey: 'k', ip: '10.0.0.1' }),
    ).toEqual({ username: 'alice', password: REDACTED, apiKey: REDACTED, ip: '10.0.0.1' });
  });

  it('masks nested objects and arrays, whatever the value type', () => {
    const result = redactSecrets({
      user: { name: 'a', credentials: { token: 't', list: [{ secret: 's', ok: 1 }] } },
      items: [{ authorization: 'Bearer x' }, { cookie: 'sid=1' }],
      totp: 123456,
      privateKey: { pem: 'x' },
    });
    expect(result).toEqual({
      user: { name: 'a', credentials: REDACTED },
      items: [{ authorization: REDACTED }, { cookie: REDACTED }],
      totp: REDACTED,
      privateKey: REDACTED,
    });
    expect(JSON.stringify(result)).not.toMatch(/Bearer|sid=1|123456/);
  });

  it('redacts secret keys inside nested non-secret containers', () => {
    expect(redactSecrets({ headers: [{ name: 'a', Authorization: 'x' }] })).toEqual({
      headers: [{ name: 'a', Authorization: REDACTED }],
    });
  });

  it('does not mutate its input', () => {
    const input = { password: 'p', nested: { token: 't', list: [{ secret: 's' }] } };
    const copy = structuredClone(input);
    const result = redactSecrets(input);
    expect(input).toEqual(copy);
    expect(result).not.toBe(input);
  });

  it('survives cycles', () => {
    const a: Record<string, unknown> = { name: 'a' };
    a.self = a;
    a.list = [a];
    expect(redactSecrets(a)).toEqual({ name: 'a', self: '[CIRCULAR]', list: ['[CIRCULAR]'] });
  });

  it('does not flag a value that merely appears twice as circular', () => {
    const shared = { x: 1 };
    expect(redactSecrets({ a: shared, b: shared })).toEqual({ a: { x: 1 }, b: { x: 1 } });
  });

  it('limits the depth', () => {
    let deep: Record<string, unknown> = { leaf: 'x', password: 'p' };
    for (let i = 0; i < 50; i++) {
      deep = { child: deep };
    }
    const text = JSON.stringify(redactSecrets(deep));
    expect(text).toContain('[TRUNCATED]');
    expect(text).not.toContain('"p"');
  });

  it('handles dates, bigint, functions, errors and primitives', () => {
    expect(
      redactSecrets({
        at: new Date('2026-01-01T00:00:00.000Z'),
        big: 10n,
        fn: () => 1,
        err: Object.assign(new Error('contains password=abc'), { name: 'Boom' }),
        n: Number.NaN,
        nothing: null,
      }),
    ).toEqual({
      at: '2026-01-01T00:00:00.000Z',
      big: '10',
      err: { name: 'Boom' },
      n: 'NaN',
      nothing: null,
    });
    expect(redactSecrets('plain')).toBe('plain');
    expect(redactSecrets(null)).toBeNull();
  });

  it('shortens very long strings', () => {
    expect(
      (redactSecrets({ text: 'x'.repeat(5000) }) as { text: string }).text.length,
    ).toBeLessThan(1100);
  });
});

describe('redactDetails', () => {
  it('replaces oversized details by their key names', () => {
    const big: Record<string, unknown> = {};
    for (let i = 0; i < 90; i++) {
      big[`k${i}`] = 'v'.repeat(1000);
    }
    const result = redactDetails(big);
    expect(JSON.stringify(result).length).toBeLessThan(MAX_DETAILS_BYTES);
    expect(result.truncated).toBe(true);
    expect(result.keys).toContain('k0');
  });

  it('keeps small details', () => {
    expect(redactDetails({ a: 1, password: 'x' })).toEqual({ a: 1, password: REDACTED });
  });
});
