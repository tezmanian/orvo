import { describe, expect, it } from 'vitest';
import {
  base32Decode,
  base32Encode,
  generateTotpSecret,
  hotp,
  otpauthUri,
  totpAt,
  totpStep,
  verifyTotp,
} from './totp.js';

// RFC 6238 appendix B (SHA-1, 8 digits) with the ASCII secret "12345678901234567890".
const RFC_KEY = Buffer.from('12345678901234567890');

describe('TOTP primitives', () => {
  it.each([
    [59, '94287082'],
    [1111111109, '07081804'],
    [1111111111, '14050471'],
    [1234567890, '89005924'],
    [2000000000, '69279037'],
    [20000000000, '65353130'],
  ])('matches the RFC 6238 test vector at t=%i', (seconds, expected) => {
    expect(totpAt(RFC_KEY, seconds * 1000, 8)).toBe(expected);
  });

  it('matches the RFC 4226 HOTP test vectors', () => {
    const expected = ['755224', '287082', '359152', '969429', '338314', '254676'];
    expected.forEach((code, counter) => expect(hotp(RFC_KEY, counter)).toBe(code));
  });

  it('round-trips base32 (RFC 4648 vectors)', () => {
    expect(base32Encode(Buffer.from('foobar'))).toBe('MZXW6YTBOI');
    expect(base32Decode('MZXW6YTBOI').toString()).toBe('foobar');
    expect(base32Decode('mzxw6ytboi======').toString()).toBe('foobar');
    expect(() => base32Decode('not base32!')).toThrow();
    const secret = generateTotpSecret();
    expect(secret).toMatch(/^[A-Z2-7]{32}$/);
    expect(base32Encode(base32Decode(secret))).toBe(secret);
  });

  it('builds an otpauth URI', () => {
    const uri = otpauthUri('ABC234', 'alice');
    expect(uri.startsWith('otpauth://totp/Orvo:alice?')).toBe(true);
    expect(uri).toContain('secret=ABC234');
    expect(uri).toContain('digits=6');
    expect(uri).toContain('period=30');
  });
});

describe('verifyTotp', () => {
  const secret = base32Encode(RFC_KEY);
  const now = 1_700_000_000_000;
  const step = totpStep(now);
  const codeAt = (s: number) => hotp(RFC_KEY, s);

  it('accepts the current code and returns its step', () => {
    expect(verifyTotp(secret, codeAt(step), now, null)).toBe(step);
  });

  it('accepts codes from the neighbouring windows but not further away', () => {
    expect(verifyTotp(secret, codeAt(step - 1), now, null)).toBe(step - 1);
    expect(verifyTotp(secret, codeAt(step + 1), now, null)).toBe(step + 1);
    expect(verifyTotp(secret, codeAt(step - 2), now, null)).toBeUndefined();
    expect(verifyTotp(secret, codeAt(step + 2), now, null)).toBeUndefined();
  });

  it('rejects wrong and malformed codes', () => {
    const wrong = codeAt(step) === '000000' ? '000001' : '000000';
    expect(verifyTotp(secret, wrong, now, null)).toBeUndefined();
    expect(verifyTotp(secret, '12345', now, null)).toBeUndefined();
    expect(verifyTotp(secret, 'abcdef', now, null)).toBeUndefined();
    expect(verifyTotp(secret, ' 123456', now, null)).toBeUndefined();
  });

  it('rejects a replay of an already used step (and older ones)', () => {
    expect(verifyTotp(secret, codeAt(step), now, step)).toBeUndefined();
    expect(verifyTotp(secret, codeAt(step - 1), now, step)).toBeUndefined();
    expect(verifyTotp(secret, codeAt(step + 1), now, step)).toBe(step + 1);
  });
});
