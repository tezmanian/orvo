import { describe, expect, it } from 'vitest';
import { clearSessionCookie, parseCookies, serializeSessionCookie } from './cookies.js';

describe('cookies', () => {
  it('parses a Cookie header', () => {
    expect(parseCookies('a=1; orvo_session=abc; b="x y"')).toEqual({
      a: '1',
      orvo_session: 'abc',
      b: 'x y',
    });
    expect(parseCookies(undefined)).toEqual({});
    expect(parseCookies('garbage; =x; ok=1')).toEqual({ ok: '1' });
  });

  it('keeps the first value of a duplicated cookie', () => {
    expect(parseCookies('orvo_session=first; orvo_session=second')).toEqual({
      orvo_session: 'first',
    });
  });

  it('sets httpOnly, SameSite=Strict and Secure by default', () => {
    const cookie = serializeSessionCookie('tok', { secure: true, maxAgeSeconds: 3600 });
    expect(cookie).toBe(
      'orvo_session=tok; Path=/; Max-Age=3600; HttpOnly; SameSite=Strict; Secure',
    );
  });

  it('omits Secure when configured for local http', () => {
    const cookie = serializeSessionCookie('tok', { secure: false, maxAgeSeconds: 60 });
    expect(cookie).toContain('HttpOnly');
    expect(cookie).toContain('SameSite=Strict');
    expect(cookie).not.toContain('Secure');
  });

  it('clears the cookie', () => {
    expect(clearSessionCookie(true)).toContain('Max-Age=0');
    expect(clearSessionCookie(true)).toContain('orvo_session=;');
  });
});
