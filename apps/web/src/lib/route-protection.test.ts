import { describe, expect, it } from 'vitest';
import {
  decideAuthPage,
  decideByCookie,
  decideProtected,
  isPublicPath,
  loginRedirectPath,
  safeNextPath,
} from './route-protection';

describe('isPublicPath', () => {
  it('knows the auth pages', () => {
    expect(isPublicPath('/login')).toBe(true);
    expect(isPublicPath('/setup')).toBe(true);
    expect(isPublicPath('/setup/')).toBe(true);
  });

  it('treats everything else as protected', () => {
    for (const path of ['/', '/plugins', '/settings', '/login/x', '/loginx']) {
      expect(isPublicPath(path)).toBe(false);
    }
  });
});

describe('safeNextPath', () => {
  it('keeps same-origin relative paths', () => {
    expect(safeNextPath('/plugins')).toBe('/plugins');
    expect(safeNextPath('/settings?tab=a#x')).toBe('/settings?tab=a#x');
  });

  it.each([
    'https://evil.example',
    '//evil.example',
    '/\\evil.example',
    '\\\\evil.example',
    'javascript:alert(1)',
    'evil.example',
    '/ok\nLocation: x',
    '/a\tb',
    '/login',
    '/setup?x=1',
    '',
  ])('falls back to / for %j', (value) => {
    expect(safeNextPath(value)).toBe('/');
  });

  it('falls back to / for missing values', () => {
    expect(safeNextPath(null)).toBe('/');
    expect(safeNextPath(undefined)).toBe('/');
  });
});

describe('loginRedirectPath', () => {
  it('carries the target in an encoded next parameter', () => {
    expect(loginRedirectPath('/plugins')).toBe('/login?next=%2Fplugins');
  });

  it('omits next for the overview and for unsafe targets', () => {
    expect(loginRedirectPath('/')).toBe('/login');
    expect(loginRedirectPath('//evil.example')).toBe('/login');
  });
});

describe('decideByCookie (proxy)', () => {
  it('redirects protected paths without cookie to login', () => {
    expect(decideByCookie('/plugins', false)).toEqual({
      action: 'redirect',
      to: '/login?next=%2Fplugins',
    });
    expect(decideByCookie('/', false)).toEqual({ action: 'redirect', to: '/login' });
  });

  it('allows protected paths with a cookie and public paths always', () => {
    expect(decideByCookie('/plugins', true)).toEqual({ action: 'allow' });
    expect(decideByCookie('/login', false)).toEqual({ action: 'allow' });
    expect(decideByCookie('/setup', false)).toEqual({ action: 'allow' });
  });
});

describe('decideProtected (verified session)', () => {
  it('redirects without session', () => {
    expect(decideProtected(null)).toEqual({ action: 'redirect', to: '/login' });
  });

  it('sends users with pending TOTP enrolment to setup', () => {
    expect(decideProtected({ totpEnrollmentRequired: true })).toEqual({
      action: 'redirect',
      to: '/setup',
    });
  });

  it('allows fully authenticated users', () => {
    expect(decideProtected({ totpEnrollmentRequired: false })).toEqual({ action: 'allow' });
  });
});

describe('decideAuthPage', () => {
  it('shows login and setup to anonymous visitors', () => {
    expect(decideAuthPage('/login', null)).toEqual({ action: 'allow' });
    expect(decideAuthPage('/setup', null)).toEqual({ action: 'allow' });
  });

  it('sends signed-in users to the overview', () => {
    const session = { totpEnrollmentRequired: false };
    expect(decideAuthPage('/login', session)).toEqual({ action: 'redirect', to: '/' });
    expect(decideAuthPage('/setup', session)).toEqual({ action: 'redirect', to: '/' });
  });

  it('keeps users with pending enrolment on setup', () => {
    const session = { totpEnrollmentRequired: true };
    expect(decideAuthPage('/setup', session)).toEqual({ action: 'allow' });
    expect(decideAuthPage('/login', session)).toEqual({ action: 'redirect', to: '/setup' });
  });
});
