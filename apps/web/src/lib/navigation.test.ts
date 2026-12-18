import { describe, expect, it } from 'vitest';
import { coreNavigation, isActive } from './navigation';

describe('isActive', () => {
  const byHref = (href: string) => coreNavigation.find((item) => item.href === href)!;
  const overview = byHref('/');
  const plugins = byHref('/plugins');
  const settings = byHref('/settings');
  const credentials = byHref('/settings/credentials');

  it('matches the root only exactly', () => {
    expect(isActive(overview, '/')).toBe(true);
    expect(isActive(overview, '/plugins')).toBe(false);
  });

  it('matches nested routes', () => {
    expect(isActive(plugins, '/plugins/tailscale')).toBe(true);
    expect(isActive(plugins, '/pluginsx')).toBe(false);
  });

  it('lists Credentials below Settings', () => {
    expect(coreNavigation.indexOf(credentials)).toBe(coreNavigation.indexOf(settings) + 1);
  });

  it('never marks Settings and Credentials active at the same time', () => {
    expect(isActive(settings, '/settings')).toBe(true);
    expect(isActive(credentials, '/settings')).toBe(false);
    expect(isActive(settings, '/settings/credentials')).toBe(false);
    expect(isActive(credentials, '/settings/credentials')).toBe(true);
    expect(isActive(credentials, '/settings/credentialsx')).toBe(false);
  });
});
