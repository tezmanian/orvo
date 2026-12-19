import { describe, expect, it } from 'vitest';
import { coreNavigation, isActive } from './navigation';

describe('isActive', () => {
  const byHref = (href: string) => coreNavigation.find((item) => item.href === href)!;
  const overview = byHref('/');
  const docker = byHref('/docker');
  const settings = byHref('/settings');
  const credentials = byHref('/settings/credentials');

  it('matches the root only exactly', () => {
    expect(isActive(overview, '/')).toBe(true);
    expect(isActive(overview, '/settings/plugins')).toBe(false);
  });

  it('matches nested routes', () => {
    expect(isActive(docker, '/docker/x')).toBe(true);
    expect(isActive(docker, '/dockerx')).toBe(false);
  });

  it('has no top-level plugin entry; plugins are managed under Settings', () => {
    expect(coreNavigation.some((item) => item.href.startsWith('/plugins'))).toBe(false);
    expect(isActive(settings, '/settings/plugins')).toBe(false);
  });

  it('has a Docker entry that matches nested routes only below /docker', () => {
    expect(docker.label).toBe('Docker');
    expect(isActive(docker, '/docker')).toBe(true);
    expect(isActive(docker, '/docker/x')).toBe(true);
    expect(isActive(docker, '/dockerx')).toBe(false);
    expect(isActive(overview, '/docker')).toBe(false);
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
