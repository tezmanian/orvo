import { describe, expect, it } from 'vitest';
import { coreNavigation, isActive, itemsIn } from './navigation';

const byHref = (href: string) => coreNavigation.find((item) => item.href === href)!;

describe('coreNavigation', () => {
  it('has a fixed order and grouping by resource type', () => {
    expect(itemsIn(coreNavigation, 'main').map((i) => i.label)).toEqual([
      'Overview',
      'Workloads',
      'Hosts',
      'Network',
    ]);
    expect(itemsIn(coreNavigation, 'bottom').map((i) => i.label)).toEqual(['Activity', 'Settings']);
    expect(coreNavigation).toHaveLength(6);
  });

  it('has no plugin, Docker or Credentials entry', () => {
    const hrefs = coreNavigation.map((item) => item.href);
    expect(hrefs.some((href) => href.startsWith('/plugins'))).toBe(false);
    expect(hrefs).not.toContain('/settings/credentials');
    expect(hrefs).not.toContain('/settings/plugins');
    expect(coreNavigation.map((item) => item.label)).not.toContain('Docker');
    expect(coreNavigation.map((item) => item.label)).not.toContain('Credentials');
  });
});

describe('isActive', () => {
  const overview = byHref('/');
  const workloads = byHref('/docker');
  const settings = byHref('/settings');

  it('matches the root only exactly', () => {
    expect(isActive(overview, '/')).toBe(true);
    expect(isActive(overview, '/settings/plugins')).toBe(false);
    expect(isActive(overview, '/docker')).toBe(false);
  });

  it('marks Workloads active below /docker only', () => {
    expect(isActive(workloads, '/docker')).toBe(true);
    expect(isActive(workloads, '/docker/x')).toBe(true);
    expect(isActive(workloads, '/dockerx')).toBe(false);
  });

  it('marks Settings active for its sub pages', () => {
    expect(isActive(settings, '/settings')).toBe(true);
    expect(isActive(settings, '/settings/credentials')).toBe(true);
    expect(isActive(settings, '/settings/plugins')).toBe(true);
    expect(isActive(settings, '/settingsx')).toBe(false);
  });
});
