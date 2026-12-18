import { describe, expect, it } from 'vitest';
import { coreNavigation, isActive } from './navigation';

describe('isActive', () => {
  const [overview, plugins] = coreNavigation;

  it('matches the root only exactly', () => {
    expect(isActive(overview!, '/')).toBe(true);
    expect(isActive(overview!, '/plugins')).toBe(false);
  });

  it('matches nested routes', () => {
    expect(isActive(plugins!, '/plugins/tailscale')).toBe(true);
    expect(isActive(plugins!, '/pluginsx')).toBe(false);
  });
});
