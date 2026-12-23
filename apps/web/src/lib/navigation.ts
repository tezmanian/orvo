export type NavGroup = 'main' | 'bottom';

export interface NavItem {
  href: string;
  label: string;
  /** Where the item is rendered in the sidebar: the main list or the bottom block. */
  group: NavGroup;
  /** Only the exact path is active. */
  exact?: boolean;
}

/**
 * Fixed navigation by resource type. Plugins never append entries: their views
 * appear inside these sections, and a plugin/source is a filter on the page.
 * Credentials, Agents and Plugins are reached through Settings.
 */
export const coreNavigation: readonly NavItem[] = [
  { href: '/', label: 'Overview', group: 'main' },
  { href: '/docker', label: 'Workloads', group: 'main' },
  { href: '/hosts', label: 'Hosts', group: 'main' },
  { href: '/network', label: 'Network', group: 'main' },
  { href: '/activity', label: 'Activity', group: 'bottom' },
  { href: '/settings', label: 'Settings', group: 'bottom' },
];

export function itemsIn(items: readonly NavItem[], group: NavGroup): NavItem[] {
  return items.filter((item) => item.group === group);
}

export function isActive(item: NavItem, pathname: string): boolean {
  if (item.href === '/' || item.exact) {
    return pathname === item.href;
  }
  return pathname === item.href || pathname.startsWith(`${item.href}/`);
}
