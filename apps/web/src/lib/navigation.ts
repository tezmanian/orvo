export interface NavItem {
  href: string;
  label: string;
  /** Only the exact path is active (for a parent whose children have their own entries). */
  exact?: boolean;
}

/**
 * Fixed navigation. Plugins never append entries; their views will appear inside
 * the fixed sections or as source filters. Plugin management lives under Settings.
 */
export const coreNavigation: readonly NavItem[] = [
  { href: '/', label: 'Overview' },
  { href: '/docker', label: 'Docker' },
  { href: '/settings', label: 'Settings', exact: true },
  { href: '/settings/credentials', label: 'Credentials' },
];

export function isActive(item: NavItem, pathname: string): boolean {
  if (item.href === '/' || item.exact) {
    return pathname === item.href;
  }
  return pathname === item.href || pathname.startsWith(`${item.href}/`);
}
