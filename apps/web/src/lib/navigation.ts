export interface NavItem {
  href: string;
  label: string;
  /** Only the exact path is active (for a parent whose children have their own entries). */
  exact?: boolean;
}

/**
 * Static navigation for the skeleton. Once the plugin host exists, plugins will
 * contribute their own entries (see docs/decisions/0003-plugin-model.md).
 */
export const coreNavigation: readonly NavItem[] = [
  { href: '/', label: 'Overview' },
  { href: '/docker', label: 'Docker' },
  { href: '/plugins', label: 'Plugins' },
  { href: '/settings', label: 'Settings', exact: true },
  { href: '/settings/credentials', label: 'Credentials' },
];

export function isActive(item: NavItem, pathname: string): boolean {
  if (item.href === '/' || item.exact) {
    return pathname === item.href;
  }
  return pathname === item.href || pathname.startsWith(`${item.href}/`);
}
