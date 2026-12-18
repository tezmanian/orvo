export interface NavItem {
  href: string;
  label: string;
}

/**
 * Static navigation for the skeleton. Once the plugin host exists, plugins will
 * contribute their own entries (see docs/decisions/0003-plugin-model.md).
 */
export const coreNavigation: readonly NavItem[] = [
  { href: '/', label: 'Overview' },
  { href: '/plugins', label: 'Plugins' },
  { href: '/settings', label: 'Settings' },
];

export function isActive(item: NavItem, pathname: string): boolean {
  if (item.href === '/') {
    return pathname === '/';
  }
  return pathname === item.href || pathname.startsWith(`${item.href}/`);
}
