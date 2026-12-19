'use client';

import Link from 'next/link';
import { usePathname } from 'next/navigation';
import { cn } from '@/lib/utils';
import { isActive, itemsIn, type NavGroup, type NavItem } from '@/lib/navigation';

/**
 * Navigation list: main group on top, bottom group (Activity, Settings) pinned
 * to the bottom. Items are props; plugins do not add entries.
 */
export function AppSidebar({
  items,
  onNavigate,
}: {
  items: readonly NavItem[];
  onNavigate?: () => void;
}) {
  const pathname = usePathname();
  const renderGroup = (group: NavGroup) => (
    <ul className="flex flex-col gap-1">
      {itemsIn(items, group).map((item) => {
        const active = isActive(item, pathname);
        return (
          <li key={item.href}>
            <Link
              href={item.href}
              aria-current={active ? 'page' : undefined}
              onClick={onNavigate}
              className={cn(
                'flex min-h-control items-center rounded-control px-3 text-sm font-medium outline-none transition-colors hover:bg-accent hover:text-text focus-visible:ring-2 focus-visible:ring-ring',
                active ? 'bg-accent text-text' : 'text-text-muted',
              )}
            >
              {item.label}
            </Link>
          </li>
        );
      })}
    </ul>
  );
  return (
    <nav aria-label="Main" className="flex flex-1 flex-col gap-1">
      {renderGroup('main')}
      <div className="mt-auto">{renderGroup('bottom')}</div>
    </nav>
  );
}
