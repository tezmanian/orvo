'use client';

import { usePathname } from 'next/navigation';
import { useEffect, useState, type ReactNode } from 'react';
import { AppSidebar } from '@/components/app-sidebar';
import { Topbar } from '@/components/topbar';
import { Logo } from '@/components/brand/logo';
import { cn } from '@/lib/utils';
import type { NavItem } from '@/lib/navigation';

/** Sidebar + top bar. On small viewports the sidebar is a toggleable panel. */
export function AppShell({
  navigation,
  username,
  children,
}: {
  navigation: readonly NavItem[];
  username: string;
  children: ReactNode;
}) {
  const [open, setOpen] = useState(false);
  const pathname = usePathname();

  useEffect(() => {
    setOpen(false);
  }, [pathname]);

  useEffect(() => {
    if (!open) return;
    const onKey = (event: KeyboardEvent) => {
      if (event.key === 'Escape') setOpen(false);
    };
    document.addEventListener('keydown', onKey);
    return () => document.removeEventListener('keydown', onKey);
  }, [open]);

  return (
    <div className="flex min-h-screen">
      <a
        href="#main"
        className="sr-only z-50 rounded-md bg-signal px-3 py-2 text-signal-ink focus:not-sr-only focus:fixed focus:top-2 focus:left-2"
      >
        Skip to content
      </a>
      <aside
        id="app-navigation"
        className={cn(
          'w-60 shrink-0 flex-col gap-6 border-r border-line bg-sidebar p-4 max-md:fixed max-md:inset-y-0 max-md:left-0 max-md:z-40 md:flex',
          open ? 'flex' : 'hidden',
        )}
      >
        <div className="px-3">
          <Logo />
        </div>
        <AppSidebar items={navigation} onNavigate={() => setOpen(false)} />
      </aside>
      {open ? (
        <div
          aria-hidden="true"
          className="fixed inset-0 z-30 bg-backdrop md:hidden"
          onClick={() => setOpen(false)}
        />
      ) : null}
      <div className="flex min-w-0 flex-1 flex-col">
        <Topbar username={username} menuOpen={open} onToggleMenu={() => setOpen((v) => !v)} />
        <main id="main" tabIndex={-1} className="flex-1 p-4 outline-none md:p-8">
          {children}
        </main>
      </div>
    </div>
  );
}
