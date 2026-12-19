'use client';

import { LogOut, Menu, Search } from 'lucide-react';
import { useState } from 'react';
import { Button } from '@/components/ui/button';
import { api, describeError } from '@/lib/api';

export function Topbar({
  username,
  menuOpen,
  onToggleMenu,
}: {
  username: string;
  menuOpen: boolean;
  onToggleMenu: () => void;
}) {
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);

  async function logout() {
    setBusy(true);
    setError(null);
    try {
      await api.logout();
      // Full navigation: drops all in-memory state (incl. the CSRF token).
      window.location.assign('/login');
    } catch (cause) {
      setError(describeError(cause));
      setBusy(false);
    }
  }

  return (
    <header className="flex min-h-14 items-center gap-3 border-b border-line px-4">
      <Button
        variant="ghost"
        size="icon"
        className="md:hidden"
        aria-label="Toggle navigation"
        aria-expanded={menuOpen}
        aria-controls="app-navigation"
        onClick={onToggleMenu}
      >
        <Menu aria-hidden="true" />
      </Button>
      {/* Placeholder: the command palette is a follow-up, so the button has no action yet. */}
      <button
        type="button"
        aria-keyshortcuts="Control+K Meta+K"
        className="inline-flex min-h-control min-w-0 items-center gap-2 rounded-control border border-input-border bg-surface px-3 text-sm text-text-muted outline-none focus-visible:ring-2 focus-visible:ring-ring"
      >
        <Search aria-hidden="true" className="size-4 shrink-0" />
        <span className="truncate">Search or jump</span>
        <kbd className="ml-4 hidden rounded-control border border-line px-1.5 font-mono text-xs text-text-faint sm:inline">
          Ctrl/Cmd+K
        </kbd>
      </button>
      <div className="ml-auto flex items-center gap-3">
        {error ? (
          <span role="alert" className="text-sm text-danger">
            {error}
          </span>
        ) : null}
        <span className="text-sm text-text-muted">
          Signed in as <span className="font-medium text-text">{username}</span>
        </span>
        <Button variant="outline" size="sm" onClick={() => void logout()} disabled={busy}>
          <LogOut aria-hidden="true" />
          Log out
        </Button>
      </div>
    </header>
  );
}
