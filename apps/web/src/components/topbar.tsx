'use client';

import { LogOut, Menu } from 'lucide-react';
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
    <header className="flex h-14 items-center gap-3 border-b border-border px-4">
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
      <div className="ml-auto flex items-center gap-3">
        {error ? (
          <span role="alert" className="text-sm text-red-300">
            {error}
          </span>
        ) : null}
        <span className="text-sm text-muted-foreground">
          Signed in as <span className="font-medium text-foreground">{username}</span>
        </span>
        <Button variant="outline" size="sm" onClick={() => void logout()} disabled={busy}>
          <LogOut aria-hidden="true" />
          Log out
        </Button>
      </div>
    </header>
  );
}
