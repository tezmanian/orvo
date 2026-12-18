import { redirect } from 'next/navigation';
import type { ReactNode } from 'react';
import { AppShell } from '@/components/app-shell';
import { coreNavigation } from '@/lib/navigation';
import { decideProtected } from '@/lib/route-protection';
import { getSession } from '@/lib/server-session';

// Always evaluated per request: the session decides what is shown.
export const dynamic = 'force-dynamic';

/** Protected area. The real session check happens here, via the API's `/auth/me`. */
export default async function ProtectedLayout({ children }: { children: ReactNode }) {
  const session = await getSession();
  const decision = decideProtected(session);
  if (decision.action === 'redirect' || session === null) {
    redirect(decision.action === 'redirect' ? decision.to : '/login');
  }
  return (
    <AppShell navigation={coreNavigation} username={session.username}>
      {children}
    </AppShell>
  );
}
