import { Alert } from '@/components/ui/alert';
import { AgentsManager } from '@/components/agents/agents-manager';
import { getSession } from '@/lib/server-session';

export const dynamic = 'force-dynamic';

/** Admin-only page; the API enforces the role on every call regardless. */
export default async function AgentsPage() {
  const session = await getSession();
  return (
    <div className="space-y-6">
      <h1 className="text-2xl font-semibold">Agents</h1>
      {session?.role === 'admin' ? (
        <AgentsManager />
      ) : (
        <Alert>Only administrators can manage agents.</Alert>
      )}
    </div>
  );
}
