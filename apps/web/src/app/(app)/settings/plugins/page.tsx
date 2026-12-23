import { Alert } from '@/components/ui/alert';
import { PluginsManager } from '@/components/plugins/plugins-manager';
import { getSession } from '@/lib/server-session';

export const dynamic = 'force-dynamic';

/** Admin-only page; the API enforces the role on every call regardless. */
export default async function PluginsPage() {
  const session = await getSession();
  return (
    <div className="space-y-6">
      <h1 className="text-2xl font-semibold">Plugins</h1>
      {session?.role === 'admin' ? (
        <PluginsManager />
      ) : (
        <Alert>Only administrators can manage plugins.</Alert>
      )}
    </div>
  );
}
