import { Alert } from '@/components/ui/alert';
import { CredentialsManager } from '@/components/credentials/credentials-manager';
import { getSession } from '@/lib/server-session';

export const dynamic = 'force-dynamic';

/** Admin-only page; the API enforces the role on every call regardless. */
export default async function CredentialsPage() {
  const session = await getSession();
  return (
    <div className="space-y-6">
      <h1 className="text-2xl font-semibold">Credentials</h1>
      {session?.role === 'admin' ? (
        <CredentialsManager />
      ) : (
        <Alert>Only administrators can manage credentials.</Alert>
      )}
    </div>
  );
}
