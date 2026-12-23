import { DockerManager } from '@/components/docker/docker-manager';
import { getSession } from '@/lib/server-session';

export const dynamic = 'force-dynamic';

/**
 * The role only decides what the UI shows; the API enforces it on every call
 * (viewer: read, operator/admin: start, stop, restart).
 */
export default async function DockerPage() {
  const session = await getSession();
  return (
    <div className="space-y-6">
      <h1 className="text-2xl font-semibold">Workloads</h1>
      <DockerManager role={session?.role ?? null} />
    </div>
  );
}
