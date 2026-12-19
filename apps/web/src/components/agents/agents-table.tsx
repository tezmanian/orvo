import { Button } from '@/components/ui/button';
import type { AgentSummary } from '@/lib/api/schemas';
import { formatTimestamp } from '@/lib/agents/logic';

export function AgentsTable({
  agents,
  onRevoke,
}: {
  agents: readonly AgentSummary[];
  onRevoke: (agent: AgentSummary) => void;
}) {
  if (agents.length === 0) {
    return <p className="text-sm text-muted-foreground">No agents enrolled yet.</p>;
  }
  return (
    <div className="overflow-x-auto">
      <table className="w-full text-left text-sm">
        <thead className="text-muted-foreground">
          <tr>
            <th scope="col" className="py-2 pr-4 font-medium">
              Name
            </th>
            <th scope="col" className="py-2 pr-4 font-medium">
              Status
            </th>
            <th scope="col" className="py-2 pr-4 font-medium">
              Enrolled
            </th>
            <th scope="col" className="py-2 pr-4 font-medium">
              Revoked
            </th>
            <th scope="col" className="py-2 font-medium">
              <span className="sr-only">Actions</span>
            </th>
          </tr>
        </thead>
        <tbody>
          {agents.map((agent) => (
            <tr key={agent.id} className="border-t">
              <td className="py-2 pr-4">{agent.name}</td>
              <td className="py-2 pr-4">{agent.status}</td>
              <td className="py-2 pr-4">{formatTimestamp(agent.enrolledAt)}</td>
              <td className="py-2 pr-4">
                {agent.revokedAt ? formatTimestamp(agent.revokedAt) : '-'}
              </td>
              <td className="py-2">
                {agent.status === 'active' ? (
                  <Button
                    type="button"
                    size="sm"
                    variant="destructive"
                    onClick={() => onRevoke(agent)}
                  >
                    Revoke
                  </Button>
                ) : null}
              </td>
            </tr>
          ))}
        </tbody>
      </table>
    </div>
  );
}
