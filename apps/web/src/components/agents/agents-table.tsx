import { Button } from '@/components/ui/button';
import { Table } from '@/components/ui/table';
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
      <Table>
        <thead>
          <tr>
            <th scope="col">Name</th>
            <th scope="col">Status</th>
            <th scope="col">Enrolled</th>
            <th scope="col">Revoked</th>
            <th scope="col">
              <span className="sr-only">Actions</span>
            </th>
          </tr>
        </thead>
        <tbody>
          {agents.map((agent) => (
            <tr key={agent.id}>
              <td>{agent.name}</td>
              <td>{agent.status}</td>
              <td>{formatTimestamp(agent.enrolledAt)}</td>
              <td>{agent.revokedAt ? formatTimestamp(agent.revokedAt) : '-'}</td>
              <td>
                {agent.status === 'active' ? (
                  <Button type="button" size="sm" variant="danger" onClick={() => onRevoke(agent)}>
                    Revoke…
                  </Button>
                ) : null}
              </td>
            </tr>
          ))}
        </tbody>
      </Table>
    </div>
  );
}
