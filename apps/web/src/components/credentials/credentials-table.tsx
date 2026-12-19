import { Button } from '@/components/ui/button';
import { Table } from '@/components/ui/table';
import type { CredentialMetadata } from '@/lib/api/schemas';
import { formatTimestamp } from '@/lib/credentials/logic';

/** Metadata only: name, type, created, updated. There is no secret to show. */
export function CredentialsTable({
  entries,
  onReplace,
  onDelete,
}: {
  entries: readonly CredentialMetadata[];
  onReplace: (entry: CredentialMetadata) => void;
  onDelete: (entry: CredentialMetadata) => void;
}) {
  if (entries.length === 0) {
    return <p className="text-sm text-muted-foreground">No credentials yet.</p>;
  }
  return (
    <div className="overflow-x-auto">
      <Table>
        <thead>
          <tr>
            <th scope="col">Name</th>
            <th scope="col">Type</th>
            <th scope="col">Created</th>
            <th scope="col">Updated</th>
            <th scope="col">
              <span className="sr-only">Actions</span>
            </th>
          </tr>
        </thead>
        <tbody>
          {entries.map((entry) => (
            <tr key={entry.id}>
              <td>{entry.name}</td>
              <td className="font-mono text-xs">{entry.type}</td>
              <td>{formatTimestamp(entry.created)}</td>
              <td>{formatTimestamp(entry.updated)}</td>
              <td className="flex items-center gap-2">
                <Button type="button" size="sm" variant="outline" onClick={() => onReplace(entry)}>
                  Replace secret
                </Button>
                <Button type="button" size="sm" variant="danger" onClick={() => onDelete(entry)}>
                  Delete…
                </Button>
              </td>
            </tr>
          ))}
        </tbody>
      </Table>
    </div>
  );
}
