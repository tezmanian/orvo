import { Button } from '@/components/ui/button';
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
      <table className="w-full text-left text-sm">
        <thead className="text-muted-foreground">
          <tr>
            <th scope="col" className="py-2 pr-4 font-medium">
              Name
            </th>
            <th scope="col" className="py-2 pr-4 font-medium">
              Type
            </th>
            <th scope="col" className="py-2 pr-4 font-medium">
              Created
            </th>
            <th scope="col" className="py-2 pr-4 font-medium">
              Updated
            </th>
            <th scope="col" className="py-2 font-medium">
              <span className="sr-only">Actions</span>
            </th>
          </tr>
        </thead>
        <tbody>
          {entries.map((entry) => (
            <tr key={entry.id} className="border-t">
              <td className="py-2 pr-4">{entry.name}</td>
              <td className="py-2 pr-4 font-mono text-xs">{entry.type}</td>
              <td className="py-2 pr-4">{formatTimestamp(entry.created)}</td>
              <td className="py-2 pr-4">{formatTimestamp(entry.updated)}</td>
              <td className="flex gap-2 py-2">
                <Button type="button" size="sm" variant="outline" onClick={() => onReplace(entry)}>
                  Replace secret
                </Button>
                <Button
                  type="button"
                  size="sm"
                  variant="destructive"
                  onClick={() => onDelete(entry)}
                >
                  Delete
                </Button>
              </td>
            </tr>
          ))}
        </tbody>
      </table>
    </div>
  );
}
