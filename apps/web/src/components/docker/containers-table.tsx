import { Button } from '@/components/ui/button';
import type { ContainerSummary, DockerAction } from '@/lib/api/schemas';
import { availableActions } from '@/lib/docker/confirm-dialog';
import {
  formatPorts,
  formatUptime,
  statusGroup,
  type SortKey,
  type SortState,
  type TableView,
} from '@/lib/docker/table-state';

const COLUMNS: { key: SortKey | null; label: string }[] = [
  { key: 'name', label: 'Name' },
  { key: 'image', label: 'Image' },
  { key: 'status', label: 'Status' },
  { key: null, label: 'Uptime' },
  { key: null, label: 'Ports' },
];

const ACTION_LABELS: Record<DockerAction, string> = {
  start: 'Start',
  stop: 'Stop',
  restart: 'Restart',
};

/** Rows are plain text (container names and images are not trusted). Actions only for operator/admin. */
export function ContainersTable({
  view,
  sort,
  onSort,
  role,
  now,
  onSelect,
  onAction,
}: {
  view: TableView;
  sort: SortState;
  onSort: (key: SortKey) => void;
  role: string | null;
  now: Date;
  onSelect: (container: ContainerSummary) => void;
  onAction: (action: DockerAction, container: ContainerSummary) => void;
}) {
  switch (view.kind) {
    case 'loading':
      return <p className="text-sm text-muted-foreground">Loading…</p>;
    case 'error':
      return null; // The error is shown by the page.
    case 'empty':
      return <p className="text-sm text-muted-foreground">No containers on this host.</p>;
    case 'no-match':
      return <p className="text-sm text-muted-foreground">No container matches the filter.</p>;
    case 'ready':
      break;
  }

  const showActions = availableActions(role, 'running').length > 0;
  return (
    <div className="overflow-x-auto">
      <table className="w-full text-left text-sm">
        <thead className="text-muted-foreground">
          <tr>
            {COLUMNS.map((column) => (
              <th
                key={column.label}
                scope="col"
                className="py-2 pr-4 font-medium"
                aria-sort={
                  column.key !== null && column.key === sort.key
                    ? sort.direction === 'asc'
                      ? 'ascending'
                      : 'descending'
                    : undefined
                }
              >
                {column.key === null ? (
                  column.label
                ) : (
                  <button type="button" className="font-medium" onClick={() => onSort(column.key!)}>
                    {column.label}
                    {column.key === sort.key ? (sort.direction === 'asc' ? ' ▲' : ' ▼') : ''}
                  </button>
                )}
              </th>
            ))}
            {showActions ? (
              <th scope="col" className="py-2 font-medium">
                <span className="sr-only">Actions</span>
              </th>
            ) : null}
          </tr>
        </thead>
        <tbody>
          {view.rows.map((container) => (
            <tr key={container.id} className="border-t">
              <td className="py-2 pr-4">
                <button
                  type="button"
                  className="font-medium underline-offset-4 hover:underline"
                  onClick={() => onSelect(container)}
                >
                  {container.name}
                </button>
              </td>
              <td className="py-2 pr-4 font-mono text-xs">{container.image}</td>
              <td className="py-2 pr-4">
                <span title={container.status}>{container.state}</span>
                <span className="sr-only"> ({statusGroup(container.state)})</span>
              </td>
              <td className="py-2 pr-4">{formatUptime(container, now)}</td>
              <td className="py-2 pr-4 font-mono text-xs">
                {formatPorts(container.ports).join(', ') || '-'}
              </td>
              {showActions ? (
                <td className="flex gap-2 py-2">
                  {availableActions(role, container.state).map((action) => (
                    <Button
                      key={action}
                      type="button"
                      size="sm"
                      variant="outline"
                      onClick={() => onAction(action, container)}
                    >
                      {ACTION_LABELS[action]}
                    </Button>
                  ))}
                </td>
              ) : null}
            </tr>
          ))}
        </tbody>
      </table>
    </div>
  );
}
