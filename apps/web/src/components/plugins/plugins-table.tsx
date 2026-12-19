import { Button } from '@/components/ui/button';
import type { PluginView } from '@/lib/api/schemas';
import {
  allowedActions,
  permissionDiff,
  pluginTitle,
  problemLines,
  stateLabel,
  type PluginAction,
} from '@/lib/plugins/logic';

function Permissions({ plugin }: { plugin: PluginView }) {
  const diff = permissionDiff(plugin);
  const list = (items: readonly string[]) =>
    items.length === 0
      ? '-'
      : items.map((p) => (
          <code key={p} className="mr-2">
            {p}
          </code>
        ));
  return (
    <div className="space-y-1">
      <div>Requested: {list(plugin.requestedPermissions)}</div>
      <div>
        Approved: {plugin.approvedPermissions === null ? 'none' : list(plugin.approvedPermissions)}
      </div>
      {plugin.approvedPermissions !== null && (diff.missing.length > 0 || diff.extra.length > 0) ? (
        <div className="text-amber-500">Differs from the approval.</div>
      ) : null}
    </div>
  );
}

/** All manifest-derived strings are rendered as text (React escapes them). */
export function PluginsTable({
  plugins,
  busyId,
  onAction,
}: {
  plugins: readonly PluginView[];
  busyId: string | null;
  onAction: (plugin: PluginView, action: PluginAction) => void;
}) {
  if (plugins.length === 0) {
    return <p className="text-sm text-muted-foreground">No plugins found.</p>;
  }
  return (
    <div className="overflow-x-auto">
      <table className="w-full text-left align-top text-sm">
        <thead className="text-muted-foreground">
          <tr>
            <th scope="col" className="py-2 pr-4 font-medium">
              Plugin
            </th>
            <th scope="col" className="py-2 pr-4 font-medium">
              Status
            </th>
            <th scope="col" className="py-2 pr-4 font-medium">
              Permissions
            </th>
            <th scope="col" className="py-2 pr-4 font-medium">
              Problems
            </th>
            <th scope="col" className="py-2 font-medium">
              <span className="sr-only">Actions</span>
            </th>
          </tr>
        </thead>
        <tbody>
          {plugins.map((plugin) => {
            const problems = problemLines(plugin);
            return (
              <tr key={plugin.id} className="border-t">
                <td className="py-2 pr-4">
                  <div>{pluginTitle(plugin)}</div>
                  <div className="text-muted-foreground">{plugin.version ?? '-'}</div>
                </td>
                <td className="py-2 pr-4">
                  <div>{stateLabel(plugin.state)}</div>
                  {plugin.state === 'enabled' ? (
                    <div className="text-muted-foreground">Process: {plugin.runtime.status}</div>
                  ) : null}
                </td>
                <td className="py-2 pr-4">
                  <Permissions plugin={plugin} />
                </td>
                <td className="py-2 pr-4">
                  {problems.length === 0 ? (
                    '-'
                  ) : (
                    <ul className="list-inside list-disc text-destructive">
                      {problems.map((line, i) => (
                        <li key={i}>{line}</li>
                      ))}
                    </ul>
                  )}
                </td>
                <td className="py-2">
                  <div className="flex flex-wrap gap-2">
                    {allowedActions(plugin).map((action) => (
                      <Button
                        key={action}
                        type="button"
                        size="sm"
                        variant={action === 'deny' || action === 'disable' ? 'outline' : 'default'}
                        disabled={busyId !== null}
                        onClick={() => onAction(plugin, action)}
                      >
                        {action === 'approve'
                          ? 'Approve…'
                          : action[0]!.toUpperCase() + action.slice(1)}
                      </Button>
                    ))}
                  </div>
                </td>
              </tr>
            );
          })}
        </tbody>
      </table>
    </div>
  );
}
