'use client';

import { useEffect } from 'react';
import { Alert } from '@/components/ui/alert';
import { Button } from '@/components/ui/button';
import { Dialog } from '@/components/ui/dialog';
import { pluginsApi } from '@/lib/api';
import {
  pendingApproval,
  pluginTitle,
  runApproval,
  type ApproveEvent,
  type ApproveState,
} from '@/lib/plugins/logic';

/** Sends the approval only after the explicit click on "Approve" (state `approving`). */
export function ApprovePluginDialog({
  state,
  dispatch,
  onFinished,
}: {
  state: ApproveState;
  dispatch: (event: ApproveEvent) => void;
  /** Called after success and after a failure, so the list is reloaded either way. */
  onFinished: () => void;
}) {
  const pending = pendingApproval(state);
  useEffect(() => {
    if (!pending) return;
    let live = true;
    void runApproval(pending, (id, permissions) => pluginsApi.approve(id, permissions)).then(
      (event) => {
        if (!live) return;
        dispatch(event);
        // A failure may mean the manifest changed meanwhile: show fresh data.
        onFinished();
      },
    );
    return () => {
      live = false;
    };
  }, [pending, dispatch, onFinished]);

  const plugin = state.kind === 'closed' ? null : state.plugin;
  const busy = state.kind === 'approving';
  return (
    <Dialog
      open={plugin !== null}
      title="Approve plugin?"
      onClose={() => dispatch({ type: 'cancel' })}
    >
      {plugin ? (
        <div className="space-y-4">
          <p className="text-sm">
            <strong>{pluginTitle(plugin)}</strong> requests the following permissions. Approving
            grants exactly these.
          </p>
          {plugin.requestedPermissions.length === 0 ? (
            <p className="text-sm text-muted-foreground">No permissions requested.</p>
          ) : (
            <ul className="list-inside list-disc text-sm">
              {plugin.requestedPermissions.map((permission) => (
                <li key={permission}>
                  <code>{permission}</code>
                </li>
              ))}
            </ul>
          )}
          {state.kind === 'failed' ? <Alert variant="destructive">{state.message}</Alert> : null}
          <div className="flex justify-end gap-2">
            <Button
              type="button"
              variant="outline"
              disabled={busy}
              onClick={() => dispatch({ type: 'cancel' })}
            >
              Cancel
            </Button>
            <Button type="button" disabled={busy} onClick={() => dispatch({ type: 'confirm' })}>
              {busy ? 'Approving…' : 'Approve'}
            </Button>
          </div>
        </div>
      ) : null}
    </Dialog>
  );
}
