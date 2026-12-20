'use client';

import { useEffect } from 'react';
import { Alert } from '@/components/ui/alert';
import { Button } from '@/components/ui/button';
import { Dialog } from '@/components/ui/dialog';
import { credentialsApi } from '@/lib/api';
import {
  pendingDeletion,
  runDeletion,
  type DeleteEvent,
  type DeleteState,
} from '@/lib/credentials/logic';

/** Sends DELETE only after the explicit click on "Delete" (state `deleting`). */
export function DeleteCredentialDialog({
  state,
  dispatch,
  onDeleted,
}: {
  state: DeleteState;
  dispatch: (event: DeleteEvent) => void;
  onDeleted: () => void;
}) {
  const pending = pendingDeletion(state);
  useEffect(() => {
    if (!pending) return;
    let live = true;
    void runDeletion(pending, (id) => credentialsApi.remove(id)).then((event) => {
      if (!live) return;
      dispatch(event);
      if (event.type === 'succeeded') onDeleted();
    });
    return () => {
      live = false;
    };
  }, [pending, dispatch, onDeleted]);

  const entry = state.kind === 'closed' ? null : state.entry;
  const busy = state.kind === 'deleting';
  return (
    <Dialog
      open={entry !== null}
      title={entry ? `Delete credential "${entry.name}"?` : 'Delete credential?'}
      onClose={() => dispatch({ type: 'cancel' })}
    >
      {entry ? (
        <div className="space-y-4">
          <p className="text-sm">
            This permanently deletes <strong>{entry.name}</strong> ({entry.type}). Plugins that use
            it stop working until a new credential is added.
          </p>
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
            <Button
              type="button"
              variant="danger"
              disabled={busy}
              onClick={() => dispatch({ type: 'confirm' })}
            >
              {busy ? 'Deleting…' : 'Delete credential'}
            </Button>
          </div>
        </div>
      ) : null}
    </Dialog>
  );
}
