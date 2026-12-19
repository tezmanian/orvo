'use client';

import { useEffect } from 'react';
import { Alert } from '@/components/ui/alert';
import { Button } from '@/components/ui/button';
import { Dialog } from '@/components/ui/dialog';
import { agentsApi } from '@/lib/api';
import {
  pendingRevocation,
  runRevocation,
  type RevokeEvent,
  type RevokeState,
} from '@/lib/agents/logic';

/** Sends DELETE only after the explicit click on "Revoke" (state `revoking`). */
export function RevokeAgentDialog({
  state,
  dispatch,
  onRevoked,
}: {
  state: RevokeState;
  dispatch: (event: RevokeEvent) => void;
  onRevoked: () => void;
}) {
  const pending = pendingRevocation(state);
  useEffect(() => {
    if (!pending) return;
    let live = true;
    void runRevocation(pending, (id) => agentsApi.revoke(id)).then((event) => {
      if (!live) return;
      dispatch(event);
      if (event.type === 'succeeded') onRevoked();
    });
    return () => {
      live = false;
    };
  }, [pending, dispatch, onRevoked]);

  const agent = state.kind === 'closed' ? null : state.agent;
  const busy = state.kind === 'revoking';
  return (
    <Dialog
      open={agent !== null}
      title={agent ? `Revoke agent "${agent.name}"?` : 'Revoke agent?'}
      onClose={() => dispatch({ type: 'cancel' })}
    >
      {agent ? (
        <div className="space-y-4">
          <p className="text-sm">
            This revokes <strong>{agent.name}</strong>: its certificate is denied immediately and
            open jobs end. The agent has to be enrolled again with a new token.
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
              {busy ? 'Revoking…' : 'Revoke agent'}
            </Button>
          </div>
        </div>
      ) : null}
    </Dialog>
  );
}
