'use client';

import { useEffect, useRef } from 'react';
import { Alert } from '@/components/ui/alert';
import { Button } from '@/components/ui/button';
import { Dialog } from '@/components/ui/dialog';
import { dockerApi } from '@/lib/api';
import {
  isDestructive,
  pendingRun,
  runAction,
  type DialogEvent,
  type DialogState,
} from '@/lib/docker/confirm-dialog';

const LABELS = { start: 'Start', stop: 'Stop', restart: 'Restart' } as const;
const BUSY_LABELS = { start: 'Starting…', stop: 'Stopping…', restart: 'Restarting…' } as const;

/**
 * Confirmation for stop/restart. The request (token + action) only starts
 * after the click on the named button; a start runs without a dialog and only
 * shows up here if it failed. The token lives inside `runAction` only.
 */
export function ConfirmDialog({
  state,
  dispatch,
  onDone,
}: {
  state: DialogState;
  dispatch: (event: DialogEvent) => void;
  onDone: () => void;
}) {
  const started = useRef(0);
  const mounted = useRef(true);
  useEffect(() => {
    mounted.current = true;
    return () => {
      mounted.current = false;
    };
  }, []);

  useEffect(() => {
    if (state.kind === 'idle') started.current = 0;
    const run = pendingRun(state);
    if (!run || started.current === run.attempt) return;
    started.current = run.attempt;
    void runAction(dockerApi, run.action, run.target, () => dispatch({ type: 'tokenIssued' })).then(
      (event) => {
        if (!mounted.current) return;
        dispatch(event);
        if (event.type === 'succeeded') {
          onDone();
          dispatch({ type: 'cancel' });
        }
      },
    );
  }, [state, dispatch, onDone]);

  const visible =
    state.kind === 'confirming' ||
    state.kind === 'requestingToken' ||
    state.kind === 'error' ||
    (state.kind === 'submitting' && isDestructive(state.action));
  if (!visible) {
    return (
      <Dialog open={false} title="" onClose={() => undefined}>
        {null}
      </Dialog>
    );
  }

  const label = LABELS[state.action];
  const busy = state.kind === 'requestingToken' || state.kind === 'submitting';
  const destructive = isDestructive(state.action);
  const buttonText = busy
    ? BUSY_LABELS[state.action]
    : state.kind === 'error'
      ? `Try ${state.action} again`
      : `${label}…`;
  return (
    <Dialog
      open
      title={
        destructive
          ? `${label} container "${state.target.name}" on host "${state.target.host}"?`
          : `${label} failed`
      }
      onClose={() => dispatch({ type: 'cancel' })}
    >
      <div className="space-y-4">
        {destructive ? (
          <p className="text-sm">
            This will {state.action} <strong>{state.target.name}</strong> on{' '}
            <strong>{state.target.host}</strong>. Running services in it are interrupted.
          </p>
        ) : null}
        {state.kind === 'error' ? <Alert variant="destructive">{state.message}</Alert> : null}
        <div className="flex justify-end gap-2">
          <Button
            type="button"
            variant="outline"
            disabled={busy}
            onClick={() => dispatch({ type: 'cancel' })}
          >
            {destructive ? 'Cancel' : 'Close'}
          </Button>
          {destructive ? (
            <Button
              type="button"
              variant="danger"
              disabled={busy}
              onClick={() => dispatch({ type: 'confirm' })}
            >
              {buttonText}
            </Button>
          ) : null}
        </div>
      </div>
    </Dialog>
  );
}
