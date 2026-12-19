import type { ActionResult, DockerAction } from '../api/schemas';
import { describeDockerError } from '../api/errors';

/*
 * DOM-free state machine for container actions.
 *
 *   idle -> confirming (stop/restart) -> requestingToken -> submitting -> done
 *   idle -> submitting (start, no dialog)                        \-> error
 *   confirming --cancel--> idle (nothing is sent, no token requested)
 *
 * The confirmation token is requested only after an explicit `confirm`, used
 * for exactly one request and never stored: it is not part of the state, of
 * events or of messages. `runAction` keeps it in a local variable only.
 */

export type DockerRole = string | null | undefined;

export interface ActionTarget {
  host: string;
  id: string;
  name: string;
}

export const DESTRUCTIVE_ACTIONS: readonly DockerAction[] = ['stop', 'restart'];

export function isDestructive(action: DockerAction): boolean {
  return DESTRUCTIVE_ACTIONS.includes(action);
}

/** Only operators and admins may change containers (the API enforces this too). */
export function canOperate(role: DockerRole): boolean {
  return role === 'operator' || role === 'admin';
}

/** Actions to offer for a container state; viewers (and unknown roles) get none. */
export function availableActions(role: DockerRole, state: string): DockerAction[] {
  if (!canOperate(role)) return [];
  switch (state.toLowerCase()) {
    case 'running':
    case 'restarting':
      return ['stop', 'restart'];
    case 'paused':
      return ['stop'];
    default:
      return ['start'];
  }
}

interface Active {
  action: DockerAction;
  target: ActionTarget;
  /** Increases with every started attempt; lets the UI start each run exactly once. */
  attempt: number;
}

export type DialogState =
  | { kind: 'idle' }
  | ({ kind: 'confirming' } & Active)
  | ({ kind: 'requestingToken' } & Active)
  | ({ kind: 'submitting' } & Active)
  | ({ kind: 'done' } & Active)
  | ({ kind: 'error'; message: string } & Active);

export type DialogEvent =
  | { type: 'request'; action: DockerAction; target: ActionTarget; role: DockerRole }
  | { type: 'confirm' }
  | { type: 'cancel' }
  | { type: 'tokenIssued' }
  | { type: 'succeeded' }
  | { type: 'failed'; message: string };

export const initialDialogState: DialogState = { kind: 'idle' };

function attemptOf(state: DialogState): number {
  return state.kind === 'idle' ? 0 : state.attempt;
}

export function dialogReducer(state: DialogState, event: DialogEvent): DialogState {
  switch (event.type) {
    case 'request': {
      if (state.kind !== 'idle' && state.kind !== 'done' && state.kind !== 'error') return state;
      if (!canOperate(event.role)) return state;
      const attempt = attemptOf(state) + 1;
      const { action, target } = event;
      // start is not destructive: it is sent directly, without a dialog.
      return isDestructive(action)
        ? { kind: 'confirming', action, target, attempt }
        : { kind: 'submitting', action, target, attempt };
    }
    case 'confirm':
      // A repeated click while a request runs is ignored: one request per confirmation.
      return state.kind === 'confirming' || (state.kind === 'error' && isDestructive(state.action))
        ? {
            kind: 'requestingToken',
            action: state.action,
            target: state.target,
            attempt: state.attempt + 1,
          }
        : state;
    case 'cancel':
      return state.kind === 'requestingToken' || state.kind === 'submitting'
        ? state
        : initialDialogState;
    case 'tokenIssued':
      return state.kind === 'requestingToken' ? { ...state, kind: 'submitting' } : state;
    case 'succeeded':
      return state.kind === 'submitting' ? { ...state, kind: 'done' } : state;
    case 'failed':
      return state.kind === 'requestingToken' || state.kind === 'submitting'
        ? {
            kind: 'error',
            action: state.action,
            target: state.target,
            attempt: state.attempt,
            message: event.message,
          }
        : state;
  }
}

/**
 * The run to start, if the state is in flight. The `attempt` stays the same
 * from `requestingToken` to `submitting`, so one attempt is started once.
 */
export function pendingRun(state: DialogState): Active | null {
  return state.kind === 'requestingToken' || state.kind === 'submitting'
    ? { action: state.action, target: state.target, attempt: state.attempt }
    : null;
}

/** Subset of the Docker API the runner needs (injectable for tests). */
export interface ActionApi {
  requestConfirmation(
    host: string,
    id: string,
    action: 'stop' | 'restart',
  ): Promise<{ token: string }>;
  start(host: string, id: string): Promise<ActionResult>;
  stop(host: string, id: string, confirmationToken: string): Promise<ActionResult>;
  restart(host: string, id: string, confirmationToken: string): Promise<ActionResult>;
}

/**
 * Performs the action and reports the result as reducer events (`succeeded`
 * or `failed`). For stop/restart the token is fetched first and sent once; a
 * token that expired in between yields a `failed` event with a retry hint
 * (a new `confirm` fetches a fresh token).
 */
export async function runAction(
  api: ActionApi,
  action: DockerAction,
  target: ActionTarget,
  onTokenIssued: () => void = () => undefined,
): Promise<DialogEvent> {
  try {
    if (action === 'start') {
      await api.start(target.host, target.id);
    } else {
      const { token } = await api.requestConfirmation(target.host, target.id, action);
      onTokenIssued();
      if (action === 'stop') await api.stop(target.host, target.id, token);
      else await api.restart(target.host, target.id, token);
    }
    return { type: 'succeeded' };
  } catch (cause) {
    return { type: 'failed', message: describeDockerError(cause) };
  }
}
