import { describe, expect, it, vi } from 'vitest';
import { ApiError } from '../api/errors';
import {
  availableActions,
  canOperate,
  dialogReducer,
  initialDialogState,
  pendingRun,
  runAction,
  type ActionApi,
  type DialogEvent,
  type DialogState,
} from './confirm-dialog';

const target = { host: 'local', id: 'abc', name: 'web' };
const result = { id: 'abc', action: 'x', state: 'ok' };

function fakeApi(): ActionApi &
  Record<'requestConfirmation' | 'start' | 'stop' | 'restart', ReturnType<typeof vi.fn>> {
  return {
    requestConfirmation: vi.fn().mockResolvedValue({ token: 'secret-token' }),
    start: vi.fn().mockResolvedValue(result),
    stop: vi.fn().mockResolvedValue(result),
    restart: vi.fn().mockResolvedValue(result),
  };
}

function run(events: DialogEvent[], from: DialogState = initialDialogState): DialogState {
  return events.reduce(dialogReducer, from);
}

const request = (action: 'start' | 'stop' | 'restart', role = 'operator'): DialogEvent => ({
  type: 'request',
  action,
  target,
  role,
});

describe('roles', () => {
  it('lets only operators and admins operate', () => {
    expect(canOperate('operator')).toBe(true);
    expect(canOperate('admin')).toBe(true);
    expect(canOperate('viewer')).toBe(false);
    expect(canOperate(null)).toBe(false);
    expect(canOperate('root')).toBe(false);
  });

  it('shows viewers no actions', () => {
    for (const state of ['running', 'exited', 'paused']) {
      expect(availableActions('viewer', state)).toEqual([]);
    }
  });

  it('offers actions by state', () => {
    expect(availableActions('operator', 'running')).toEqual(['stop', 'restart']);
    expect(availableActions('admin', 'exited')).toEqual(['start']);
    expect(availableActions('admin', 'paused')).toEqual(['stop']);
  });

  it('ignores requests from viewers', () => {
    expect(run([request('stop', 'viewer')])).toEqual(initialDialogState);
  });
});

describe('dialog state machine', () => {
  it('requires confirmation for stop and restart', () => {
    for (const action of ['stop', 'restart'] as const) {
      const state = run([request(action)]);
      expect(state.kind).toBe('confirming');
      expect(pendingRun(state)).toBeNull();
    }
  });

  it('sends start directly without a dialog', () => {
    const state = run([request('start')]);
    expect(state.kind).toBe('submitting');
    expect(pendingRun(state)?.action).toBe('start');
  });

  it('cancel does not start any run', () => {
    const state = run([request('stop'), { type: 'cancel' }]);
    expect(state).toEqual(initialDialogState);
    expect(pendingRun(state)).toBeNull();
  });

  it('ignores a second confirm, so only one request is sent', () => {
    const once = run([request('stop'), { type: 'confirm' }]);
    expect(once.kind).toBe('requestingToken');
    expect(run([{ type: 'confirm' }], once)).toBe(once);
    expect(run([{ type: 'cancel' }], once)).toBe(once);
  });

  it('keeps the attempt across the token step and goes to done', () => {
    const asking = run([request('stop'), { type: 'confirm' }]);
    const submitting = run([{ type: 'tokenIssued' }], asking);
    expect(pendingRun(submitting)?.attempt).toBe(pendingRun(asking)?.attempt);
    expect(run([{ type: 'succeeded' }], submitting).kind).toBe('done');
  });

  it('allows a retry after an error with a new attempt', () => {
    const failed = run([request('restart'), { type: 'confirm' }, { type: 'failed', message: 'x' }]);
    expect(failed.kind).toBe('error');
    const again = run([{ type: 'confirm' }], failed);
    expect(again.kind).toBe('requestingToken');
    expect(pendingRun(again)!.attempt).toBeGreaterThan(
      pendingRun(run([request('restart'), { type: 'confirm' }]))!.attempt,
    );
  });

  it('never stores the token in the state', () => {
    const state = run([request('stop'), { type: 'confirm' }, { type: 'tokenIssued' }]);
    expect(JSON.stringify(state)).not.toContain('secret-token');
  });
});

describe('runAction', () => {
  it('starts without a token', async () => {
    const api = fakeApi();
    expect(await runAction(api, 'start', target)).toEqual({ type: 'succeeded' });
    expect(api.start).toHaveBeenCalledWith('local', 'abc');
    expect(api.requestConfirmation).not.toHaveBeenCalled();
  });

  it('fetches a token and sends it with stop and restart', async () => {
    const api = fakeApi();
    const issued = vi.fn();
    expect(await runAction(api, 'stop', target, issued)).toEqual({ type: 'succeeded' });
    expect(api.requestConfirmation).toHaveBeenCalledWith('local', 'abc', 'stop');
    expect(api.stop).toHaveBeenCalledWith('local', 'abc', 'secret-token');
    expect(issued).toHaveBeenCalledOnce();
    await runAction(api, 'restart', target);
    expect(api.restart).toHaveBeenCalledWith('local', 'abc', 'secret-token');
  });

  it('requests the token for exactly the container shown and acts on the same one', async () => {
    const shown = { host: 'edge', id: 'def456', name: 'db' };
    for (const action of ['stop', 'restart'] as const) {
      const api = fakeApi();
      await runAction(api, action, shown);
      expect(api.requestConfirmation).toHaveBeenCalledExactlyOnceWith('edge', 'def456', action);
      expect(api[action]).toHaveBeenCalledExactlyOnceWith('edge', 'def456', 'secret-token');
    }
  });

  it('does not send the action if no token can be fetched', async () => {
    const api = fakeApi();
    api.requestConfirmation.mockRejectedValue(new ApiError(403, 'forbidden'));
    const event = await runAction(api, 'stop', target);
    expect(event).toEqual({ type: 'failed', message: 'You are not allowed to do this.' });
    expect(api.stop).not.toHaveBeenCalled();
  });

  it('reports an expired token as a retryable error without leaking it', async () => {
    const api = fakeApi();
    api.stop.mockRejectedValue(new ApiError(409, 'confirmation_invalid'));
    const event = await runAction(api, 'stop', target);
    expect(event.type).toBe('failed');
    expect(JSON.stringify(event)).not.toContain('secret-token');
    expect(event.type === 'failed' && event.message).toMatch(/expired or already used/);
  });
});
