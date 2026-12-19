import { describe, expect, it, vi } from 'vitest';
import { ApiError } from '../api/errors';
import type { AgentSummary } from '../api/schemas';
import {
  describeExpiry,
  initialRevokeState,
  initialTokenState,
  parseCreateTokenForm,
  pendingRevocation,
  revokeReducer,
  runRevocation,
  runTokenCreation,
  tokenReducer,
} from './logic';

const SENTINEL = 'SENTINEL-token-93ab';
const token = { name: 'host-a', token: SENTINEL, expiresAt: '2026-12-18T10:15:00Z' };
const agent: AgentSummary = {
  id: '0123456789abcdef0123456789abcdef',
  name: 'host-a',
  status: 'active',
  enrolledAt: '2026-12-18T10:00:00Z',
};

describe('token state machine', () => {
  it('shows the token once and drops it on dismiss', () => {
    let state = tokenReducer(initialTokenState, { type: 'submit' });
    expect(state.kind).toBe('creating');
    state = tokenReducer(state, { type: 'created', token });
    expect(state).toEqual({ kind: 'shown', token });
    state = tokenReducer(state, { type: 'dismiss' });
    expect(state).toEqual({ kind: 'idle' });
    expect(JSON.stringify(state)).not.toContain(SENTINEL);
  });

  it('ignores a token that was not requested and keeps no token on failure', () => {
    expect(tokenReducer(initialTokenState, { type: 'created', token })).toBe(initialTokenState);
    const creating = tokenReducer(initialTokenState, { type: 'submit' });
    const failed = tokenReducer(creating, { type: 'failed', message: 'nope' });
    expect(failed).toEqual({ kind: 'failed', message: 'nope' });
    expect(tokenReducer(failed, { type: 'submit' }).kind).toBe('creating');
  });

  it('cannot start a second request while one runs or a token is shown', () => {
    const creating = tokenReducer(initialTokenState, { type: 'submit' });
    expect(tokenReducer(creating, { type: 'submit' })).toBe(creating);
    expect(tokenReducer(creating, { type: 'dismiss' })).toBe(creating);
    const shown = tokenReducer(creating, { type: 'created', token });
    expect(tokenReducer(shown, { type: 'submit' })).toBe(shown);
  });

  it('turns API failures into fixed texts without the token', async () => {
    const event = await runTokenCreation({ name: 'a' }, () =>
      Promise.reject(new ApiError(502, 'x', [{ path: 'name', message: `leak ${SENTINEL}` }])),
    );
    expect(event.type).toBe('failed');
    expect(JSON.stringify(event)).not.toContain(SENTINEL);
    await expect(runTokenCreation({ name: 'a' }, () => Promise.resolve(token))).resolves.toEqual({
      type: 'created',
      token,
    });
  });
});

describe('create form', () => {
  const form = (name: unknown) => ({ get: () => name });
  it('validates the name', () => {
    expect(parseCreateTokenForm(form(' host-a '))).toEqual({ ok: true, value: { name: 'host-a' } });
    expect(parseCreateTokenForm(form(''))).toEqual({ ok: false, error: 'Enter a name' });
    expect(parseCreateTokenForm(form('../x'))).toEqual({ ok: false, error: 'Invalid name' });
    expect(parseCreateTokenForm(form(null)).ok).toBe(false);
  });
});

describe('describeExpiry', () => {
  const now = new Date('2026-12-18T10:00:00Z');
  it('shows the time and the remaining minutes', () => {
    expect(describeExpiry('2026-12-18T10:15:00Z', now)).toBe('2026-12-18 10:15 UTC (in 15 min)');
  });
  it('marks expired and unparsable values', () => {
    expect(describeExpiry('2026-12-18T09:59:00Z', now)).toBe('2026-12-18 09:59 UTC (expired)');
    expect(describeExpiry('garbage', now)).toBe('-');
  });
});

describe('revoke dialog state machine', () => {
  it('requests only after the explicit confirmation', () => {
    const open = revokeReducer(initialRevokeState, { type: 'open', agent });
    expect(pendingRevocation(open)).toBeNull();
    const revoking = revokeReducer(open, { type: 'confirm' });
    expect(pendingRevocation(revoking)).toBe(agent);
    expect(revokeReducer(revoking, { type: 'cancel' })).toBe(revoking);
    expect(revokeReducer(revoking, { type: 'succeeded' })).toEqual({ kind: 'closed' });
  });

  it('cancel closes without a request; failure shows a message and allows a retry', () => {
    const open = revokeReducer(initialRevokeState, { type: 'open', agent });
    expect(revokeReducer(open, { type: 'cancel' })).toEqual({ kind: 'closed' });
    const failed = revokeReducer(revokeReducer(open, { type: 'confirm' }), {
      type: 'failed',
      message: 'boom',
    });
    expect(failed).toEqual({ kind: 'failed', agent, message: 'boom' });
    expect(pendingRevocation(revokeReducer(failed, { type: 'confirm' }))).toBe(agent);
  });

  it('runRevocation reports the result as an event', async () => {
    const ok = vi.fn().mockResolvedValue(undefined);
    await expect(runRevocation(agent, ok)).resolves.toEqual({ type: 'succeeded' });
    expect(ok).toHaveBeenCalledWith(agent.id);
    const event = await runRevocation(agent, () => Promise.reject(new ApiError(404, 'x')));
    expect(event).toEqual({
      type: 'failed',
      message: 'The agent no longer exists. Reload the list.',
    });
  });
});
