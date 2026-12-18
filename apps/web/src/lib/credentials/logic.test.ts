import { describe, expect, it, vi } from 'vitest';
import { ApiError, NetworkError } from '../api/errors';
import type { CredentialMetadata } from '../api/schemas';
import {
  deleteReducer,
  formatTimestamp,
  initialDeleteState,
  parseCreateForm,
  parseReplaceForm,
  pendingDeletion,
  runDeletion,
  submitSecretForm,
  type DeleteState,
} from './logic';

const SECRET = 'super-s3cret-value';
const entry: CredentialMetadata = {
  id: 'abc-1',
  type: 'docker.endpoint',
  name: 'docker',
  created: '2026-12-18T10:00:00Z',
  updated: '2026-12-18T10:00:00Z',
};

const form = (values: Record<string, string>) => new Map(Object.entries(values));

describe('form parsing', () => {
  it('parses a valid create form', () => {
    const result = parseCreateForm(
      form({ type: 'docker.endpoint', name: ' docker ', secret: SECRET }),
    );
    expect(result).toEqual({
      ok: true,
      value: { type: 'docker.endpoint', name: 'docker', secret: SECRET },
    });
  });

  it('reports field errors without the secret', () => {
    const result = parseCreateForm(form({ type: '', name: '', secret: '' }));
    expect(result.ok).toBe(false);
    if (!result.ok) {
      expect(Object.keys(result.errors).sort()).toEqual(['name', 'secret', 'type']);
    }
  });

  it('rejects oversized replace secrets', () => {
    expect(parseReplaceForm(form({ secret: 'a'.repeat(96 * 1024 + 1) })).ok).toBe(false);
    expect(parseReplaceForm(form({ secret: SECRET })).ok).toBe(true);
  });
});

describe('submitSecretForm', () => {
  const parse = () => parseReplaceForm(form({ secret: SECRET }));

  it('sends the secret and asks to clear the field on success', async () => {
    const send = vi.fn().mockResolvedValue(undefined);
    const outcome = await submitSecretForm(parse, send);
    expect(send).toHaveBeenCalledWith({ secret: SECRET });
    expect(outcome).toEqual({ status: 'success', clearSecret: true });
  });

  it.each([
    [new ApiError(403, 'forbidden')],
    [new ApiError(409, 'conflict')],
    [new ApiError(502, 'executor_unavailable')],
    [new NetworkError()],
    [new Error(`boom ${SECRET}`)],
  ])('clears the secret on error and shows a fixed text (%#)', async (error) => {
    const outcome = await submitSecretForm(parse, () => Promise.reject(error));
    expect(outcome.status).toBe('error');
    expect(outcome.clearSecret).toBe(true);
    expect(JSON.stringify(outcome)).not.toContain(SECRET);
  });

  it('does not call the API for invalid input', async () => {
    const send = vi.fn();
    const outcome = await submitSecretForm(() => parseReplaceForm(form({ secret: '' })), send);
    expect(send).not.toHaveBeenCalled();
    expect(outcome.status).toBe('invalid');
  });
});

describe('delete dialog state machine', () => {
  const step = (state: DeleteState, ...events: Parameters<typeof deleteReducer>[1][]) =>
    events.reduce(deleteReducer, state);

  it('does not request a deletion before the explicit confirmation', () => {
    const confirming = step(initialDeleteState, { type: 'open', entry });
    expect(confirming.kind).toBe('confirming');
    expect(pendingDeletion(confirming)).toBeNull();
    expect(pendingDeletion(step(confirming, { type: 'confirm' }))).toEqual(entry);
  });

  it('sends nothing when cancelled', () => {
    const state = step(initialDeleteState, { type: 'open', entry }, { type: 'cancel' });
    expect(state).toEqual({ kind: 'closed' });
    expect(pendingDeletion(state)).toBeNull();
  });

  it('ignores confirm when closed and cancel while deleting', () => {
    expect(step(initialDeleteState, { type: 'confirm' })).toEqual({ kind: 'closed' });
    const deleting = step(initialDeleteState, { type: 'open', entry }, { type: 'confirm' });
    expect(step(deleting, { type: 'cancel' })).toBe(deleting);
  });

  it('closes on success and allows a retry after failure', () => {
    const deleting = step(initialDeleteState, { type: 'open', entry }, { type: 'confirm' });
    expect(step(deleting, { type: 'succeeded' })).toEqual({ kind: 'closed' });
    const failed = step(deleting, { type: 'failed', message: 'x' });
    expect(failed.kind).toBe('failed');
    expect(step(failed, { type: 'confirm' }).kind).toBe('deleting');
  });

  it('runDeletion maps results to events', async () => {
    expect(await runDeletion(entry, () => Promise.resolve())).toEqual({ type: 'succeeded' });
    const remove = vi.fn().mockRejectedValue(new ApiError(409, 'conflict'));
    const event = await runDeletion(entry, remove);
    expect(remove).toHaveBeenCalledWith('abc-1');
    expect(event.type).toBe('failed');
  });
});

describe('formatTimestamp', () => {
  it('formats ISO timestamps in UTC and tolerates garbage', () => {
    expect(formatTimestamp('2026-12-18T10:05:59Z')).toBe('2026-12-18 10:05 UTC');
    expect(formatTimestamp('nope')).toBe('-');
  });
});
