import {
  createCredentialInputSchema,
  replaceCredentialInputSchema,
  type CreateCredentialInput,
  type CredentialMetadata,
  type ReplaceCredentialInput,
} from '../api/schemas';
import { describeCredentialError } from '../api/errors';

/*
 * DOM-free logic of the credentials page. Secrets are only read from the
 * submitted form data, handed to the API and dropped: they are never kept in
 * state, storage, URLs or logs, and error texts never contain them.
 */

/** The subset of `FormData` the parsers need. */
export interface FormValues {
  get(name: string): unknown;
}

export type FieldErrors = Partial<Record<'type' | 'name' | 'secret', string>>;

export type ParseResult<T> = { ok: true; value: T } | { ok: false; errors: FieldErrors };

function str(data: FormValues, key: string): string {
  const value = data.get(key);
  return typeof value === 'string' ? value : '';
}

function failure(issues: readonly { path: PropertyKey[]; message: string }[]): FieldErrors {
  const errors: FieldErrors = {};
  for (const issue of issues) {
    const key = issue.path[0];
    if (key === 'type' || key === 'name' || key === 'secret') {
      errors[key] ??= issue.message;
    }
  }
  return errors;
}

export function parseCreateForm(data: FormValues): ParseResult<CreateCredentialInput> {
  const parsed = createCredentialInputSchema.safeParse({
    type: str(data, 'type'),
    name: str(data, 'name'),
    secret: str(data, 'secret'),
  });
  if (parsed.success) return { ok: true, value: parsed.data };
  const errors = failure(parsed.error.issues);
  if (errors.type !== undefined) errors.type = 'Select a type';
  return { ok: false, errors };
}

export function parseReplaceForm(data: FormValues): ParseResult<ReplaceCredentialInput> {
  const parsed = replaceCredentialInputSchema.safeParse({ secret: str(data, 'secret') });
  return parsed.success
    ? { ok: true, value: parsed.data }
    : { ok: false, errors: failure(parsed.error.issues) };
}

export type SubmitOutcome =
  | { status: 'invalid'; errors: FieldErrors; clearSecret: boolean }
  | { status: 'success'; clearSecret: true }
  | { status: 'error'; message: string; clearSecret: true };

/**
 * Validates and sends a secret form. After an attempt that reached the API
 * (success or failure) the secret field must be cleared (`clearSecret`); the
 * secret is never part of the outcome.
 */
export async function submitSecretForm<T>(
  parse: () => ParseResult<T>,
  send: (value: T) => Promise<unknown>,
): Promise<SubmitOutcome> {
  const parsed = parse();
  if (!parsed.ok) {
    return {
      status: 'invalid',
      errors: parsed.errors,
      clearSecret: parsed.errors.secret !== undefined,
    };
  }
  try {
    await send(parsed.value);
  } catch (cause) {
    return { status: 'error', message: describeCredentialError(cause), clearSecret: true };
  }
  return { status: 'success', clearSecret: true };
}

/* ---- Delete dialog state machine ------------------------------------- */

export type DeleteState =
  | { kind: 'closed' }
  | { kind: 'confirming'; entry: CredentialMetadata }
  | { kind: 'deleting'; entry: CredentialMetadata }
  | { kind: 'failed'; entry: CredentialMetadata; message: string };

export type DeleteEvent =
  | { type: 'open'; entry: CredentialMetadata }
  | { type: 'cancel' }
  | { type: 'confirm' }
  | { type: 'succeeded' }
  | { type: 'failed'; message: string };

export const initialDeleteState: DeleteState = { kind: 'closed' };

/** A request is only sent on `confirm`; cancelling is impossible while it runs. */
export function deleteReducer(state: DeleteState, event: DeleteEvent): DeleteState {
  switch (event.type) {
    case 'open':
      return state.kind === 'closed' ? { kind: 'confirming', entry: event.entry } : state;
    case 'cancel':
      return state.kind === 'deleting' ? state : { kind: 'closed' };
    case 'confirm':
      return state.kind === 'confirming' || state.kind === 'failed'
        ? { kind: 'deleting', entry: state.entry }
        : state;
    case 'succeeded':
      return state.kind === 'deleting' ? { kind: 'closed' } : state;
    case 'failed':
      return state.kind === 'deleting'
        ? { kind: 'failed', entry: state.entry, message: event.message }
        : state;
  }
}

/** Entry to delete if (and only if) the state asks for a request now. */
export function pendingDeletion(state: DeleteState): CredentialMetadata | null {
  return state.kind === 'deleting' ? state.entry : null;
}

/** Runs the deletion for the confirmed entry and reports the result as a reducer event. */
export async function runDeletion(
  entry: CredentialMetadata,
  remove: (id: string) => Promise<void>,
): Promise<DeleteEvent> {
  try {
    await remove(entry.id);
    return { type: 'succeeded' };
  } catch (cause) {
    return { type: 'failed', message: describeCredentialError(cause) };
  }
}

/* ---- Display ---------------------------------------------------------- */

/** `2026-12-18T10:00:00Z` -> `2026-12-18 10:00 UTC`; unparsable values are shown as `-`. */
export function formatTimestamp(value: string): string {
  const date = new Date(value);
  if (Number.isNaN(date.getTime())) return '-';
  return `${date.toISOString().slice(0, 16).replace('T', ' ')} UTC`;
}
