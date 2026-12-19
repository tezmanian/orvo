import { describeAgentError } from '../api/errors';
import {
  createAgentTokenInputSchema,
  type AgentSummary,
  type CreateAgentTokenInput,
  type CreateAgentTokenResponse,
} from '../api/schemas';

/*
 * DOM-free logic of the agents page. The plaintext enrolment token lives only
 * in the `shown` state of `tokenReducer`: it is dropped on `dismiss` (and when
 * the component unmounts) and never goes into URLs, storage or logs.
 */

export { formatTimestamp } from '../credentials/logic';

/* ---- Token display state machine -------------------------------------- */

export type TokenState =
  | { kind: 'idle' }
  | { kind: 'creating' }
  | { kind: 'shown'; token: CreateAgentTokenResponse }
  | { kind: 'failed'; message: string };

export type TokenEvent =
  | { type: 'submit' }
  | { type: 'created'; token: CreateAgentTokenResponse }
  | { type: 'failed'; message: string }
  | { type: 'dismiss' };

export const initialTokenState: TokenState = { kind: 'idle' };

/** `dismiss` discards the token for good; a new token can only come from a new request. */
export function tokenReducer(state: TokenState, event: TokenEvent): TokenState {
  switch (event.type) {
    case 'submit':
      return state.kind === 'idle' || state.kind === 'failed' ? { kind: 'creating' } : state;
    case 'created':
      return state.kind === 'creating' ? { kind: 'shown', token: event.token } : state;
    case 'failed':
      return state.kind === 'creating' ? { kind: 'failed', message: event.message } : state;
    case 'dismiss':
      return state.kind === 'creating' ? state : { kind: 'idle' };
  }
}

export type CreateParseResult =
  { ok: true; value: CreateAgentTokenInput } | { ok: false; error: string };

export function parseCreateTokenForm(data: { get(name: string): unknown }): CreateParseResult {
  const name = data.get('name');
  const parsed = createAgentTokenInputSchema.safeParse({
    name: typeof name === 'string' ? name : '',
  });
  return parsed.success
    ? { ok: true, value: parsed.data }
    : { ok: false, error: parsed.error.issues[0]?.message ?? 'Invalid name' };
}

/** Requests a token and reports the result as a reducer event. */
export async function runTokenCreation(
  input: CreateAgentTokenInput,
  create: (input: CreateAgentTokenInput) => Promise<CreateAgentTokenResponse>,
): Promise<TokenEvent> {
  try {
    return { type: 'created', token: await create(input) };
  } catch (cause) {
    return { type: 'failed', message: describeAgentError(cause) };
  }
}

/**
 * Expiry text such as `2026-12-18 10:15 UTC (in 14 min)`; `expired` once
 * `now` has passed it. Unparsable values are shown as `-`.
 */
export function describeExpiry(expiresAt: string, now: Date): string {
  const expires = new Date(expiresAt);
  if (Number.isNaN(expires.getTime())) return '-';
  const stamp = `${expires.toISOString().slice(0, 16).replace('T', ' ')} UTC`;
  const minutes = Math.ceil((expires.getTime() - now.getTime()) / 60_000);
  return minutes <= 0 ? `${stamp} (expired)` : `${stamp} (in ${minutes} min)`;
}

/* ---- Revoke dialog state machine --------------------------------------- */

export type RevokeState =
  | { kind: 'closed' }
  | { kind: 'confirming'; agent: AgentSummary }
  | { kind: 'revoking'; agent: AgentSummary }
  | { kind: 'failed'; agent: AgentSummary; message: string };

export type RevokeEvent =
  | { type: 'open'; agent: AgentSummary }
  | { type: 'cancel' }
  | { type: 'confirm' }
  | { type: 'succeeded' }
  | { type: 'failed'; message: string };

export const initialRevokeState: RevokeState = { kind: 'closed' };

/** A request is only sent on `confirm`; cancelling is impossible while it runs. */
export function revokeReducer(state: RevokeState, event: RevokeEvent): RevokeState {
  switch (event.type) {
    case 'open':
      return state.kind === 'closed' ? { kind: 'confirming', agent: event.agent } : state;
    case 'cancel':
      return state.kind === 'revoking' ? state : { kind: 'closed' };
    case 'confirm':
      return state.kind === 'confirming' || state.kind === 'failed'
        ? { kind: 'revoking', agent: state.agent }
        : state;
    case 'succeeded':
      return state.kind === 'revoking' ? { kind: 'closed' } : state;
    case 'failed':
      return state.kind === 'revoking'
        ? { kind: 'failed', agent: state.agent, message: event.message }
        : state;
  }
}

/** Agent to revoke if (and only if) the state asks for a request now. */
export function pendingRevocation(state: RevokeState): AgentSummary | null {
  return state.kind === 'revoking' ? state.agent : null;
}

export async function runRevocation(
  agent: AgentSummary,
  revoke: (id: string) => Promise<void>,
): Promise<RevokeEvent> {
  try {
    await revoke(agent.id);
    return { type: 'succeeded' };
  } catch (cause) {
    return { type: 'failed', message: describeAgentError(cause) };
  }
}
