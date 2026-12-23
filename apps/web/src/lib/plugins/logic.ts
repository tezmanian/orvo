import { describePluginError } from '../api/errors';
import type { PluginState, PluginView } from '../api/schemas';

/*
 * DOM-free logic of the plugins page. Plugin names, versions and errors come
 * from manifests (foreign input): components render them as text only.
 */

export { formatTimestamp } from '../credentials/logic';

export type PluginAction = 'approve' | 'deny' | 'enable' | 'disable';

/** Actions offered per state; the server enforces the same transitions. */
export function allowedActions(
  plugin: Pick<PluginView, 'state' | 'approvedPermissions'>,
): PluginAction[] {
  switch (plugin.state) {
    case 'pending-approval':
      return ['approve', 'deny'];
    case 'approved':
      return ['enable'];
    case 'disabled':
      return plugin.approvedPermissions !== null ? ['enable'] : [];
    case 'enabled':
      return ['disable'];
    case 'discovered':
    case 'invalid':
      return [];
  }
}

const STATE_LABELS: Record<PluginState, string> = {
  discovered: 'Discovered',
  invalid: 'Invalid',
  'pending-approval': 'Awaiting approval',
  approved: 'Approved',
  enabled: 'Enabled',
  disabled: 'Disabled',
};

export function stateLabel(state: PluginState): string {
  return STATE_LABELS[state];
}

/** Display name: manifest name, else the directory id. */
export function pluginTitle(plugin: Pick<PluginView, 'id' | 'name'>): string {
  return plugin.name ?? plugin.id;
}

/** Everything that needs the admin's attention, as plain text lines. */
export function problemLines(plugin: PluginView): string[] {
  const lines = [...plugin.errors];
  if (plugin.missing) lines.push('The plugin directory is missing.');
  if (plugin.runtime.lastError !== null) {
    lines.push(`Last runtime error: ${plugin.runtime.lastError}`);
  }
  return lines;
}

export interface PermissionDiff {
  /** Requested but not approved. */
  missing: string[];
  /** Approved but no longer requested. */
  extra: string[];
}

/** Compares what the manifest asks for with what was approved (null = nothing approved yet). */
export function permissionDiff(
  plugin: Pick<PluginView, 'requestedPermissions' | 'approvedPermissions'>,
): PermissionDiff {
  const approved = plugin.approvedPermissions ?? [];
  return {
    missing: plugin.requestedPermissions.filter((p) => !approved.includes(p)),
    extra: approved.filter((p) => !plugin.requestedPermissions.includes(p)),
  };
}

/* ---- Approve dialog state machine -------------------------------------- */

export type ApproveState =
  | { kind: 'closed' }
  | { kind: 'confirming'; plugin: PluginView }
  | { kind: 'approving'; plugin: PluginView }
  | { kind: 'failed'; plugin: PluginView; message: string };

export type ApproveEvent =
  | { type: 'open'; plugin: PluginView }
  | { type: 'cancel' }
  | { type: 'confirm' }
  | { type: 'succeeded' }
  | { type: 'failed'; message: string };

export const initialApproveState: ApproveState = { kind: 'closed' };

/** A request is only sent on `confirm`; cancelling is impossible while it runs. */
export function approveReducer(state: ApproveState, event: ApproveEvent): ApproveState {
  switch (event.type) {
    case 'open':
      return state.kind === 'closed' ? { kind: 'confirming', plugin: event.plugin } : state;
    case 'cancel':
      return state.kind === 'approving' ? state : { kind: 'closed' };
    case 'confirm':
      return state.kind === 'confirming' || state.kind === 'failed'
        ? { kind: 'approving', plugin: state.plugin }
        : state;
    case 'succeeded':
      return state.kind === 'approving' ? { kind: 'closed' } : state;
    case 'failed':
      return state.kind === 'approving'
        ? { kind: 'failed', plugin: state.plugin, message: event.message }
        : state;
  }
}

/** Plugin to approve if (and only if) the state asks for a request now. */
export function pendingApproval(state: ApproveState): PluginView | null {
  return state.kind === 'approving' ? state.plugin : null;
}

/** Sends exactly the permission set that the dialog listed. */
export async function runApproval(
  plugin: PluginView,
  approve: (id: string, permissions: readonly string[]) => Promise<unknown>,
): Promise<ApproveEvent> {
  try {
    await approve(plugin.id, plugin.requestedPermissions);
    return { type: 'succeeded' };
  } catch (cause) {
    return { type: 'failed', message: describePluginError(cause) };
  }
}

/** Runs deny/enable/disable and returns an error text or null. */
export async function runSimpleAction(
  action: Exclude<PluginAction, 'approve'>,
  id: string,
  api: Record<Exclude<PluginAction, 'approve'>, (id: string) => Promise<unknown>>,
): Promise<string | null> {
  try {
    await api[action](id);
    return null;
  } catch (cause) {
    return describePluginError(cause);
  }
}
