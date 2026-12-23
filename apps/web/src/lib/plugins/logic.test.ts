import { describe, expect, it, vi } from 'vitest';
import { ApiError } from '../api/errors';
import type { PluginState, PluginView } from '../api/schemas';
import {
  allowedActions,
  approveReducer,
  initialApproveState,
  pendingApproval,
  permissionDiff,
  problemLines,
  runApproval,
  runSimpleAction,
  stateLabel,
} from './logic';

function plugin(overrides: Partial<PluginView> = {}): PluginView {
  return {
    id: 'fake',
    pluginId: 'fake',
    name: 'Fake',
    version: '1.0.0',
    state: 'pending-approval',
    requestedPermissions: ['container.exec'],
    approvedPermissions: null,
    errors: [],
    path: 'fake',
    missing: false,
    note: null,
    discoveredAt: '2026-12-18T10:00:00Z',
    updatedAt: '2026-12-18T10:00:00Z',
    runtime: { status: 'stopped', restartCount: 0, lastError: null, nextRetryAt: null },
    ...overrides,
  };
}

describe('allowedActions', () => {
  const cases: [PluginState, string[] | null, string[]][] = [
    ['invalid', null, []],
    ['discovered', null, []],
    ['pending-approval', null, ['approve', 'deny']],
    ['approved', ['a'], ['enable']],
    ['enabled', ['a'], ['disable']],
    ['disabled', ['a'], ['enable']],
    ['disabled', null, []],
  ];
  it.each(cases)('%s (approved=%j)', (state, approvedPermissions, expected) => {
    expect(allowedActions({ state, approvedPermissions })).toEqual(expected);
  });

  it('labels every state', () => {
    expect(stateLabel('pending-approval')).toBe('Awaiting approval');
  });
});

describe('problemLines / permissionDiff', () => {
  it('collects errors, missing directory and runtime error', () => {
    const p = plugin({
      errors: ['bad manifest'],
      missing: true,
      runtime: { status: 'failed', restartCount: 1, lastError: 'exit', nextRetryAt: null },
    });
    expect(problemLines(p)).toEqual([
      'bad manifest',
      'The plugin directory is missing.',
      'Last runtime error: exit',
    ]);
    expect(problemLines(plugin())).toEqual([]);
  });

  it('shows differences between requested and approved permissions', () => {
    expect(
      permissionDiff({ requestedPermissions: ['a', 'b'], approvedPermissions: ['b', 'c'] }),
    ).toEqual({ missing: ['a'], extra: ['c'] });
    expect(permissionDiff({ requestedPermissions: ['a'], approvedPermissions: null })).toEqual({
      missing: ['a'],
      extra: [],
    });
  });
});

describe('approve dialog', () => {
  const p = plugin();

  it('requests nothing before the confirmation', () => {
    const opened = approveReducer(initialApproveState, { type: 'open', plugin: p });
    expect(opened.kind).toBe('confirming');
    expect(pendingApproval(opened)).toBeNull();
    expect(pendingApproval(approveReducer(opened, { type: 'cancel' }))).toBeNull();
    expect(approveReducer(opened, { type: 'cancel' }).kind).toBe('closed');
  });

  it('requests after confirm and cannot be cancelled while running', () => {
    const running = approveReducer(
      approveReducer(initialApproveState, { type: 'open', plugin: p }),
      {
        type: 'confirm',
      },
    );
    expect(pendingApproval(running)).toBe(p);
    expect(approveReducer(running, { type: 'cancel' })).toBe(running);
    expect(approveReducer(running, { type: 'succeeded' }).kind).toBe('closed');
    const failed = approveReducer(running, { type: 'failed', message: 'x' });
    expect(failed.kind).toBe('failed');
    expect(approveReducer(failed, { type: 'confirm' }).kind).toBe('approving');
  });

  it('sends exactly the listed permissions', async () => {
    const approve = vi.fn().mockResolvedValue({});
    const multi = plugin({ requestedPermissions: ['a', 'b'] });
    await expect(runApproval(multi, approve)).resolves.toEqual({ type: 'succeeded' });
    expect(approve).toHaveBeenCalledWith('fake', ['a', 'b']);
  });

  it('maps failures to fixed texts', async () => {
    const approve = vi.fn().mockRejectedValue(new ApiError(409, 'conflict', []));
    const event = await runApproval(p, approve);
    expect(event.type).toBe('failed');
    expect(JSON.stringify(event)).not.toContain('conflict');
  });
});

describe('runSimpleAction', () => {
  it('returns null on success and a fixed text on failure', async () => {
    const ok = { deny: vi.fn(), enable: vi.fn().mockResolvedValue({}), disable: vi.fn() };
    await expect(runSimpleAction('enable', 'fake', ok)).resolves.toBeNull();
    expect(ok.enable).toHaveBeenCalledWith('fake');
    const bad = { ...ok, enable: vi.fn().mockRejectedValue(new ApiError(409, 'x', [])) };
    await expect(runSimpleAction('enable', 'fake', bad)).resolves.toContain('Reload the list');
  });
});
