import { describe, expect, it } from 'vitest';
import { statusInfo } from './status';

describe('statusInfo', () => {
  it.each([
    ['running', 'Running', 'signal'],
    ['stopped', 'Stopped', 'stopped'],
    ['restarting', 'Restarting', 'warning'],
    ['exited', 'Exited', 'danger'],
    ['offline', 'Offline', 'muted'],
    ['RUNNING', 'Running', 'signal'],
  ])('maps %s', (state, label, role) => {
    expect(statusInfo(state)).toEqual({ label, role });
  });

  it('falls back to a neutral role for unknown states', () => {
    expect(statusInfo('paused')).toEqual({ label: 'paused', role: 'muted' });
    expect(statusInfo('')).toEqual({ label: 'Unknown', role: 'muted' });
    expect(statusInfo('constructor').role).toBe('muted');
  });
});
