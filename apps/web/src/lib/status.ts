export type StatusRole = 'signal' | 'stopped' | 'warning' | 'danger' | 'muted';

export interface StatusInfo {
  label: string;
  role: StatusRole;
}

const STATUSES: Record<string, StatusInfo> = {
  running: { label: 'Running', role: 'signal' },
  stopped: { label: 'Stopped', role: 'stopped' },
  restarting: { label: 'Restarting', role: 'warning' },
  exited: { label: 'Exited', role: 'danger' },
  offline: { label: 'Offline', role: 'muted' },
  connected: { label: 'Connected', role: 'signal' },
  warning: { label: 'Warning', role: 'warning' },
};

/** Maps a container/host state to its label and colour role; unknown states are neutral. */
export function statusInfo(state: string): StatusInfo {
  const key = state.trim().toLowerCase();
  if (Object.hasOwn(STATUSES, key)) return STATUSES[key]!;
  return { label: state.trim() || 'Unknown', role: 'muted' };
}
