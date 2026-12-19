import type { ContainerSummary, DockerPort } from '../api/schemas';

/*
 * DOM-free table logic of the Docker page: filter, sort, display formatting
 * and the derived view state. `now` is always passed in so tests are exact.
 */

export type StatusFilter = 'all' | 'running' | 'paused' | 'stopped';
export const STATUS_FILTERS: readonly StatusFilter[] = ['all', 'running', 'paused', 'stopped'];

export type SortKey = 'name' | 'image' | 'status' | 'created';
export type SortDirection = 'asc' | 'desc';
export interface SortState {
  key: SortKey;
  direction: SortDirection;
}

export interface TableFilter {
  search: string;
  status: StatusFilter;
}

export const initialFilter: TableFilter = { search: '', status: 'all' };
export const initialSort: SortState = { key: 'name', direction: 'asc' };

/** Groups Docker's state names: `restarting` counts as running, everything else not running as stopped. */
export function statusGroup(state: string): Exclude<StatusFilter, 'all'> {
  const value = state.toLowerCase();
  if (value === 'running' || value === 'restarting') return 'running';
  if (value === 'paused') return 'paused';
  return 'stopped';
}

export function filterContainers(
  containers: readonly ContainerSummary[],
  filter: TableFilter,
): ContainerSummary[] {
  const needle = filter.search.trim().toLowerCase();
  return containers.filter((container) => {
    if (filter.status !== 'all' && statusGroup(container.state) !== filter.status) return false;
    if (needle === '') return true;
    return [container.name, container.image, container.id].some((field) =>
      field.toLowerCase().includes(needle),
    );
  });
}

const STATUS_ORDER: Record<Exclude<StatusFilter, 'all'>, number> = {
  running: 0,
  paused: 1,
  stopped: 2,
};

function compare(a: ContainerSummary, b: ContainerSummary, key: SortKey): number {
  switch (key) {
    case 'name':
      return a.name.localeCompare(b.name);
    case 'image':
      return a.image.localeCompare(b.image);
    case 'status':
      return STATUS_ORDER[statusGroup(a.state)] - STATUS_ORDER[statusGroup(b.state)];
    case 'created': {
      const ta = Date.parse(a.created);
      const tb = Date.parse(b.created);
      return (Number.isNaN(ta) ? 0 : ta) - (Number.isNaN(tb) ? 0 : tb);
    }
  }
}

/** Returns a sorted copy; equal rows keep their input order in both directions (stable). */
export function sortContainers(
  containers: readonly ContainerSummary[],
  sort: SortState,
): ContainerSummary[] {
  const factor = sort.direction === 'asc' ? 1 : -1;
  return containers
    .map((container, index) => ({ container, index }))
    .sort((a, b) => factor * compare(a.container, b.container, sort.key) || a.index - b.index)
    .map((entry) => entry.container);
}

/** Clicking the active column flips the direction, another column starts ascending. */
export function toggleSort(sort: SortState, key: SortKey): SortState {
  return sort.key === key
    ? { key, direction: sort.direction === 'asc' ? 'desc' : 'asc' }
    : { key, direction: 'asc' };
}

/* ---- Formatting ------------------------------------------------------- */

const UNITS: readonly [string, number][] = [
  ['d', 86_400],
  ['h', 3_600],
  ['m', 60],
  ['s', 1],
];

/** `93784` seconds -> `1d 2h`; at most two units, `0s` for zero or negative values. */
export function formatDuration(totalSeconds: number): string {
  let rest = Math.floor(totalSeconds);
  if (!Number.isFinite(rest) || rest <= 0) return '0s';
  const parts: string[] = [];
  for (const [label, size] of UNITS) {
    if (rest >= size) {
      parts.push(`${Math.floor(rest / size)}${label}`);
      rest %= size;
    }
    if (parts.length === 2) break;
  }
  return parts.join(' ');
}

/** Runtime from an inspect `startedAt` (accurate). */
export function formatUptimeSince(startedAt: string | undefined, now: Date): string {
  const started = startedAt === undefined ? Number.NaN : Date.parse(startedAt);
  if (Number.isNaN(started)) return '-';
  return formatDuration((now.getTime() - started) / 1000);
}

const UP_TEXT = /^up\s+(.*?)(?:\s+\((?:[^)]*)\))?$/i;

/**
 * Runtime for the table. The list only has Docker's status text ("Up 3 hours
 * (healthy)") and `created`, so this is approximate: the status text is
 * preferred, `created` is the fallback for a running container. Containers
 * that are not running show `-`.
 */
export function formatUptime(container: ContainerSummary, now: Date): string {
  if (statusGroup(container.state) !== 'running') return '-';
  const match = UP_TEXT.exec(container.status.trim());
  if (match?.[1]) {
    return match[1];
  }
  const created = Date.parse(container.created);
  if (Number.isNaN(created)) return '-';
  return formatDuration((now.getTime() - created) / 1000);
}

/**
 * `public:private/type` for published ports, `private/type` otherwise. IPv4
 * and IPv6 bindings of the same port collapse into one entry.
 */
export function formatPorts(ports: readonly DockerPort[]): string[] {
  const seen = new Set<string>();
  const result: string[] = [];
  for (const port of ports) {
    const text =
      port.publicPort === undefined
        ? `${port.privatePort}/${port.type}`
        : `${port.publicPort}:${port.privatePort}/${port.type}`;
    if (!seen.has(text)) {
      seen.add(text);
      result.push(text);
    }
  }
  return result;
}

/* ---- Derived view state ----------------------------------------------- */

export type TableView =
  | { kind: 'loading' }
  | { kind: 'error'; message: string }
  | { kind: 'empty' }
  | { kind: 'no-match' }
  | { kind: 'ready'; rows: ContainerSummary[] };

export interface TableInput {
  loading: boolean;
  error: string | null;
  /** `null` until the first successful load. */
  containers: readonly ContainerSummary[] | null;
  filter: TableFilter;
  sort: SortState;
}

export function deriveTableView(input: TableInput): TableView {
  if (input.error !== null) return { kind: 'error', message: input.error };
  if (input.loading || input.containers === null) return { kind: 'loading' };
  if (input.containers.length === 0) return { kind: 'empty' };
  const rows = sortContainers(filterContainers(input.containers, input.filter), input.sort);
  return rows.length === 0 ? { kind: 'no-match' } : { kind: 'ready', rows };
}

export const TRUNCATED_NOTICE =
  'The list is incomplete: the executor returned its maximum number of containers.';

export function truncatedNotice(truncated: boolean | undefined): string | null {
  return truncated === true ? TRUNCATED_NOTICE : null;
}
