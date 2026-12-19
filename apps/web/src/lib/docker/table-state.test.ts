import { describe, expect, it } from 'vitest';
import type { ContainerSummary } from '../api/schemas';
import {
  deriveTableView,
  filterContainers,
  formatDuration,
  formatPorts,
  formatUptime,
  formatUptimeSince,
  initialFilter,
  initialSort,
  sortContainers,
  statusGroup,
  toggleSort,
  truncatedNotice,
} from './table-state';

const NOW = new Date('2026-12-19T12:00:00Z');

function make(overrides: Partial<ContainerSummary> & { name: string }): ContainerSummary {
  return {
    id: `id-${overrides.name}`,
    image: 'nginx:1',
    state: 'running',
    status: 'Up 3 hours',
    created: '2026-12-19T08:00:00Z',
    ports: [],
    labels: {},
    ...overrides,
  };
}

const web = make({ name: 'web', image: 'nginx:1', created: '2026-12-01T00:00:00Z' });
const db = make({
  name: 'db',
  image: 'postgres:17',
  state: 'exited',
  status: 'Exited (0) 2 days ago',
});
const cache = make({
  name: 'cache',
  image: 'redis:8',
  state: 'paused',
  status: 'Up 1 hour (Paused)',
});
const all = [web, db, cache];

describe('filterContainers', () => {
  it('searches name, image and id case-insensitively', () => {
    expect(filterContainers(all, { ...initialFilter, search: 'WEB' })).toEqual([web]);
    expect(filterContainers(all, { ...initialFilter, search: 'postgres' })).toEqual([db]);
    expect(filterContainers(all, { ...initialFilter, search: 'id-cache' })).toEqual([cache]);
    expect(filterContainers(all, { ...initialFilter, search: '  ' })).toEqual(all);
  });

  it('filters by status group', () => {
    expect(filterContainers(all, { search: '', status: 'running' })).toEqual([web]);
    expect(filterContainers(all, { search: '', status: 'paused' })).toEqual([cache]);
    expect(filterContainers(all, { search: '', status: 'stopped' })).toEqual([db]);
  });

  it('combines search and status', () => {
    expect(filterContainers(all, { search: 'redis', status: 'running' })).toEqual([]);
    expect(filterContainers(all, { search: 'redis', status: 'paused' })).toEqual([cache]);
  });

  it('groups states', () => {
    expect(statusGroup('restarting')).toBe('running');
    expect(statusGroup('created')).toBe('stopped');
    expect(statusGroup('dead')).toBe('stopped');
  });
});

describe('sortContainers', () => {
  it('sorts ascending and descending without changing the input', () => {
    const input = [...all];
    expect(sortContainers(input, { key: 'name', direction: 'asc' }).map((c) => c.name)).toEqual([
      'cache',
      'db',
      'web',
    ]);
    expect(sortContainers(input, { key: 'name', direction: 'desc' }).map((c) => c.name)).toEqual([
      'web',
      'db',
      'cache',
    ]);
    expect(input).toEqual(all);
  });

  it('sorts by image, status and creation time', () => {
    expect(sortContainers(all, { key: 'image', direction: 'asc' }).map((c) => c.name)).toEqual([
      'web',
      'db',
      'cache',
    ]);
    expect(sortContainers(all, { key: 'status', direction: 'asc' }).map((c) => c.name)).toEqual([
      'web',
      'cache',
      'db',
    ]);
    expect(sortContainers(all, { key: 'created', direction: 'asc' })[0]).toBe(web);
  });

  it('is stable for equal keys in both directions', () => {
    const a = make({ name: 'a' });
    const b = make({ name: 'b' });
    const c = make({ name: 'c' });
    expect(sortContainers([a, b, c], { key: 'image', direction: 'asc' })).toEqual([a, b, c]);
    expect(sortContainers([a, b, c], { key: 'image', direction: 'desc' })).toEqual([a, b, c]);
  });

  it('toggles the direction on the same column only', () => {
    expect(toggleSort(initialSort, 'name')).toEqual({ key: 'name', direction: 'desc' });
    expect(toggleSort(initialSort, 'image')).toEqual({ key: 'image', direction: 'asc' });
  });
});

describe('formatting', () => {
  it('formats durations with at most two units', () => {
    expect(formatDuration(0)).toBe('0s');
    expect(formatDuration(-5)).toBe('0s');
    expect(formatDuration(59)).toBe('59s');
    expect(formatDuration(3600 + 120)).toBe('1h 2m');
    expect(formatDuration(93_784)).toBe('1d 2h');
  });

  it('takes the runtime from the status text', () => {
    expect(formatUptime(web, NOW)).toBe('3 hours');
    expect(formatUptime(make({ name: 'x', status: 'Up About an hour (healthy)' }), NOW)).toBe(
      'About an hour',
    );
  });

  it('falls back to created and shows - for stopped containers', () => {
    expect(formatUptime(make({ name: 'x', status: '' }), NOW)).toBe('4h');
    expect(formatUptime(make({ name: 'x', status: '', created: 'bad' }), NOW)).toBe('-');
    expect(formatUptime(db, NOW)).toBe('-');
  });

  it('computes the exact runtime from startedAt', () => {
    expect(formatUptimeSince('2026-12-19T10:30:00Z', NOW)).toBe('1h 30m');
    expect(formatUptimeSince(undefined, NOW)).toBe('-');
    expect(formatUptimeSince('nope', NOW)).toBe('-');
  });

  it('formats ports, collapsing IPv4/IPv6 duplicates', () => {
    expect(
      formatPorts([
        { ip: '0.0.0.0', privatePort: 80, publicPort: 8080, type: 'tcp' },
        { ip: '::', privatePort: 80, publicPort: 8080, type: 'tcp' },
        { privatePort: 5432, type: 'tcp' },
        { privatePort: 53, publicPort: 53, type: 'udp' },
      ]),
    ).toEqual(['8080:80/tcp', '5432/tcp', '53:53/udp']);
    expect(formatPorts([])).toEqual([]);
  });
});

describe('deriveTableView', () => {
  const base = {
    loading: false,
    error: null,
    containers: all,
    filter: initialFilter,
    sort: initialSort,
  };

  it('is loading before the first result and while loading', () => {
    expect(deriveTableView({ ...base, containers: null }).kind).toBe('loading');
    expect(deriveTableView({ ...base, loading: true }).kind).toBe('loading');
  });

  it('shows errors first', () => {
    expect(deriveTableView({ ...base, error: 'boom' })).toEqual({ kind: 'error', message: 'boom' });
  });

  it('distinguishes empty, no-match and ready', () => {
    expect(deriveTableView({ ...base, containers: [] }).kind).toBe('empty');
    expect(deriveTableView({ ...base, filter: { search: 'zzz', status: 'all' } }).kind).toBe(
      'no-match',
    );
    const view = deriveTableView(base);
    expect(view.kind === 'ready' && view.rows.map((c) => c.name)).toEqual(['cache', 'db', 'web']);
  });

  it('reports truncated lists', () => {
    expect(truncatedNotice(true)).toMatch(/incomplete/);
    expect(truncatedNotice(false)).toBeNull();
    expect(truncatedNotice(undefined)).toBeNull();
  });
});
