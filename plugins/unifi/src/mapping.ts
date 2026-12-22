import { z } from 'zod';

/** One row of a view table; every value is a string so the web renders it as is. */
export type Row = Record<string, string>;

const text = z.string().max(256).optional();

const siteSchema = z.object({ id: text, name: text, description: text }).passthrough();
const deviceSchema = z
  .object({
    id: text,
    name: text,
    model: text,
    ip: text,
    mac: text,
    status: text,
    uptimeSeconds: z.number().finite().nonnegative().optional(),
    firmware: text,
  })
  .passthrough();
const clientSchema = z
  .object({ name: text, ip: text, mac: text, connection: text, ssid: text })
  .passthrough();

const MAC = /^[0-9A-Fa-f]{2}(:[0-9A-Fa-f]{2}){5}$/;

/** Human-readable uptime, e.g. `3d 4h 5m`; empty if unknown. */
export function formatUptime(seconds: number | undefined): string {
  if (seconds === undefined) return '';
  const s = Math.floor(seconds);
  const d = Math.floor(s / 86400);
  const h = Math.floor((s % 86400) / 3600);
  const m = Math.floor((s % 3600) / 60);
  if (d > 0) return `${d}d ${h}h ${m}m`;
  if (h > 0) return `${h}h ${m}m`;
  return `${m}m`;
}

const STATUS = new Set(['online', 'offline', 'pending', 'updating', 'unknown']);

/** Normalises a status to a fixed vocabulary; unknown values become `unknown`. */
export function normalizeStatus(value: string | undefined): string {
  const v = (value ?? '').trim().toLowerCase();
  if (v === '') return '';
  return STATUS.has(v) ? v : 'unknown';
}

/** `wired`/`wireless`; anything else is empty. */
export function normalizeConnection(value: string | undefined): string {
  const v = (value ?? '').trim().toLowerCase();
  return v === 'wired' || v === 'wireless' ? v : '';
}

/** Unwraps the list of an executor result; invalid items are dropped. */
function items<T>(result: unknown, key: string, schema: z.ZodType<T>): T[] {
  const parsed = z.object({ [key]: z.array(z.unknown()).max(2000) }).safeParse(result);
  if (!parsed.success) return [];
  const list = parsed.data[key] ?? [];
  return list.flatMap((entry) => {
    const r = schema.safeParse(entry);
    return r.success ? [r.data] : [];
  });
}

export function mapSites(result: unknown): Row[] {
  return items(result, 'sites', siteSchema).map((s) => ({
    id: s.id ?? '',
    name: s.name ?? '',
    description: s.description ?? '',
  }));
}

export function mapDevices(result: unknown, endpoint: string, site: string): Row[] {
  return items(result, 'devices', deviceSchema).map((d) => ({
    id: d.mac !== undefined ? (deviceResourceId(endpoint, site, d.mac) ?? '') : '',
    name: d.name ?? '',
    model: d.model ?? '',
    ip: d.ip ?? '',
    mac: d.mac?.toLowerCase() ?? '',
    status: normalizeStatus(d.status),
    uptime: formatUptime(d.uptimeSeconds),
    firmware: d.firmware ?? '',
  }));
}

export function mapClients(result: unknown): Row[] {
  return items(result, 'clients', clientSchema).map((c) => ({
    name: c.name ?? '',
    ip: c.ip ?? '',
    mac: c.mac?.toLowerCase() ?? '',
    connection: normalizeConnection(c.connection),
    ssid: c.ssid ?? '',
  }));
}

/** `<endpoint>:<site>:<mac>` (mac lower-cased); undefined if a part does not match the broker patterns. */
export function deviceResourceId(endpoint: string, site: string, mac: string): string | undefined {
  if (!/^[A-Za-z0-9][A-Za-z0-9_.-]{0,63}$/.test(endpoint)) return undefined;
  if (!/^[A-Za-z0-9][A-Za-z0-9_.-]{0,63}$/.test(site)) return undefined;
  if (!MAC.test(mac)) return undefined;
  return `${endpoint}:${site}:${mac.toLowerCase()}`;
}
