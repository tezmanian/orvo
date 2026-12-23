/*
 * Redaction of audit details. The audit log must never contain secrets
 * (AGENTS.md, SPEC.md security baseline), so `AuditService` runs every
 * `details` object through `redactSecrets` before it is stored.
 *
 * Matching is by key name only: values in free text are not inspected. Callers
 * should therefore put identifiers and reasons into details, never raw
 * request bodies (the audit interceptor stores key names only).
 */

export const REDACTED = '[REDACTED]';
export const CIRCULAR = '[CIRCULAR]';
export const TRUNCATED = '[TRUNCATED]';

const MAX_DEPTH = 8;
const MAX_KEYS = 100;
const MAX_ITEMS = 100;
const MAX_STRING = 1024;
/** Serialised size limit of one `details` object. */
export const MAX_DETAILS_BYTES = 8 * 1024;

/** Key fragments that mark a value as secret, matched after normalisation. */
const SECRET_FRAGMENTS = [
  'password',
  'passwd',
  'passphrase',
  'secret',
  'token',
  'authorization',
  'cookie',
  'apikey',
  'privatekey',
  'presharedkey',
  'wgconfig',
  'clientconfig',
  'secretkey',
  'accesskey',
  'credential',
  'totp',
  'bearer',
  'jwt',
];

/** Short names that would cause false positives as fragments (`statusCode`). */
const SECRET_EXACT = new Set(['code', 'otp', 'pin', 'pwd', 'key', 'auth', 'signature', 'psk']);

/** Lower case, separators removed: `api_key`, `API-Key` and `apiKey` are equal. */
function normalise(key: string): string {
  return key.toLowerCase().replace(/[^a-z0-9]/g, '');
}

export function isSecretKey(key: string): boolean {
  const normalised = normalise(key);
  return SECRET_EXACT.has(normalised) || SECRET_FRAGMENTS.some((f) => normalised.includes(f));
}

function redactValue(value: unknown, depth: number, seen: WeakSet<object>): unknown {
  switch (typeof value) {
    case 'string':
      return value.length > MAX_STRING ? `${value.slice(0, MAX_STRING)}…` : value;
    case 'number':
      return Number.isFinite(value) ? value : String(value);
    case 'boolean':
      return value;
    case 'bigint':
      return value.toString();
    case 'undefined':
      return undefined;
    case 'object':
      break;
    default:
      // functions and symbols cannot be stored as JSON
      return undefined;
  }
  if (value === null) {
    return null;
  }
  if (value instanceof Date) {
    return Number.isNaN(value.getTime()) ? null : value.toISOString();
  }
  if (seen.has(value)) {
    return CIRCULAR;
  }
  if (depth >= MAX_DEPTH) {
    return TRUNCATED;
  }
  seen.add(value);
  try {
    if (Array.isArray(value)) {
      return value.slice(0, MAX_ITEMS).map((item) => redactValue(item, depth + 1, seen) ?? null);
    }
    if (value instanceof Error) {
      // Messages may embed request data; only the type is kept.
      return { name: value.name };
    }
    const result: Record<string, unknown> = {};
    for (const key of Object.keys(value).slice(0, MAX_KEYS)) {
      const entry = (value as Record<string, unknown>)[key];
      if (isSecretKey(key)) {
        result[key] = REDACTED;
        continue;
      }
      const redacted = redactValue(entry, depth + 1, seen);
      if (redacted !== undefined) {
        result[key] = redacted;
      }
    }
    return result;
  } finally {
    seen.delete(value);
  }
}

/**
 * Returns a deep copy of `value` in which the values of secret-like keys
 * (password, token, authorization, cookie, apiKey, totp, secret, privateKey,
 * credential, code ...) are replaced by `[REDACTED]`. Works on nested
 * objects and arrays, tolerates cycles, limits depth, width and string length,
 * and never mutates its input.
 */
export function redactSecrets(value: unknown): unknown {
  return redactValue(value, 0, new WeakSet());
}

/**
 * `redactSecrets` for a details object, additionally capped in serialised
 * size. Oversized details are replaced by their top-level key names.
 */
export function redactDetails(details: Record<string, unknown>): Record<string, unknown> {
  const redacted = redactValue(details, 0, new WeakSet()) as Record<string, unknown>;
  if (JSON.stringify(redacted).length <= MAX_DETAILS_BYTES) {
    return redacted;
  }
  return { truncated: true, keys: Object.keys(redacted).slice(0, MAX_KEYS) };
}
