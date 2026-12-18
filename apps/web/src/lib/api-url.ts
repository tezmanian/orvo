const DEFAULT_API_URL = 'http://127.0.0.1:4000';

/**
 * Base URL of the Orvo API for server-side use only (rewrite target, server
 * components). Deliberately not a NEXT_PUBLIC_ variable: the browser only ever
 * uses relative `/api` URLs.
 */
export function resolveApiUrl(env: Record<string, string | undefined> = process.env): string {
  const raw = env.ORVO_API_URL?.trim();
  if (raw === undefined || raw === '') {
    return DEFAULT_API_URL;
  }
  let url: URL | undefined;
  try {
    url = new URL(raw);
  } catch {
    url = undefined;
  }
  if (url === undefined || !['http:', 'https:'].includes(url.protocol)) {
    throw new Error('ORVO_API_URL must be an http(s) URL, e.g. http://127.0.0.1:4000');
  }
  return url.origin;
}
