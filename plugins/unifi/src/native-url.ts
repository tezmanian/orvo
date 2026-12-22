/**
 * Link to the native UniFi UI. The link is built only from a configured base
 * URL plus fixed path segments; nothing from the manifest or from plugin
 * free text ends up in it. Never throws on user input.
 */

export type NativeUrlError =
  | 'invalid_base_url'
  | 'unsupported_scheme'
  | 'userinfo_not_allowed'
  | 'query_or_fragment_not_allowed'
  | 'invalid_path'
  | 'invalid_site'
  | 'invalid_mac';

export type NativeUrlResult = { ok: true; url: string } | { ok: false; error: NativeUrlError };

/** Same patterns as the broker and the executor. */
const SITE = /^[A-Za-z0-9][A-Za-z0-9_.-]{0,63}$/;
const MAC = /^[0-9A-Fa-f]{2}(:[0-9A-Fa-f]{2}){5}$/;

const fail = (error: NativeUrlError): NativeUrlResult => ({ ok: false, error });

/** True if the string contains a space, control or DEL character. */
function hasControl(s: string): boolean {
  for (const ch of s) {
    const c = ch.codePointAt(0) ?? 0;
    if (c <= 0x20 || c === 0x7f) return true;
  }
  return false;
}

/** A path segment must be non-empty, no traversal, no separators, no control characters. */
function badSegment(s: string): boolean {
  return s === '' || /^(\.|%2e){1,2}$/i.test(s) || /[/\\%?#]/.test(s) || hasControl(s);
}

/**
 * Appends `segments` (URL-encoded) to a validated base URL. Only http and
 * https are accepted; userinfo, query and fragment in the base URL, traversal
 * (`..`, `%2e%2e`, backslash) and empty or invalid input are rejected.
 */
export function buildNativeUrl(baseUrl: unknown, segments: readonly string[]): NativeUrlResult {
  if (typeof baseUrl !== 'string' || baseUrl.trim() === '' || baseUrl.length > 2048) {
    return fail('invalid_base_url');
  }
  if (segments.some(badSegment)) return fail('invalid_path');
  if (baseUrl.includes('\\') || hasControl(baseUrl)) {
    return fail('invalid_base_url');
  }
  let url: URL;
  try {
    url = new URL(baseUrl);
  } catch {
    return fail('invalid_base_url');
  }
  if (url.protocol !== 'http:' && url.protocol !== 'https:') return fail('unsupported_scheme');
  if (url.username !== '' || url.password !== '') return fail('userinfo_not_allowed');
  if (url.search !== '' || url.hash !== '' || baseUrl.includes('?') || baseUrl.includes('#')) {
    return fail('query_or_fragment_not_allowed');
  }
  if (url.hostname === '') return fail('invalid_base_url');
  // The WHATWG parser collapses `..`, so the raw path of the input is checked.
  const rest = baseUrl.slice(baseUrl.indexOf('//') + 2);
  const slash = rest.indexOf('/');
  const prefix = (slash < 0 ? '' : rest.slice(slash)).split('/').filter((p) => p !== '');
  if (prefix.some(badSegment)) return fail('invalid_path');
  const path = [...prefix, ...segments.map(encodeURIComponent)].join('/');
  return { ok: true, url: path === '' ? `${url.origin}/` : `${url.origin}/${path}` };
}

/** Link to the device page of the UniFi UI: `<base>/manage/site/<site>/devices/<mac>`. */
export function buildDeviceUrl(baseUrl: unknown, site: unknown, mac: unknown): NativeUrlResult {
  if (typeof site !== 'string' || !SITE.test(site) || site === '.' || site === '..') {
    return fail('invalid_site');
  }
  if (typeof mac !== 'string' || !MAC.test(mac)) return fail('invalid_mac');
  return buildNativeUrl(baseUrl, ['manage', 'site', site, 'devices', mac.toLowerCase()]);
}
