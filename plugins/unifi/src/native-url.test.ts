import { describe, expect, it } from 'vitest';
import { buildDeviceUrl, buildNativeUrl } from './native-url.js';

describe('buildNativeUrl', () => {
  it.each([
    ['https://192.168.1.1', 'https://192.168.1.1/manage'],
    ['http://unifi.lan:8443', 'http://unifi.lan:8443/manage'],
    ['https://host.lan/unifi/', 'https://host.lan/unifi/manage'],
  ])('accepts %s', (base, expected) => {
    expect(buildNativeUrl(base, ['manage'])).toEqual({ ok: true, url: expected });
  });

  it.each([
    ['javascript:alert(1)', 'unsupported_scheme'],
    ['data:text/html,x', 'unsupported_scheme'],
    ['file:///etc/passwd', 'unsupported_scheme'],
    ['ftp://host', 'unsupported_scheme'],
    ['https://user:pw@host', 'userinfo_not_allowed'],
    ['https://user@host', 'userinfo_not_allowed'],
    ['https://host?x=1', 'query_or_fragment_not_allowed'],
    ['https://host/#frag', 'query_or_fragment_not_allowed'],
    ['https://host/?', 'query_or_fragment_not_allowed'],
    ['', 'invalid_base_url'],
    ['   ', 'invalid_base_url'],
    ['not a url', 'invalid_base_url'],
    ['https://host\\evil', 'invalid_base_url'],
    ['https://host/a/../b', 'invalid_path'],
    ['https://host/%2e%2e/x', 'invalid_path'],
    ['https://host/a/%2E%2E', 'invalid_path'],
  ])('rejects %j', (base, error) => {
    expect(buildNativeUrl(base, ['manage'])).toEqual({ ok: false, error });
  });

  it('rejects non-string input and traversal segments', () => {
    expect(buildNativeUrl(undefined, [])).toMatchObject({ ok: false });
    expect(buildNativeUrl('https://host', ['..'])).toMatchObject({ ok: false });
    expect(buildNativeUrl('https://host', ['%2e%2e'])).toMatchObject({ ok: false });
    expect(buildNativeUrl('https://host', ['a\\b'])).toMatchObject({ ok: false });
    expect(buildNativeUrl('https://host', ['a/b'])).toMatchObject({ ok: false });
  });
});

describe('buildDeviceUrl', () => {
  it('builds the link with a lower-cased, encoded MAC', () => {
    expect(buildDeviceUrl('https://192.168.1.1', 'default', 'AA:BB:CC:DD:EE:FF')).toEqual({
      ok: true,
      url: 'https://192.168.1.1/manage/site/default/devices/aa%3Abb%3Acc%3Add%3Aee%3Aff',
    });
  });

  it.each(['..', '.', 'a/b', 'a b', '%2e%2e', 'a\\b', '', 'x?y'])('rejects site %j', (site) => {
    expect(buildDeviceUrl('https://host', site, 'aa:bb:cc:dd:ee:ff')).toEqual({
      ok: false,
      error: 'invalid_site',
    });
  });

  it.each(['aa:bb', '../..', 'aa:bb:cc:dd:ee:f%', 'aa-bb-cc-dd-ee-ff'])('rejects MAC %j', (mac) => {
    expect(buildDeviceUrl('https://host', 'default', mac)).toEqual({
      ok: false,
      error: 'invalid_mac',
    });
  });

  it('rejects an invalid base URL', () => {
    expect(buildDeviceUrl('javascript:x', 'default', 'aa:bb:cc:dd:ee:ff')).toMatchObject({
      ok: false,
      error: 'unsupported_scheme',
    });
  });
});
