import { describe, expect, it } from 'vitest';
import { resolveApiUrl } from './api-url';

describe('resolveApiUrl', () => {
  it('defaults to the local API', () => {
    expect(resolveApiUrl({})).toBe('http://127.0.0.1:4000');
    expect(resolveApiUrl({ ORVO_API_URL: '  ' })).toBe('http://127.0.0.1:4000');
  });

  it('normalises a configured URL to its origin', () => {
    expect(resolveApiUrl({ ORVO_API_URL: 'http://api.internal:8080/' })).toBe(
      'http://api.internal:8080',
    );
  });

  it('rejects invalid values', () => {
    expect(() => resolveApiUrl({ ORVO_API_URL: 'nope' })).toThrow('ORVO_API_URL');
    expect(() => resolveApiUrl({ ORVO_API_URL: 'ftp://x' })).toThrow('ORVO_API_URL');
  });
});
