import { mkdtempSync, rmSync, statSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { randomBytes } from 'node:crypto';
import { afterEach, describe, expect, it } from 'vitest';
import { SecretBox, loadOrCreateKey } from './secret-box.js';

const dirs: string[] = [];
afterEach(() => {
  while (dirs.length > 0) rmSync(dirs.pop()!, { recursive: true, force: true });
});
const tmp = () => {
  const dir = mkdtempSync(join(tmpdir(), 'orvo-key-'));
  dirs.push(dir);
  return dir;
};

describe('SecretBox', () => {
  const box = new SecretBox(randomBytes(32));

  it('round-trips and does not contain the plaintext', () => {
    const blob = box.encrypt('JBSWY3DPEHPK3PXP', 'user-1');
    expect(blob).not.toContain('JBSWY3DPEHPK3PXP');
    expect(box.decrypt(blob, 'user-1')).toBe('JBSWY3DPEHPK3PXP');
    expect(box.encrypt('JBSWY3DPEHPK3PXP', 'user-1')).not.toBe(blob);
  });

  it('rejects a different context, a different key and tampering', () => {
    const blob = box.encrypt('secret', 'user-1');
    expect(() => box.decrypt(blob, 'user-2')).toThrow();
    expect(() => new SecretBox(randomBytes(32)).decrypt(blob, 'user-1')).toThrow();
    expect(() => box.decrypt(blob.slice(0, -2) + 'AA', 'user-1')).toThrow();
    expect(() => box.decrypt('garbage', 'user-1')).toThrow();
  });

  it('derives independent sub-keys', () => {
    expect(box.deriveKey('csrf').equals(box.deriveKey('csrf'))).toBe(true);
    expect(box.deriveKey('csrf').equals(box.deriveKey('other'))).toBe(false);
  });
});

describe('loadOrCreateKey', () => {
  it('creates a 0600 key once and reuses it', () => {
    const path = join(tmp(), 'secret.key');
    const first = loadOrCreateKey(path);
    expect(first).toHaveLength(32);
    if (process.platform !== 'win32') {
      expect(statSync(path).mode & 0o777).toBe(0o600);
    }
    expect(loadOrCreateKey(path).equals(first)).toBe(true);
  });

  it('rejects a key file of the wrong size', () => {
    const path = join(tmp(), 'secret.key');
    writeFileSync(path, 'short');
    expect(() => loadOrCreateKey(path)).toThrow(/invalid/);
  });
});
