import { describe, expect, it } from 'vitest';
import { PasswordService } from './password.service.js';

describe('PasswordService', () => {
  const service = new PasswordService();

  it('hashes with Argon2id and verifies', async () => {
    const hash = await service.hash('correct horse battery staple');
    expect(hash).toMatch(/^\$argon2id\$v=19\$m=19456,t=2,p=1\$/);
    expect(hash).not.toContain('correct horse');
    expect(await service.verify(hash, 'correct horse battery staple')).toBe(true);
    expect(await service.verify(hash, 'wrong password 123')).toBe(false);
  });

  it('uses a random salt per hash', async () => {
    expect(await service.hash('same-password-1')).not.toBe(await service.hash('same-password-1'));
  });

  it('treats a malformed stored hash as a mismatch', async () => {
    expect(await service.verify('not-a-hash', 'x')).toBe(false);
  });

  it('can burn verification time for unknown users', async () => {
    await expect(service.verifyDummy('anything')).resolves.toBeUndefined();
  });
});
