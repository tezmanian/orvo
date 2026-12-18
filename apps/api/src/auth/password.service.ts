import { Injectable } from '@nestjs/common';
import { hash, verify } from '@node-rs/argon2';

/*
 * Argon2id with the OWASP minimum parameters (19 MiB, 2 iterations, 1 lane).
 * `@node-rs/argon2` hashes with Argon2id by default; the PHC string in the
 * result (`$argon2id$...`) is self-describing, so parameters can be raised
 * later without a migration.
 */
const OPTIONS = { memoryCost: 19_456, timeCost: 2, parallelism: 1 } as const;

@Injectable()
export class PasswordService {
  private dummyHash: Promise<string> | undefined;

  hash(password: string): Promise<string> {
    return hash(password, OPTIONS);
  }

  async verify(passwordHash: string, password: string): Promise<boolean> {
    try {
      return await verify(passwordHash, password);
    } catch {
      // Malformed stored hash: treat as mismatch, never leak details.
      return false;
    }
  }

  /**
   * Burns the same time as a real verification (unknown or disabled user) so
   * the response time does not reveal whether the account exists.
   */
  async verifyDummy(password: string): Promise<void> {
    this.dummyHash ??= this.hash('orvo-dummy-password-for-timing');
    await this.verify(await this.dummyHash, password);
  }
}
