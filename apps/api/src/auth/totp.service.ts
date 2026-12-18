import { Injectable } from '@nestjs/common';
import { SecretBox } from './secret-box.js';
import { generateTotpSecret, otpauthUri, verifyTotp } from './totp.js';

/** TOTP with secrets encrypted at rest (bound to the user id as AAD). */
@Injectable()
export class TotpService {
  constructor(private readonly box: SecretBox) {}

  /** A fresh secret: plain (shown once to the user) and encrypted (stored). */
  createSecret(
    userId: string,
    username: string,
  ): { secret: string; uri: string; encrypted: string } {
    const secret = generateTotpSecret();
    return {
      secret,
      uri: otpauthUri(secret, username),
      encrypted: this.box.encrypt(secret, userId),
    };
  }

  /**
   * Verifies a code against the stored secret. Returns the matched time step
   * (to be recorded for replay protection) or undefined.
   */
  check(
    userId: string,
    encryptedSecret: string,
    code: string,
    nowMs: number,
    lastStep: number | null,
  ): number | undefined {
    let secret: string;
    try {
      secret = this.box.decrypt(encryptedSecret, userId);
    } catch {
      return undefined;
    }
    return verifyTotp(secret, code, nowMs, lastStep);
  }
}
