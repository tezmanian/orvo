import { createCipheriv, createDecipheriv, hkdfSync, randomBytes } from 'node:crypto';
import { closeSync, existsSync, openSync, readFileSync, writeSync } from 'node:fs';

/*
 * Encryption of secrets at rest (TOTP secrets) with AES-256-GCM. The 256-bit
 * key lives in a file (mode 0600) in the data directory and is created on first
 * start. This protects against theft of the database file alone, not against
 * full access to the data directory (ADR 0010).
 */
const KEY_BYTES = 32;
const VERSION = 'v1';

/** Reads the key file, creating it with mode 0600 on first start. */
export function loadOrCreateKey(path: string): Buffer {
  if (!existsSync(path)) {
    try {
      const fd = openSync(path, 'wx', 0o600);
      try {
        writeSync(fd, randomBytes(KEY_BYTES));
      } finally {
        closeSync(fd);
      }
    } catch (error) {
      // Lost a creation race with another process: fall through and read.
      if ((error as NodeJS.ErrnoException).code !== 'EEXIST') {
        throw error;
      }
    }
  }
  const key = readFileSync(path);
  if (key.length !== KEY_BYTES) {
    throw new Error(`Secret key file ${path} is invalid (expected ${KEY_BYTES} bytes)`);
  }
  return key;
}

export class SecretBox {
  constructor(private readonly key: Buffer) {
    if (key.length !== KEY_BYTES) {
      throw new Error('SecretBox key must be 32 bytes');
    }
  }

  /** `aad` binds the ciphertext to a context (e.g. the user id). */
  encrypt(plaintext: string, aad: string): string {
    const iv = randomBytes(12);
    const cipher = createCipheriv('aes-256-gcm', this.key, iv);
    cipher.setAAD(Buffer.from(aad));
    const data = Buffer.concat([cipher.update(plaintext, 'utf8'), cipher.final()]);
    const blob = Buffer.concat([iv, cipher.getAuthTag(), data]);
    return `${VERSION}.${blob.toString('base64url')}`;
  }

  /** Throws if the blob is malformed, tampered with, or bound to another `aad`. */
  decrypt(encoded: string, aad: string): string {
    const [version, payload] = encoded.split('.');
    if (version !== VERSION || payload === undefined) {
      throw new Error('unsupported secret format');
    }
    const blob = Buffer.from(payload, 'base64url');
    if (blob.length < 12 + 16) {
      throw new Error('secret is too short');
    }
    const decipher = createDecipheriv('aes-256-gcm', this.key, blob.subarray(0, 12));
    decipher.setAAD(Buffer.from(aad));
    decipher.setAuthTag(blob.subarray(12, 28));
    return Buffer.concat([decipher.update(blob.subarray(28)), decipher.final()]).toString('utf8');
  }

  /** Derives an independent sub-key for another purpose (e.g. CSRF tokens). */
  deriveKey(purpose: string): Buffer {
    return Buffer.from(hkdfSync('sha256', this.key, Buffer.alloc(0), `orvo:${purpose}`, 32));
  }
}
