import { createCipheriv, createDecipheriv, randomBytes, scryptSync } from 'node:crypto';
import { VaultError } from './errors.js';

export interface Sealed { iv: string; tag: string; ct: string }
export interface WrappedSlot { salt: string; sealed: Sealed }

const SCRYPT = { N: 2 ** 15, r: 8, p: 1, maxmem: 64 * 1024 * 1024 };
const B32 = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567';

export function newDataKey(): Buffer {
  return randomBytes(32);
}

export function seal(key: Buffer, plaintext: Buffer): Sealed {
  const iv = randomBytes(12);
  const c = createCipheriv('aes-256-gcm', key, iv, { authTagLength: 16 });
  const ct = Buffer.concat([c.update(plaintext), c.final()]);
  return {
    iv: iv.toString('base64'),
    tag: c.getAuthTag().toString('base64'),
    ct: ct.toString('base64'),
  };
}

export function open(key: Buffer, s: Sealed): Buffer {
  try {
    const d = createDecipheriv('aes-256-gcm', key, Buffer.from(s.iv, 'base64'), { authTagLength: 16 });
    d.setAuthTag(Buffer.from(s.tag, 'base64'));
    return Buffer.concat([d.update(Buffer.from(s.ct, 'base64')), d.final()]);
  } catch {
    throw new VaultError('no_key', 'Could not decrypt: wrong key or corrupted data');
  }
}

function derive(secret: string, salt: Buffer): Buffer {
  return scryptSync(secret, salt, 32, SCRYPT);
}

export function wrapKey(dataKey: Buffer, secret: string): WrappedSlot {
  const salt = randomBytes(16);
  return { salt: salt.toString('base64'), sealed: seal(derive(secret, salt), dataKey) };
}

export function unwrapKey(slot: WrappedSlot, secret: string): Buffer {
  try {
    return open(derive(secret, Buffer.from(slot.salt, 'base64')), slot.sealed);
  } catch (e) {
    if (e instanceof VaultError && e.code === 'no_key') {
      throw new VaultError('bad_code', 'Wrong passphrase or recovery code');
    }
    throw e;
  }
}

function base32(buf: Buffer): string {
  let bits = 0, value = 0, out = '';
  for (const byte of buf) {
    value = (value << 8) | byte;
    bits += 8;
    while (bits >= 5) {
      out += B32[(value >>> (bits - 5)) & 31];
      bits -= 5;
    }
  }
  if (bits > 0) out += B32[(value << (5 - bits)) & 31];
  return out;
}

// 20 random bytes -> 32 base32 chars -> 8 groups of 4 (16 bytes would give 26
// chars, which cannot split into whole groups of 4).
export function newRecoveryCode(): string {
  return base32(randomBytes(20)).match(/.{4}/g)!.join('-');
}

export function normalizeRecoveryCode(input: string): string {
  return input.toUpperCase().replace(/[\s-]/g, '');
}
