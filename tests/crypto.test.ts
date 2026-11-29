import { describe, it, expect } from 'vitest';
import {
  newDataKey, seal, open, wrapKey, unwrapKey, newRecoveryCode, normalizeRecoveryCode,
} from '../src/crypto.js';

const code = (fn: () => unknown) => {
  try { fn(); } catch (e: any) { return e.code; }
  return undefined;
};

describe('crypto', () => {
  it('newDataKey is 32 bytes', () => {
    expect(newDataKey()).toHaveLength(32);
  });

  it('seal/open roundtrip', () => {
    const k = newDataKey();
    expect(open(k, seal(k, Buffer.from('hello'))).toString()).toBe('hello');
  });

  it('two seals of same plaintext differ in iv and ct', () => {
    const k = newDataKey();
    const a = seal(k, Buffer.from('same'));
    const b = seal(k, Buffer.from('same'));
    expect(a.iv).not.toBe(b.iv);
    expect(a.ct).not.toBe(b.ct);
    expect(Buffer.from(a.iv, 'base64')).toHaveLength(12);
  });

  it('open with wrong key -> no_key', () => {
    const s = seal(newDataKey(), Buffer.from('x'));
    expect(code(() => open(newDataKey(), s))).toBe('no_key');
  });

  it('tampered ct -> no_key', () => {
    const k = newDataKey();
    const s = seal(k, Buffer.from('secret value'));
    const ct = Buffer.from(s.ct, 'base64');
    ct[0] ^= 1;
    expect(code(() => open(k, { ...s, ct: ct.toString('base64') }))).toBe('no_key');
  });

  it('truncated tag -> no_key', () => {
    const k = newDataKey();
    const s = seal(k, Buffer.from('secret value'));
    const tag = Buffer.from(s.tag, 'base64').subarray(0, 4).toString('base64');
    expect(code(() => open(k, { ...s, tag }))).toBe('no_key');
  });

  it('tampered tag -> no_key', () => {
    const k = newDataKey();
    const s = seal(k, Buffer.from('secret value'));
    const tag = Buffer.from(s.tag, 'base64');
    tag[0] ^= 1;
    expect(code(() => open(k, { ...s, tag: tag.toString('base64') }))).toBe('no_key');
  });

  it('wrap/unwrap roundtrip', () => {
    const dk = newDataKey();
    const slot = wrapKey(dk, 'passphrase');
    expect(unwrapKey(slot, 'passphrase').equals(dk)).toBe(true);
  });

  it('unwrap with wrong secret -> bad_code', () => {
    const slot = wrapKey(newDataKey(), 'right');
    expect(code(() => unwrapKey(slot, 'wrong'))).toBe('bad_code');
  });

  it('recovery code format', () => {
    const c = newRecoveryCode();
    expect(c).toMatch(/^[A-Z2-7]{4}(-[A-Z2-7]{4})+$/);
    expect(c.replace(/-/g, '')).toHaveLength(32);
  });

  it('normalized recovery code unwraps', () => {
    const c = newRecoveryCode();
    const dk = newDataKey();
    const slot = wrapKey(dk, normalizeRecoveryCode(c));
    const typed = c.toLowerCase().replace(/-/g, ' ');
    expect(unwrapKey(slot, normalizeRecoveryCode(typed)).equals(dk)).toBe(true);
  });
});
