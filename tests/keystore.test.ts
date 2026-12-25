import { describe, it, expect, vi } from 'vitest';
import { keychainStore } from '../src/keystore.js';

// Stands in for a Linux box with no Secret Service: the pinned store makes the constructor throw.
vi.mock('@napi-rs/keyring', () => ({
  Entry: class { constructor() { throw new Error('raw backend error'); } },
}));

describe('keychain unavailable', () => {
  it('get is null', async () => {
    expect(await keychainStore('test:x').get()).toBeNull();
  });

  it('set explains, without the key or the library error', async () => {
    const key = Buffer.alloc(32, 7);
    const err = await keychainStore('test:x').set(key).then(() => null, (e: unknown) => e as Error);
    expect(err).toMatchObject({ code: 'no_key', message: expect.stringContaining('Secret Service') });
    expect(err!.message).not.toContain('raw backend error');
    expect(err!.message).not.toContain(key.toString('base64'));
  });
});
