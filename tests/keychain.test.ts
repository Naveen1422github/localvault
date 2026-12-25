import { describe, it, expect, afterEach } from 'vitest';
import { randomBytes } from 'node:crypto';
import { Entry } from '@napi-rs/keyring';
import { ENTRY_OPTIONS, keychainStore } from '../src/keystore.js';

// Touches the real OS keychain, so it is opt-in.
describe.skipIf(process.env.LOCALVAULT_KEYCHAIN_TEST !== '1')('OS keychain', () => {
  const account = 'test:' + randomBytes(8).toString('hex');
  afterEach(() => { new Entry('localvault', account, ENTRY_OPTIONS).deleteCredential(); });

  it('round trips a key', async () => {
    expect(await keychainStore(account).get()).toBeNull();
    const key = randomBytes(32);
    await keychainStore(account).set(key);
    expect((await keychainStore(account).get())?.equals(key)).toBe(true);
  });
});
