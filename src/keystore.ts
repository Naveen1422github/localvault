import { Entry, type EntryOptions } from '@napi-rs/keyring';
import { VaultError } from './errors.js';

export interface KeyStore {
  get(): Promise<Buffer | null>;
  set(key: Buffer): Promise<void>;
}

// Pinned: on Linux the library otherwise falls back to kernel keyutils, which a reboot wipes.
export const ENTRY_OPTIONS: EntryOptions = { linux: { store: 'secret-service' } };

/** OS keychain store. Any backend failure on read is treated as "no key". */
export function keychainStore(account: string): KeyStore {
  const entry = () => new Entry('localvault', account, ENTRY_OPTIONS);
  return {
    async get() {
      try {
        const v = entry().getPassword();
        return v ? Buffer.from(v, 'base64') : null;
      } catch {
        return null;
      }
    },
    async set(key) {
      try {
        entry().setPassword(key.toString('base64'));
      } catch {
        // The library error is dropped so it can never carry the key.
        throw new VaultError('no_key',
          'The OS keychain is not available. On Linux a Secret Service such as GNOME Keyring or KWallet must be running.');
      }
    },
  };
}

export function memoryStore(initial?: Buffer): KeyStore {
  let key: Buffer | null = initial ? Buffer.from(initial) : null;
  return {
    async get() { return key ? Buffer.from(key) : null; },
    async set(k) { key = Buffer.from(k); },
  };
}
