import { Entry } from '@napi-rs/keyring';

export interface KeyStore {
  get(): Promise<Buffer | null>;
  set(key: Buffer): Promise<void>;
}

/** OS keychain store. Any backend failure on read is treated as "no key". */
export function keychainStore(account: string): KeyStore {
  const entry = () => new Entry('localvault', account);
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
      entry().setPassword(key.toString('base64'));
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
