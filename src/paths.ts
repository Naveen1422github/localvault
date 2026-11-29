import { homedir } from 'node:os';
import { join } from 'node:path';
import { keychainStore, memoryStore, type KeyStore } from './keystore.js';

export interface VaultContext { home: string; keystore: KeyStore; passphrase?: string }

export function dataDir(): string {
  const override = process.env.LOCALVAULT_HOME;
  if (override) return override;
  if (process.platform === 'win32') {
    return join(process.env.APPDATA ?? join(homedir(), 'AppData', 'Roaming'), 'localvault');
  }
  if (process.platform === 'darwin') {
    return join(homedir(), 'Library', 'Application Support', 'localvault');
  }
  return join(process.env.XDG_DATA_HOME || join(homedir(), '.local', 'share'), 'localvault');
}

export function defaultContext(): VaultContext {
  const home = dataDir();
  // Test hook: never honoured outside NODE_ENV=test.
  const testKey = process.env.NODE_ENV === 'test' ? process.env.LOCALVAULT_TEST_KEY : undefined;
  if (testKey) return { home, keystore: memoryStore(Buffer.from(testKey, 'base64')) };
  return { home, keystore: keychainStore('vault:' + home) };
}
