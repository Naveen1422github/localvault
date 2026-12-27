import { promises as fs, existsSync } from 'node:fs';
import { join } from 'node:path';
import { randomBytes } from 'node:crypto';
import {
  newDataKey, seal, open, wrapKey, unwrapKey, newRecoveryCode, normalizeRecoveryCode,
  type Sealed, type WrappedSlot,
} from './crypto.js';
import { VaultError } from './errors.js';
import { emptyVault, type VaultData } from './model.js';
import type { VaultContext } from './paths.js';

export interface VaultFile {
  format: 'localvault';
  version: 1;
  slots: { keychain: true; recovery: WrappedSlot; passphrase?: WrappedSlot };
  data: Sealed;
}

const FILE_VERSION = 1; // vault.enc envelope
const DATA_VERSION = 1; // VaultData inside it

const LOCK_RETRY_MS = 50;
const LOCK_TIMEOUT_MS = 5000;
const LOCK_STALE_MS = 30_000;

export function vaultPath(ctx: VaultContext): string { return join(ctx.home, 'vault.enc'); }
const lockPath = (ctx: VaultContext) => join(ctx.home, 'vault.lock');
export function vaultExists(ctx: VaultContext): boolean { return existsSync(vaultPath(ctx)); }

/** True when the vault file carries a passphrase key slot (header only; nothing is decrypted). */
export async function hasPassphraseSlot(ctx: VaultContext): Promise<boolean> {
  if (!vaultExists(ctx)) return false;
  try {
    return Boolean(JSON.parse(await fs.readFile(vaultPath(ctx), 'utf8')).slots?.passphrase);
  } catch {
    return false;
  }
}

const sleep = (ms: number) => new Promise((r) => setTimeout(r, ms));

const badFile = () => new VaultError('bad_file', 'vault.enc is not a valid localvault file');

const isObject = (v: unknown): v is Record<string, unknown> => !!v && typeof v === 'object' && !Array.isArray(v);

/** Parse errors are replaced: a SyntaxError quotes its input, which may be decrypted data. */
function parseObject(text: string): Record<string, unknown> {
  let v: unknown;
  try { v = JSON.parse(text); } catch { throw badFile(); }
  if (!isObject(v)) throw badFile();
  return v;
}

function checkVersion(v: unknown, supported: number): void {
  if (typeof v !== 'number' || !Number.isInteger(v) || v < 1) throw badFile();
  if (v > supported) {
    throw new VaultError('newer_format', 'This vault was written by a newer localvault. Upgrade: npm i -g @naveenprajapati/localvault@latest');
  }
}

async function readFile(ctx: VaultContext): Promise<VaultFile> {
  const file = parseObject(await fs.readFile(vaultPath(ctx), 'utf8'));
  if (file.format !== 'localvault') throw badFile();
  checkVersion(file.version, FILE_VERSION); // before the shape: a newer format may differ
  if (!isObject(file.slots) || !isObject(file.slots.recovery) || !isObject(file.data)) throw badFile();
  return file as unknown as VaultFile;
}

async function writeFileAtomic(ctx: VaultContext, file: VaultFile): Promise<void> {
  const target = vaultPath(ctx);
  const tmp = target + '.tmp';
  await fs.rm(tmp, { force: true }); // mode only applies when the file is created
  const fh = await fs.open(tmp, 'w', 0o600);
  try {
    await fh.writeFile(JSON.stringify(file, null, 2));
    await fh.sync();
  } finally {
    await fh.close();
  }
  for (let i = 0; ; i++) {
    try {
      await fs.rename(tmp, target);
      return;
    } catch (e) {
      const code = (e as NodeJS.ErrnoException).code;
      if (i >= 9 || (code !== 'EPERM' && code !== 'EBUSY' && code !== 'EACCES')) throw e;
      await sleep(20);
    }
  }
}

async function removeIfOurs(path: string, token: string): Promise<void> {
  try {
    if ((await fs.readFile(path, 'utf8')) === token) await fs.rm(path, { force: true });
  } catch { /* already gone */ }
}

/**
 * Remove a stale lock. Only the holder of `vault.lock.reap` may do this, and the
 * staleness check happens under it, so two waiters can never remove a lock that
 * a third has just re-created.
 */
async function reapStale(path: string): Promise<void> {
  const guard = path + '.reap';
  try {
    const fh = await fs.open(guard, 'wx');
    await fh.close();
  } catch (e) {
    try {
      if (Date.now() - (await fs.stat(guard)).mtimeMs > LOCK_STALE_MS) await fs.rm(guard, { force: true });
    } catch { /* gone */ }
    return;
  }
  try {
    const st = await fs.stat(path);
    if (Date.now() - st.mtimeMs > LOCK_STALE_MS) await fs.rm(path, { force: true });
  } catch { /* lock vanished */ } finally {
    await fs.rm(guard, { force: true });
  }
}

async function acquireLock(ctx: VaultContext): Promise<() => Promise<void>> {
  await fs.mkdir(ctx.home, { recursive: true });
  const path = lockPath(ctx);
  const token = `${process.pid}:${randomBytes(8).toString('hex')}`;
  const deadline = Date.now() + LOCK_TIMEOUT_MS;
  for (;;) {
    try {
      const fh = await fs.open(path, 'wx');
      try { await fh.writeFile(token); } finally { await fh.close(); }
      return () => removeIfOurs(path, token);
    } catch (e) {
      const code = (e as NodeJS.ErrnoException).code;
      // EPERM/EACCES: Windows reports these while a lock file is mid-delete.
      if (code !== 'EEXIST' && code !== 'EPERM' && code !== 'EACCES') throw e;
    }
    await reapStale(path);
    if (Date.now() > deadline) throw new VaultError('locked', 'Vault is locked by another process');
    await sleep(LOCK_RETRY_MS);
  }
}

async function withLock<T>(ctx: VaultContext, fn: () => Promise<T>): Promise<T> {
  const release = await acquireLock(ctx);
  try { return await fn(); } finally { await release(); }
}

async function getDataKey(ctx: VaultContext, file: VaultFile): Promise<Buffer> {
  const k = await ctx.keystore.get();
  if (k) return k;
  if (ctx.passphrase && file.slots.passphrase) return unwrapKey(file.slots.passphrase, ctx.passphrase);
  throw new VaultError('no_key', 'Vault key not found in the OS keychain. Run: lv recover');
}

function decryptData(key: Buffer, file: VaultFile): VaultData {
  const data = parseObject(open(key, file.data).toString('utf8'));
  checkVersion(data.version, DATA_VERSION);
  return data as unknown as VaultData;
}

export async function initVault(ctx: VaultContext): Promise<{ recoveryCode: string }> {
  return withLock(ctx, async () => {
    if (vaultExists(ctx)) throw new VaultError('exists', 'Vault already exists');
    const key = newDataKey();
    const recoveryCode = newRecoveryCode();
    const slots: VaultFile['slots'] = {
      keychain: true,
      recovery: wrapKey(key, normalizeRecoveryCode(recoveryCode)),
    };
    if (ctx.passphrase) slots.passphrase = wrapKey(key, ctx.passphrase);
    const file: VaultFile = {
      format: 'localvault', version: 1, slots,
      data: seal(key, Buffer.from(JSON.stringify(emptyVault()))),
    };
    await ctx.keystore.set(key); // first: a failure here must leave no orphan vault
    await writeFileAtomic(ctx, file);
    return { recoveryCode };
  });
}

export async function withVault<T>(
  ctx: VaultContext,
  fn: (d: VaultData) => T | Promise<T>,
  opts: { write?: boolean } = {},
): Promise<T> {
  return withLock(ctx, async () => {
    if (!vaultExists(ctx)) throw new VaultError('not_found', 'No vault found. Run: lv init');
    const file = await readFile(ctx);
    const key = await getDataKey(ctx, file);
    const data = decryptData(key, file);
    const result = await fn(data);
    if (opts.write) {
      await writeFileAtomic(ctx, { ...file, data: seal(key, Buffer.from(JSON.stringify(data))) });
    }
    return result;
  });
}

export async function recoverVault(ctx: VaultContext, code: string): Promise<void> {
  await withLock(ctx, async () => {
    if (!vaultExists(ctx)) throw new VaultError('not_found', 'No vault found. Run: lv init');
    const file = await readFile(ctx);
    const key = unwrapKey(file.slots.recovery, normalizeRecoveryCode(code));
    decryptData(key, file); // verify the key really opens the data
    await ctx.keystore.set(key);
  });
}

export async function newRecoverySlot(ctx: VaultContext): Promise<string> {
  return withLock(ctx, async () => {
    if (!vaultExists(ctx)) throw new VaultError('not_found', 'No vault found. Run: lv init');
    const file = await readFile(ctx);
    const key = await getDataKey(ctx, file);
    decryptData(key, file);
    const code = newRecoveryCode();
    file.slots.recovery = wrapKey(key, normalizeRecoveryCode(code));
    await writeFileAtomic(ctx, file);
    return code;
  });
}
