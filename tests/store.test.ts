import { describe, it, expect, beforeEach, afterEach } from 'vitest';
import { mkdtempSync, rmSync, readFileSync, writeFileSync, existsSync, utimesSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { memoryStore } from '../src/keystore.js';
import type { VaultContext } from '../src/paths.js';
import { initVault, withVault, recoverVault, newRecoverySlot, vaultPath } from '../src/store.js';
import { emptyVault } from '../src/model.js';

let home: string;
let ctx: VaultContext;
beforeEach(() => {
  home = mkdtempSync(join(tmpdir(), 'lv-'));
  ctx = { home, keystore: memoryStore() };
});
afterEach(() => rmSync(home, { recursive: true, force: true }));

const addProject = (c: VaultContext, name: string) =>
  withVault(c, (d) => { d.projects[name] = { envs: {} }; }, { write: true });

describe('store', () => {
  it('init then read returns emptyVault()', async () => {
    await initVault(ctx);
    expect(await withVault(ctx, (d) => d)).toEqual(emptyVault());
  });

  it('init refuses existing vault', async () => {
    await initVault(ctx);
    const before = readFileSync(vaultPath(ctx));
    await expect(initVault(ctx)).rejects.toMatchObject({ code: 'exists' });
    expect(readFileSync(vaultPath(ctx)).equals(before)).toBe(true);
  });

  it('write persists', async () => {
    await initVault(ctx);
    await addProject(ctx, 'p');
    expect(await withVault(ctx, (d) => Object.keys(d.projects))).toEqual(['p']);
  });

  it('open without key throws no_key mentioning recover', async () => {
    await initVault(ctx);
    const bare = { home, keystore: memoryStore() };
    await expect(withVault(bare, (d) => d)).rejects.toMatchObject({
      code: 'no_key',
      message: expect.stringContaining('lv recover'),
    });
  });

  it('recover restores key; wrong code is bad_code', async () => {
    const { recoveryCode } = await initVault(ctx);
    const b = { home, keystore: memoryStore() };
    await expect(recoverVault(b, 'AAAA-BBBB')).rejects.toMatchObject({ code: 'bad_code' });
    await recoverVault(b, recoveryCode.toLowerCase().replace(/-/g, ' '));
    expect(await withVault(b, (d) => d)).toEqual(emptyVault());
  });

  it('new recovery slot invalidates the old code', async () => {
    const { recoveryCode } = await initVault(ctx);
    const fresh = await newRecoverySlot(ctx);
    const b = { home, keystore: memoryStore() };
    await expect(recoverVault(b, recoveryCode)).rejects.toMatchObject({ code: 'bad_code' });
    await recoverVault(b, fresh);
    expect(await withVault(b, (d) => d)).toEqual(emptyVault());
  });

  it('passphrase fallback', async () => {
    await initVault({ ...ctx, passphrase: 'correct horse' });
    const b = { home, keystore: memoryStore(), passphrase: 'correct horse' };
    expect(await withVault(b, (d) => d)).toEqual(emptyVault());
  });

  it('concurrent writes both survive', async () => {
    await initVault(ctx);
    await Promise.all([addProject(ctx, 'a'), addProject(ctx, 'b')]);
    expect((await withVault(ctx, (d) => Object.keys(d.projects))).sort()).toEqual(['a', 'b']);
  });

  it('vault.enc contains no plaintext', async () => {
    await initVault(ctx);
    await withVault(ctx, (d) => {
      d.projects.p = {
        envs: { dev: { entries: { K: { value: 'SUPERSECRET123', visibility: 'hidden', pending: false, updatedAt: 'x' } } } },
      };
    }, { write: true });
    expect(readFileSync(vaultPath(ctx), 'utf8')).not.toContain('SUPERSECRET123');
  });

  it('init with failing keystore leaves no vault file', async () => {
    const bad = { home, keystore: { get: async () => null, set: async () => { throw new Error('no keychain'); } } };
    await expect(initVault(bad)).rejects.toThrow('no keychain');
    expect(existsSync(vaultPath(bad))).toBe(false);
  });

  describe('locking', () => {
    const lock = () => join(home, 'vault.lock');

    it('releases the lock when fn throws', async () => {
      await initVault(ctx);
      await expect(withVault(ctx, () => { throw new Error('boom'); })).rejects.toThrow('boom');
      expect(existsSync(lock())).toBe(false);
      expect(await withVault(ctx, (d) => d)).toEqual(emptyVault());
    });

    it('fresh foreign lock yields locked', async () => {
      await initVault(ctx);
      writeFileSync(lock(), 'other:token');
      await expect(withVault(ctx, (d) => d)).rejects.toMatchObject({ code: 'locked' });
      expect(readFileSync(lock(), 'utf8')).toBe('other:token');
    }, 10_000);

    it('stale lock is reclaimed', async () => {
      await initVault(ctx);
      writeFileSync(lock(), 'dead:token');
      const old = new Date(Date.now() - 60_000);
      utimesSync(lock(), old, old);
      expect(await withVault(ctx, (d) => d)).toEqual(emptyVault());
      expect(existsSync(lock())).toBe(false);
    });

    it('release does not delete a lock with a foreign token', async () => {
      await initVault(ctx);
      await withVault(ctx, () => { writeFileSync(lock(), 'successor:token'); });
      expect(readFileSync(lock(), 'utf8')).toBe('successor:token');
    });
  });
});
