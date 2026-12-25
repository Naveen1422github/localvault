import { describe, it, expect, beforeEach, afterEach } from 'vitest';
import { mkdtempSync, rmSync, readFileSync, writeFileSync, existsSync, utimesSync, mkdirSync, statSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { memoryStore } from '../src/keystore.js';
import type { VaultContext } from '../src/paths.js';
import { initVault, withVault, recoverVault, newRecoverySlot, vaultPath } from '../src/store.js';
import { emptyVault } from '../src/model.js';
import { seal } from '../src/crypto.js';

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

  describe('format check', () => {
    type File = Record<string, any>;
    const json = (edit: (f: File) => void) => (f: File) => { edit(f); return JSON.stringify(f); };
    const inner = (plain: string) => async (f: File) =>
      JSON.stringify({ ...f, data: seal((await ctx.keystore.get())!, Buffer.from(plain)) });

    const cases: [string, 'newer_format' | 'bad_file', (f: File) => string | Promise<string>][] = [
      ['newer outer version', 'newer_format', json((f) => { f.version = 2; })],
      ['newer outer version with a new shape', 'newer_format', json((f) => { f.version = 2; delete f.slots; delete f.data; })],
      ['newer inner version', 'newer_format', inner('{"version":2,"projects":{}}')],
      ['non-integer version', 'bad_file', json((f) => { f.version = 1.5; })],
      ['missing inner version', 'bad_file', inner('{"projects":{}}')],
      ['inner garbage', 'bad_file', inner('SUPERSECRET123')],
      ['wrong format', 'bad_file', json((f) => { f.format = 'other'; })],
      ['missing recovery slot', 'bad_file', json((f) => { delete f.slots.recovery; })],
      ['missing data', 'bad_file', json((f) => { delete f.data; })],
      ['non-object', 'bad_file', () => 'null'],
      ['garbage JSON', 'bad_file', () => 'SUPERSECRET123'],
    ];

    it.each(cases)('%s is refused and left unchanged', async (_name, code, make) => {
      const { recoveryCode } = await initVault(ctx);
      const text = await make(JSON.parse(readFileSync(vaultPath(ctx), 'utf8')));
      writeFileSync(vaultPath(ctx), text);
      const keystore = memoryStore();
      const ops = [
        () => withVault(ctx, (d) => d),
        () => addProject(ctx, 'p'),
        () => recoverVault({ home, keystore }, recoveryCode),
        () => newRecoverySlot(ctx),
      ];
      for (const op of ops) {
        const err = await op().then(() => null, (e: unknown) => e);
        expect(err).toMatchObject({ code });
        expect((err as Error).message).not.toContain('SUPERSECRET');
        expect(readFileSync(vaultPath(ctx), 'utf8')).toBe(text);
      }
      expect(await keystore.get()).toBeNull();
    });

    it('filesystem errors pass through', async () => {
      mkdirSync(vaultPath(ctx));
      await expect(withVault(ctx, (d) => d)).rejects.toMatchObject({ code: 'EISDIR' });
    });
  });

  it.skipIf(process.platform === 'win32')('vault file is owner-only, even over a leftover tmp', async () => {
    writeFileSync(vaultPath(ctx) + '.tmp', '', { mode: 0o644 });
    await initVault(ctx);
    expect(statSync(vaultPath(ctx)).mode & 0o777).toBe(0o600);
    writeFileSync(vaultPath(ctx) + '.tmp', '', { mode: 0o644 });
    await addProject(ctx, 'p');
    expect(statSync(vaultPath(ctx)).mode & 0o777).toBe(0o600);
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
