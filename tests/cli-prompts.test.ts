import { describe, it, expect, beforeEach, afterEach, vi } from 'vitest';
import { mkdtempSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { buildProgram } from '../src/cli.js';
import { memoryStore } from '../src/keystore.js';
import { createEnv, createProject, listEntries, listEnvs, setEntries } from '../src/ops.js';
import { hasPassphraseSlot, initVault } from '../src/store.js';
import type { VaultContext } from '../src/paths.js';

let home: string;
let ctx: VaultContext;

beforeEach(async () => {
  home = mkdtempSync(join(tmpdir(), 'lv-prompts-'));
  ctx = { home, keystore: memoryStore() };
  await initVault(ctx);
  await createProject(ctx, 'human', 'app');
  await createEnv(ctx, 'human', 'app', 'dev');
  await setEntries(ctx, 'human', 'app', 'dev', { TOKEN_ONE: 'value-one-123' }, 'visible');
  vi.spyOn(process.stdout, 'write').mockImplementation(() => true);
});
afterEach(() => {
  vi.restoreAllMocks();
  rmSync(home, { recursive: true, force: true });
});

const run = (deps: Parameters<typeof buildProgram>[0], ...args: string[]) =>
  buildProgram(deps).parseAsync(['node', 'lv', ...args]);

describe('lv rm / env rm confirmation', () => {
  const base = () => ({ context: () => ctx, actor: () => 'human' as const });

  it('aborts rm unless the answer is yes', async () => {
    const confirm = vi.fn(async () => false);
    await run({ ...base(), confirm }, 'rm', 'TOKEN_ONE', '-p', 'app', '-e', 'dev');
    expect(confirm).toHaveBeenCalledWith('Delete TOKEN_ONE from app/dev? [y/N] ');
    expect((await listEntries(ctx, 'app', 'dev')).map((r) => r.name)).toContain('TOKEN_ONE');
  });

  it('deletes rm when confirmed', async () => {
    await run({ ...base(), confirm: async () => true }, 'rm', 'TOKEN_ONE', '-p', 'app', '-e', 'dev');
    expect((await listEntries(ctx, 'app', 'dev')).map((r) => r.name)).not.toContain('TOKEN_ONE');
  });

  it('--yes skips the prompt', async () => {
    const confirm = vi.fn(async () => false);
    await run({ ...base(), confirm }, 'rm', 'TOKEN_ONE', '-p', 'app', '-e', 'dev', '--yes');
    expect(confirm).not.toHaveBeenCalled();
    expect((await listEntries(ctx, 'app', 'dev')).map((r) => r.name)).not.toContain('TOKEN_ONE');
  });

  it('env rm asks and aborts on no', async () => {
    const confirm = vi.fn(async () => false);
    await run({ ...base(), confirm }, 'env', 'rm', 'dev', '-p', 'app');
    expect(confirm).toHaveBeenCalledWith('Delete environment dev from app? [y/N] ');
    expect((await listEnvs(ctx, 'app')).map((e) => e.name)).toContain('dev');
  });

  it('env rm --yes deletes without asking', async () => {
    const confirm = vi.fn(async () => false);
    await run({ ...base(), confirm }, 'env', 'rm', 'dev', '-p', 'app', '--yes');
    expect(confirm).not.toHaveBeenCalled();
    expect((await listEnvs(ctx, 'app')).map((e) => e.name)).not.toContain('dev');
  });
});

describe('passphrase prompt on no_key', () => {
  it('hasPassphraseSlot reflects the vault header', async () => {
    expect(await hasPassphraseSlot(ctx)).toBe(false);
    const home2 = mkdtempSync(join(tmpdir(), 'lv-prompts2-'));
    try {
      const ctx2: VaultContext = { home: home2, keystore: memoryStore(), passphrase: 'pp-for-test' };
      await initVault(ctx2);
      expect(await hasPassphraseSlot(ctx2)).toBe(true);
    } finally {
      rmSync(home2, { recursive: true, force: true });
    }
  });

  it('does not prompt when the vault has no passphrase slot', async () => {
    const lost: VaultContext = { home, keystore: memoryStore() }; // keychain entry gone
    const promptHidden = vi.fn(async () => 'x');
    const exit = vi.spyOn(process, 'exit').mockImplementation((() => { throw new Error('exit'); }) as never);
    vi.spyOn(process.stderr, 'write').mockImplementation(() => true);
    await expect(run({ context: () => lost, actor: () => 'human', promptHidden }, 'projects')).rejects.toThrow('exit');
    expect(promptHidden).not.toHaveBeenCalled();
    expect(exit).toHaveBeenCalled();
  });

  it('prompts when the vault has a passphrase slot', async () => {
    const home2 = mkdtempSync(join(tmpdir(), 'lv-prompts3-'));
    try {
      await initVault({ home: home2, keystore: memoryStore(), passphrase: 'pp-for-test' });
      const lost: VaultContext = { home: home2, keystore: memoryStore() };
      const promptHidden = vi.fn(async () => 'pp-for-test');
      await run({ context: () => lost, actor: () => 'human', promptHidden }, 'projects');
      expect(promptHidden).toHaveBeenCalledTimes(1);
    } finally {
      rmSync(home2, { recursive: true, force: true });
    }
  });
});
