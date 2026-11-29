import { describe, it, expect, beforeEach, afterEach } from 'vitest';
import { mkdtempSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { memoryStore } from '../src/keystore.js';
import { createEnv, createProject, listEntries, requestSecret, revealValue, setEntries } from '../src/ops.js';
import { humanRequest } from '../src/request.js';
import { initVault } from '../src/store.js';
import type { VaultContext } from '../src/paths.js';

let ctx: VaultContext;
let home: string;
const direct = <T>(f: () => Promise<T>) => f();
const entry = async (name: string) => (await listEntries(ctx, 'app', 'dev')).find((e) => e.name === name);

beforeEach(async () => {
  home = mkdtempSync(join(tmpdir(), 'lv-req-'));
  ctx = { home, keystore: memoryStore() };
  await initVault(ctx);
  await createProject(ctx, 'human', 'app');
  await createEnv(ctx, 'human', 'app', 'dev');
});
afterEach(() => rmSync(home, { recursive: true, force: true }));

describe('humanRequest', () => {
  it('a cancelled prompt leaves an existing hidden value untouched', async () => {
    await setEntries(ctx, 'human', 'app', 'dev', { TOKEN: 'original-value' }, 'hidden');
    await expect(humanRequest(ctx, 'app', 'dev', 'TOKEN', () => Promise.reject(new Error('Cancelled')), direct))
      .rejects.toThrow('Cancelled');
    expect(await revealValue(ctx, 'human', 'app', 'dev', 'TOKEN')).toBe('original-value');
    expect((await entry('TOKEN'))?.pending).toBe(false);
  });

  it('a cancelled prompt does not create an entry', async () => {
    await expect(humanRequest(ctx, 'app', 'dev', 'NEW_ONE', () => Promise.reject(new Error('Cancelled')), direct))
      .rejects.toThrow();
    expect(await entry('NEW_ONE')).toBeUndefined();
  });

  it('fills a pending entry and keeps the agent note', async () => {
    await requestSecret(ctx, 'agent', 'app', 'dev', 'TOKEN', 'for stripe');
    await humanRequest(ctx, 'app', 'dev', 'TOKEN', async () => 'newvalue123', direct);
    const e = await entry('TOKEN');
    expect(e).toMatchObject({ pending: false, visibility: 'hidden', note: 'for stripe' });
    expect(await revealValue(ctx, 'human', 'app', 'dev', 'TOKEN')).toBe('newvalue123');
  });

  it('rotates an existing hidden value', async () => {
    await setEntries(ctx, 'human', 'app', 'dev', { TOKEN: 'old-value-1' }, 'hidden');
    await humanRequest(ctx, 'app', 'dev', 'TOKEN', async () => 'new-value-2', direct);
    expect(await revealValue(ctx, 'human', 'app', 'dev', 'TOKEN')).toBe('new-value-2');
  });

  it('creates a new hidden entry', async () => {
    await humanRequest(ctx, 'app', 'dev', 'FRESH', async () => 'fresh-value', direct);
    expect(await entry('FRESH')).toMatchObject({ visibility: 'hidden', pending: false });
  });
});
