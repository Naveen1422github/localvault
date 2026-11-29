import { describe, it, expect, beforeEach, afterEach } from 'vitest';
import { mkdtempSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { memoryStore } from '../src/keystore.js';
import type { VaultContext } from '../src/paths.js';
import { initVault, withVault } from '../src/store.js';
import * as ops from '../src/ops.js';

let home: string;
let ctx: VaultContext;
beforeEach(async () => {
  home = mkdtempSync(join(tmpdir(), 'lv-ops-'));
  ctx = { home, keystore: memoryStore() };
  await initVault(ctx);
  await ops.createProject(ctx, 'human', 'p');
  await ops.createEnv(ctx, 'human', 'p', 'base');
  await ops.createEnv(ctx, 'human', 'p', 'dev', 'base');
});
afterEach(() => rmSync(home, { recursive: true, force: true }));

const code = (p: Promise<unknown>) => p.then(() => 'ok', (e) => e.code);
const entry = (env: string, name: string) =>
  withVault(ctx, (d) => d.projects.p.envs[env].entries[name]);

describe('structure', () => {
  it('lists projects and envs', async () => {
    expect(await ops.listProjects(ctx)).toEqual(['p']);
    expect(await ops.listEnvs(ctx, 'p')).toEqual([{ name: 'base' }, { name: 'dev', extends: 'base' }]);
  });
  it('agent creates project and env (allowed), with extends on new env', async () => {
    await ops.createProject(ctx, 'agent', 'q');
    await ops.createEnv(ctx, 'agent', 'q', 'a');
    await ops.createEnv(ctx, 'agent', 'q', 'b', 'a');
    expect(await ops.listEnvs(ctx, 'q')).toEqual([{ name: 'a' }, { name: 'b', extends: 'a' }]);
  });
  it('create on existing name -> exists; unknown parent -> not_found', async () => {
    expect(await code(ops.createProject(ctx, 'human', 'p'))).toBe('exists');
    expect(await code(ops.createEnv(ctx, 'human', 'p', 'dev'))).toBe('exists');
    expect(await code(ops.createEnv(ctx, 'agent', 'p', 'dev'))).toBe('exists');
    expect(await code(ops.createEnv(ctx, 'human', 'p', 'x', 'nope'))).toBe('not_found');
  });
  it('agent createEnv with extends on an existing env -> forbidden; human ok path is setExtends', async () => {
    expect(await code(ops.createEnv(ctx, 'agent', 'p', 'dev', 'base'))).toBe('forbidden');
  });
  it('invalid names -> invalid_name', async () => {
    expect(await code(ops.setEntries(ctx, 'human', 'p', 'base', { 'bad-name': 'x' }))).toBe('invalid_name');
    expect(await code(ops.requestSecret(ctx, 'agent', 'p', 'base', 'lower'))).toBe('invalid_name');
    expect(await code(ops.createProject(ctx, 'human', '__proto__'))).toBe('invalid_name');
  });
});

describe('setEntries', () => {
  it('agent: new name -> visible, stamped', async () => {
    await ops.setEntries(ctx, 'agent', 'p', 'base', { A: 'one' });
    const e = await entry('base', 'A');
    expect(e).toMatchObject({ value: 'one', visibility: 'visible', pending: false });
    expect(Number.isNaN(Date.parse(e.updatedAt))).toBe(false);
  });
  it('agent: existing visible entry updated', async () => {
    await ops.setEntries(ctx, 'agent', 'p', 'base', { A: 'one' });
    await ops.setEntries(ctx, 'agent', 'p', 'base', { A: 'two' });
    expect((await entry('base', 'A')).value).toBe('two');
  });
  it('agent: hidden entry (own) -> forbidden, value untouched', async () => {
    await ops.setEntries(ctx, 'human', 'p', 'base', { S: 'secret-value' });
    expect(await code(ops.setEntries(ctx, 'agent', 'p', 'base', { S: 'x' }))).toBe('forbidden');
    expect((await entry('base', 'S')).value).toBe('secret-value');
  });
  it('agent: cannot shadow inherited hidden in child env', async () => {
    await ops.setEntries(ctx, 'human', 'p', 'base', { S: 'secret-value' });
    expect(await code(ops.setEntries(ctx, 'agent', 'p', 'dev', { S: 'x' }))).toBe('forbidden');
    expect(await entry('dev', 'S')).toBeUndefined();
  });
  it('agent: batch with one hidden name writes nothing', async () => {
    await ops.setEntries(ctx, 'human', 'p', 'base', { S: 'secret-value' });
    expect(await code(ops.setEntries(ctx, 'agent', 'p', 'base', { OK: '1', S: 'x' }))).toBe('forbidden');
    expect(await entry('base', 'OK')).toBeUndefined();
  });
  it("agent: visibility 'hidden' -> forbidden", async () => {
    expect(await code(ops.setEntries(ctx, 'agent', 'p', 'base', { A: '1' }, 'hidden'))).toBe('forbidden');
  });
  it('human: default hidden for new names; explicit visible honoured; can overwrite hidden', async () => {
    await ops.setEntries(ctx, 'human', 'p', 'base', { A: 'one' });
    expect((await entry('base', 'A')).visibility).toBe('hidden');
    await ops.setEntries(ctx, 'human', 'p', 'base', { B: 'two' }, 'visible');
    expect((await entry('base', 'B')).visibility).toBe('visible');
    await ops.setEntries(ctx, 'human', 'p', 'base', { A: 'new' });
    expect(await entry('base', 'A')).toMatchObject({ value: 'new', visibility: 'hidden' });
  });
  it('unknown env -> not_found', async () => {
    expect(await code(ops.setEntries(ctx, 'agent', 'p', 'zzz', { A: '1' }))).toBe('not_found');
  });
});

describe('requestSecret / fillSecret', () => {
  it('agent request on new name -> hidden pending empty value', async () => {
    await ops.requestSecret(ctx, 'agent', 'p', 'base', 'TOKEN', 'for stripe');
    expect(await entry('base', 'TOKEN')).toMatchObject({
      value: '', visibility: 'hidden', pending: true, note: 'for stripe',
    });
  });
  it('agent request on existing hidden entry -> forbidden; human resets', async () => {
    await ops.setEntries(ctx, 'human', 'p', 'base', { S: 'secret-value' });
    expect(await code(ops.requestSecret(ctx, 'agent', 'p', 'base', 'S'))).toBe('forbidden');
    expect(await code(ops.requestSecret(ctx, 'agent', 'p', 'dev', 'S'))).toBe('forbidden');
    expect((await entry('base', 'S')).value).toBe('secret-value');
    await ops.requestSecret(ctx, 'human', 'p', 'base', 'S');
    expect(await entry('base', 'S')).toMatchObject({ value: '', pending: true });
  });
  it('fillSecret: agent forbidden, human fills', async () => {
    await ops.requestSecret(ctx, 'agent', 'p', 'base', 'TOKEN');
    expect(await code(ops.fillSecret(ctx, 'agent', 'p', 'base', 'TOKEN', 'v'))).toBe('forbidden');
    await ops.fillSecret(ctx, 'human', 'p', 'base', 'TOKEN', 'abcdefgh');
    expect(await entry('base', 'TOKEN')).toMatchObject({ value: 'abcdefgh', pending: false, visibility: 'hidden' });
  });
});

describe('setVisibility', () => {
  it('agent: visible->hidden ok, hidden->visible forbidden; human both', async () => {
    await ops.setEntries(ctx, 'agent', 'p', 'base', { A: 'one' });
    await ops.setVisibility(ctx, 'agent', 'p', 'base', 'A', 'hidden');
    expect((await entry('base', 'A')).visibility).toBe('hidden');
    expect(await code(ops.setVisibility(ctx, 'agent', 'p', 'base', 'A', 'visible'))).toBe('forbidden');
    await ops.setVisibility(ctx, 'human', 'p', 'base', 'A', 'visible');
    expect((await entry('base', 'A')).visibility).toBe('visible');
  });
});

describe('delete / extends / rename / reveal', () => {
  it('deleteEntry: agent forbidden, human ok', async () => {
    await ops.setEntries(ctx, 'agent', 'p', 'base', { A: 'one' });
    expect(await code(ops.deleteEntry(ctx, 'agent', 'p', 'base', 'A'))).toBe('forbidden');
    await ops.deleteEntry(ctx, 'human', 'p', 'base', 'A');
    expect(await entry('base', 'A')).toBeUndefined();
  });
  it('deleteEnv: agent forbidden, human ok, with children -> has_children (any actor)', async () => {
    expect(await code(ops.deleteEnv(ctx, 'agent', 'p', 'dev'))).toBe('forbidden');
    expect(await code(ops.deleteEnv(ctx, 'human', 'p', 'base'))).toBe('has_children');
    await ops.deleteEnv(ctx, 'human', 'p', 'dev');
    await ops.deleteEnv(ctx, 'human', 'p', 'base');
    expect(await ops.listEnvs(ctx, 'p')).toEqual([]);
  });
  it('setExtends: agent forbidden, human ok, null clears, cycle rejected', async () => {
    expect(await code(ops.setExtends(ctx, 'agent', 'p', 'dev', null))).toBe('forbidden');
    await ops.setExtends(ctx, 'human', 'p', 'dev', null);
    expect(await ops.listEnvs(ctx, 'p')).toEqual([{ name: 'base' }, { name: 'dev' }]);
    await ops.setExtends(ctx, 'human', 'p', 'dev', 'base');
    expect(await code(ops.setExtends(ctx, 'human', 'p', 'base', 'dev'))).toBe('cycle');
    expect(await code(ops.setExtends(ctx, 'human', 'p', 'base', 'base'))).toBe('cycle');
    expect(await code(ops.setExtends(ctx, 'human', 'p', 'base', 'nope'))).toBe('not_found');
  });
  it('renameEnv: agent forbidden; human updates children', async () => {
    expect(await code(ops.renameEnv(ctx, 'agent', 'p', 'base', 'root'))).toBe('forbidden');
    await ops.renameEnv(ctx, 'human', 'p', 'base', 'root');
    expect(await ops.listEnvs(ctx, 'p')).toEqual([{ name: 'root' }, { name: 'dev', extends: 'root' }]);
    expect(await code(ops.renameEnv(ctx, 'human', 'p', 'dev', 'root'))).toBe('exists');
  });
  it('revealValue: agent forbidden (even visible), human gets value incl. inherited', async () => {
    await ops.setEntries(ctx, 'human', 'p', 'base', { S: 'secret-value' });
    expect(await code(ops.revealValue(ctx, 'agent', 'p', 'base', 'S'))).toBe('forbidden');
    expect(await ops.revealValue(ctx, 'human', 'p', 'dev', 'S')).toBe('secret-value');
    expect(await code(ops.revealValue(ctx, 'human', 'p', 'dev', 'NOPE'))).toBe('not_found');
  });
});

describe('listEntries', () => {
  it('never contains a hidden value (any field, incl. note)', async () => {
    await ops.setEntries(ctx, 'human', 'p', 'base', { S: 'topsecret-123' });
    await ops.setEntries(ctx, 'agent', 'p', 'base', { V: 'visible-val' });
    await withVault(ctx, (d) => { d.projects.p.envs.base.entries.S.note = 'it is topsecret-123'; }, { write: true });
    const views = await ops.listEntries(ctx, 'p', 'dev');
    const s = views.find((v) => v.name === 'S')!;
    expect('value' in s).toBe(false);
    expect(JSON.stringify(s)).not.toContain('topsecret-123');
    expect(s.from).toBe('base');
    expect(views.find((v) => v.name === 'V')!.value).toBe('visible-val');
  });
  it('tooShortToMask for 5-char hidden value only', async () => {
    await ops.setEntries(ctx, 'human', 'p', 'base', { SHORT: 'abcde', LONG: 'abcdef' });
    await ops.requestSecret(ctx, 'agent', 'p', 'base', 'PEND');
    await ops.setEntries(ctx, 'agent', 'p', 'base', { VIS: 'a' });
    const m = Object.fromEntries((await ops.listEntries(ctx, 'p', 'base')).map((v) => [v.name, v.tooShortToMask]));
    expect(m).toEqual({ SHORT: true, LONG: false, PEND: false, VIS: false });
  });
});

describe('resolveForRun', () => {
  it('splits hidden', async () => {
    await ops.setEntries(ctx, 'human', 'p', 'base', { S: 'secret-value' });
    await ops.setEntries(ctx, 'agent', 'p', 'dev', { V: 'vis' });
    expect(await ops.resolveForRun(ctx, 'p', 'dev')).toEqual({
      env: { S: 'secret-value', V: 'vis' }, hidden: { S: 'secret-value' },
    });
  });
  it('throws pending listing all names, without values', async () => {
    await ops.setEntries(ctx, 'human', 'p', 'base', { S: 'secret-value' });
    await ops.requestSecret(ctx, 'agent', 'p', 'base', 'B_TOKEN');
    await ops.requestSecret(ctx, 'agent', 'p', 'dev', 'A_TOKEN');
    const err = await ops.resolveForRun(ctx, 'p', 'dev').catch((e) => e);
    expect(err.code).toBe('pending');
    expect(err.message).toBe('pending: A_TOKEN, B_TOKEN (fill it in the UI)');
    expect(err.message).not.toContain('secret-value');
  });
});

describe('fix round 1: runtime validation and fail-closed actors', () => {
  const bogusVis = ['Visible', 'public', '', 'HIDDEN'];
  for (const actor of ['agent', 'human'] as const) {
    it(`${actor}: bogus visibility rejected by setVisibility and setEntries`, async () => {
      await ops.setEntries(ctx, 'human', 'p', 'base', { S: 'secret-value' });
      for (const v of bogusVis) {
        expect(await code(ops.setVisibility(ctx, actor, 'p', 'base', 'S', v as any))).toBe('invalid_input');
        expect(await code(ops.setEntries(ctx, actor, 'p', 'base', { N: 'x' }, v as any))).toBe('invalid_input');
      }
      expect((await entry('base', 'S')).visibility).toBe('hidden');
      expect(await entry('base', 'N')).toBeUndefined();
    });
  }
  for (const bogus of [undefined, 'Agent', 'HUMAN', ''] as any[]) {
    it(`unknown actor ${JSON.stringify(bogus)} is treated as agent`, async () => {
      await ops.setEntries(ctx, 'human', 'p', 'base', { S: 'secret-value' });
      expect(await code(ops.setEntries(ctx, bogus, 'p', 'base', { S: 'x' }))).toBe('forbidden');
      expect(await code(ops.setEntries(ctx, bogus, 'p', 'base', { N: 'x' }, 'hidden'))).toBe('forbidden');
      expect(await code(ops.setVisibility(ctx, bogus, 'p', 'base', 'S', 'visible'))).toBe('forbidden');
      expect(await code(ops.requestSecret(ctx, bogus, 'p', 'base', 'S'))).toBe('forbidden');
      await ops.setEntries(ctx, bogus, 'p', 'base', { NEWV: 'x' });
      expect((await entry('base', 'NEWV')).visibility).toBe('visible');
      expect((await entry('base', 'S')).value).toBe('secret-value');
    });
  }
});
