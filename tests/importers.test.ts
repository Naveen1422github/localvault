import { describe, it, expect, beforeEach, afterEach } from 'vitest';
import { mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { memoryStore } from '../src/keystore.js';
import type { VaultContext } from '../src/paths.js';
import { initVault, withVault } from '../src/store.js';
import * as ops from '../src/ops.js';
import { importDoppler, type Exec } from '../src/importers/doppler.js';
import { importDotenv, parseDotenv } from '../src/importers/dotenv.js';

let home: string;
let ctx: VaultContext;
beforeEach(async () => {
  home = mkdtempSync(join(tmpdir(), 'lv-imp-'));
  ctx = { home, keystore: memoryStore() };
  await initVault(ctx);
});
afterEach(() => rmSync(home, { recursive: true, force: true }));

const code = (p: Promise<unknown>) => p.then(() => 'ok', (e) => e.code);
const own = (project: string, env: string) => withVault(ctx, (d) => d.projects[project].envs[env]);

const dev = {
  API_BASE: { computed: 'http://x', computedVisibility: 'unmasked', note: '' },
  MONGO_URI: { computed: 'mongodb+srv://u:p@h/', computedVisibility: 'masked' },
  DOPPLER_CONFIG: { computed: 'dev', computedVisibility: 'unmasked' },
  DOPPLER_PROJECT: { computed: 'myapp', computedVisibility: 'unmasked' },
  'bad-name': { computed: 'z', computedVisibility: 'masked' },
};
const local = { API_BASE: { computed: 'http://localhost', computedVisibility: 'unmasked' } };

function fakeExec(calls: string[][] = []): Exec {
  return (args) => {
    calls.push(args);
    if (args[0] === 'configs') {
      // branch listed before its root on purpose: roots must still be created first
      return JSON.stringify([{ name: 'dev_local', environment: 'dev' }, { name: 'dev', environment: 'dev' }]);
    }
    return JSON.stringify(args[args.indexOf('-c') + 1] === 'dev' ? dev : local);
  };
}

describe('importDoppler', () => {
  it('maps visibility, extends, skips DOPPLER_* and reports invalid names', async () => {
    const r = await importDoppler(ctx, 'human', { project: 'myapp', exec: fakeExec() });
    expect(r).toEqual({ imported: 3, skipped: [], invalid: ['dev/bad-name'] });
    expect(await ops.listEnvs(ctx, 'myapp')).toEqual([{ name: 'dev' }, { name: 'dev_local', extends: 'dev' }]);
    const d = await own('myapp', 'dev');
    expect(Object.keys(d.entries).sort()).toEqual(['API_BASE', 'MONGO_URI']);
    expect(d.entries.API_BASE).toMatchObject({ value: 'http://x', visibility: 'visible' });
    expect(d.entries.MONGO_URI).toMatchObject({ value: 'mongodb+srv://u:p@h/', visibility: 'hidden' });
    expect((await own('myapp', 'dev_local')).entries.API_BASE.value).toBe('http://localhost');
  });

  it('uses --doppler-project for the source and the vault project for the target', async () => {
    const calls: string[][] = [];
    await importDoppler(ctx, 'human', { project: 'mine', dopplerProject: 'myapp', exec: fakeExec(calls) });
    expect(calls[0]).toEqual(['configs', '--json', '-p', 'myapp']);
    expect(await ops.listProjects(ctx)).toEqual(['mine']);
  });

  it('re-import skips existing entries and keeps their values; overwrite replaces', async () => {
    await importDoppler(ctx, 'human', { project: 'myapp', exec: fakeExec() });
    await ops.setEntries(ctx, 'human', 'myapp', 'dev', { API_BASE: 'changed' }, 'visible');
    const again = await importDoppler(ctx, 'human', { project: 'myapp', exec: fakeExec() });
    expect(again.imported).toBe(0);
    expect(again.skipped.sort()).toEqual(['dev/API_BASE', 'dev/MONGO_URI', 'dev_local/API_BASE']);
    expect((await own('myapp', 'dev')).entries.API_BASE.value).toBe('changed');
    const ow = await importDoppler(ctx, 'human', { project: 'myapp', exec: fakeExec(), overwrite: true });
    expect(ow.imported).toBe(3);
    expect((await own('myapp', 'dev')).entries.API_BASE.value).toBe('http://x');
  });

  it('agent is forbidden before doppler is ever executed', async () => {
    let called = false;
    const exec: Exec = () => { called = true; return '[]'; };
    expect(await code(importDoppler(ctx, 'agent', { project: 'myapp', exec }))).toBe('forbidden');
    expect(called).toBe(false);
    expect(await ops.listProjects(ctx)).toEqual([]);
  });

  it('does not put values in errors', async () => {
    const exec: Exec = (a) => (a[0] === 'configs' ? '[{"name":"dev","environment":"dev"}]' : 'not json mongodb+srv://u:p@h/');
    const e = await importDoppler(ctx, 'human', { project: 'myapp', exec }).catch((x) => x);
    expect(e.code).toBe('invalid_input');
    expect(e.message).not.toContain('mongodb');
  });

  it('branch config imports only entries that differ from its root', async () => {
    const full = { ...dev, API_BASE: { computed: 'http://localhost', computedVisibility: 'unmasked' } };
    const exec: Exec = (args) => {
      if (args[0] === 'configs') return JSON.stringify([{ name: 'dev_local', environment: 'dev' }, { name: 'dev', environment: 'dev' }]);
      return JSON.stringify(args[args.indexOf('-c') + 1] === 'dev' ? dev : full);
    };
    const r = await importDoppler(ctx, 'human', { project: 'myapp', exec });
    expect(r).toEqual({ imported: 3, skipped: [], invalid: ['dev/bad-name'] });
    expect(Object.keys((await own('myapp', 'dev_local')).entries)).toEqual(['API_BASE']);
    const resolved = await ops.listEntries(ctx, 'myapp', 'dev_local');
    expect(resolved.map((e) => [e.name, e.from])).toEqual([['API_BASE', 'dev_local'], ['MONGO_URI', 'dev']]);
  });

  it('branch entry with the same value but different visibility is imported', async () => {
    const branch = { MONGO_URI: { computed: 'mongodb+srv://u:p@h/', computedVisibility: 'unmasked' } };
    const exec: Exec = (args) => {
      if (args[0] === 'configs') return JSON.stringify([{ name: 'dev', environment: 'dev' }, { name: 'dev_local', environment: 'dev' }]);
      return JSON.stringify(args[args.indexOf('-c') + 1] === 'dev' ? dev : branch);
    };
    await importDoppler(ctx, 'human', { project: 'myapp', exec });
    expect((await own('myapp', 'dev_local')).entries.MONGO_URI.visibility).toBe('visible');
  });

  it('null computed values are reported invalid, not stored as empty secrets', async () => {
    const exec: Exec = (a) => (a[0] === 'configs'
      ? '[{"name":"dev","environment":"dev"}]'
      : '{"GOOD":{"computed":"v","computedVisibility":"masked"},"NOPE":{"computed":null,"computedVisibility":"masked"}}');
    const r = await importDoppler(ctx, 'human', { project: 'myapp', exec });
    expect(r).toEqual({ imported: 1, skipped: [], invalid: ['dev/NOPE'] });
    expect(Object.keys((await own('myapp', 'dev')).entries)).toEqual(['GOOD']);
  });
});

describe('parseDotenv', () => {
  it('strips a leading BOM', () => {
    expect(parseDotenv('\uFEFFA=1\nB=2')).toEqual({ A: '1', B: '2' });
  });

  it('handles quotes, comments, export and escapes', () => {
    const text = [
      '# comment', '', 'A=1', 'export B = two  ', 'C="has # hash and \\"q\\""', "D='lit\\n # x'",
      'E=val # trailing', 'F=', 'G="line1', 'line2"', 'H=a=b', 'not a pair',
    ].join('\r\n');
    expect(parseDotenv(text)).toEqual({
      A: '1', B: 'two', C: 'has # hash and "q"', D: 'lit\\n # x', E: 'val', F: '', G: 'line1\nline2', H: 'a=b',
    });
  });
});

describe('importDotenv', () => {
  it('imports hidden by default, --visible list visible, reports invalid and skipped', async () => {
    await ops.createProject(ctx, 'human', 'p');
    await ops.createEnv(ctx, 'human', 'p', 'dev');
    const file = join(home, '.env');
    writeFileSync(file, 'API_BASE=http://x\nTOKEN=abc123456\nbad-name=1\n');
    const r = await importDotenv(ctx, 'human', { file, project: 'p', env: 'dev', visible: ['API_BASE'] });
    expect(r).toEqual({ imported: 2, skipped: [], invalid: ['bad-name'] });
    const e = (await own('p', 'dev')).entries;
    expect(e.API_BASE.visibility).toBe('visible');
    expect(e.TOKEN).toMatchObject({ visibility: 'hidden', value: 'abc123456' });

    const again = await importDotenv(ctx, 'human', { file, project: 'p', env: 'dev' });
    expect(again.skipped.sort()).toEqual(['API_BASE', 'TOKEN']);
    const ow = await importDotenv(ctx, 'human', { file, project: 'p', env: 'dev', overwrite: true });
    expect(ow.imported).toBe(2);
  });

  it('agent is forbidden; missing file is not_found', async () => {
    await ops.createProject(ctx, 'human', 'p');
    await ops.createEnv(ctx, 'human', 'p', 'dev');
    expect(await code(importDotenv(ctx, 'agent', { file: join(home, 'x'), project: 'p', env: 'dev' }))).toBe('forbidden');
    expect(await code(importDotenv(ctx, 'human', { file: join(home, 'nope'), project: 'p', env: 'dev' }))).toBe('not_found');
  });
});
