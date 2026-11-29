import { describe, it, expect } from 'vitest';
import { isValidName, emptyVault, resolveEnv, type VaultData, type Entry } from '../src/model.js';
import { VaultError } from '../src/errors.js';

const e = (value: string, visibility: Entry['visibility'] = 'visible'): Entry => ({
  value, visibility, pending: false, updatedAt: '2026-01-01T00:00:00.000Z',
});

describe('isValidName', () => {
  it('accepts valid names', () => {
    for (const n of ['MONGO_URI', '_X', 'A1']) expect(isValidName(n)).toBe(true);
  });
  it('rejects invalid names', () => {
    for (const n of ['mongo', '1A', 'A-B', '']) expect(isValidName(n)).toBe(false);
  });
});

describe('emptyVault', () => {
  it('has version 1 and no projects', () => {
    expect(emptyVault()).toEqual({ version: 1, projects: {} });
  });
});

describe('resolveEnv', () => {
  const vault = (envs: VaultData['projects'][string]['envs']): VaultData => ({ version: 1, projects: { p: { envs } } });

  it('child overrides parent, sorted by name, with from', () => {
    const d = vault({
      dev: { entries: { A: e('1'), B: e('2') } },
      dev_local: { extends: 'dev', entries: { B: e('3') } },
    });
    const r = resolveEnv(d, 'p', 'dev_local');
    expect(r.map(x => ({ name: x.name, value: x.value, from: x.from }))).toEqual([
      { name: 'A', value: '1', from: 'dev' },
      { name: 'B', value: '3', from: 'dev_local' },
    ]);
  });

  it('child visibility wins per entry', () => {
    const d = vault({
      dev: { entries: { X: e('v', 'hidden') } },
      dev_local: { extends: 'dev', entries: { X: e('v', 'visible') } },
    });
    expect(resolveEnv(d, 'p', 'dev_local')[0].visibility).toBe('visible');
  });

  it('resolves a 3-level chain', () => {
    const d = vault({
      base: { entries: { A: e('a'), B: e('b'), C: e('c') } },
      mid: { extends: 'base', entries: { B: e('b2') } },
      top: { extends: 'mid', entries: { C: e('c3') } },
    });
    const r = resolveEnv(d, 'p', 'top');
    expect(r.map(x => [x.name, x.value, x.from])).toEqual([
      ['A', 'a', 'base'], ['B', 'b2', 'mid'], ['C', 'c3', 'top'],
    ]);
  });

  it('throws cycle on a->b->a', () => {
    const d = vault({ a: { extends: 'b', entries: {} }, b: { extends: 'a', entries: {} } });
    expect(() => resolveEnv(d, 'p', 'a')).toThrowError(VaultError);
    try { resolveEnv(d, 'p', 'a'); } catch (err) { expect((err as VaultError).code).toBe('cycle'); }
  });

  it('throws not_found for unknown project, env, or extends target', () => {
    const d = vault({ a: { extends: 'zz', entries: {} } });
    for (const fn of [
      () => resolveEnv(d, 'nope', 'a'),
      () => resolveEnv(d, 'p', 'nope'),
      () => resolveEnv(d, 'p', 'a'),
    ]) {
      try { fn(); expect.unreachable(); } catch (err) {
        expect(err).toBeInstanceOf(VaultError);
        expect((err as VaultError).code).toBe('not_found');
      }
    }
  });
});
