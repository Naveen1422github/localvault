import { VaultError } from './errors.js';
import {
  isValidName, resolveEnv,
  type Actor, type Entry, type Environment, type Project, type ResolvedEntry, type VaultData, type Visibility,
} from './model.js';
import type { VaultContext } from './paths.js';
import { MIN_MASK_LEN } from './mask.js';
import { withVault } from './store.js';

export interface EntryView {
  name: string;
  visibility: Visibility;
  pending: boolean;
  from: string;
  note?: string;
  /** Present only when visibility === 'visible'. */
  value?: string;
  tooShortToMask: boolean;
}

export const STRUCT_NAME_RE = /^[A-Za-z0-9][A-Za-z0-9._-]*$/;

const now = () => new Date().toISOString();

function forbid(msg: string): never {
  throw new VaultError('forbidden', msg);
}

/** Fail closed: anything that is not exactly 'human' is treated as an agent. */
const isHuman = (actor: Actor): boolean => actor === 'human';

function requireHuman(actor: Actor, what: string): void {
  if (!isHuman(actor)) forbid(`Agents may not ${what}`);
}

function checkVisibility(v: unknown): asserts v is Visibility {
  if (v !== 'visible' && v !== 'hidden') {
    throw new VaultError('invalid_input', "visibility must be 'visible' or 'hidden'");
  }
}

function checkStructName(kind: string, name: string): void {
  if (typeof name !== 'string' || !STRUCT_NAME_RE.test(name)) {
    throw new VaultError('invalid_name', `Invalid ${kind} name: ${name}`);
  }
}

function checkEntryName(name: string): void {
  if (typeof name !== 'string' || !isValidName(name)) {
    throw new VaultError('invalid_name', `Invalid entry name: ${name} (use A-Z, 0-9, _)`);
  }
}

function getProject(d: VaultData, project: string): Project {
  if (!Object.hasOwn(d.projects, project)) throw new VaultError('not_found', `Project not found: ${project}`);
  return d.projects[project];
}

function getEnv(d: VaultData, project: string, env: string): Environment {
  const p = getProject(d, project);
  if (!Object.hasOwn(p.envs, env)) throw new VaultError('not_found', `Environment not found: ${project}/${env}`);
  return p.envs[env];
}

function getOwnEntry(e: Environment, project: string, env: string, name: string): Entry {
  if (!Object.hasOwn(e.entries, name)) throw new VaultError('not_found', `Entry not found: ${project}/${env}/${name}`);
  return e.entries[name];
}

function view(r: ResolvedEntry): EntryView {
  const v: EntryView = {
    name: r.name,
    visibility: r.visibility,
    pending: r.pending,
    from: r.from,
    tooShortToMask: r.visibility === 'hidden' && !r.pending && r.value.length < MIN_MASK_LEN,
  };
  if (r.visibility === 'visible') {
    v.value = r.value;
    if (r.note !== undefined) v.note = r.note;
  } else if (r.note !== undefined && !(r.value !== '' && r.note.includes(r.value))) {
    v.note = r.note;
  }
  return v;
}

export async function listProjects(ctx: VaultContext): Promise<string[]> {
  return withVault(ctx, (d) => Object.keys(d.projects));
}

export async function listEnvs(ctx: VaultContext, project: string): Promise<{ name: string; extends?: string }[]> {
  return withVault(ctx, (d) =>
    Object.entries(getProject(d, project).envs).map(([name, e]) =>
      e.extends !== undefined ? { name, extends: e.extends } : { name }));
}

export async function listEntries(ctx: VaultContext, project: string, env: string): Promise<EntryView[]> {
  return withVault(ctx, (d) => resolveEnv(d, project, env).map(view));
}

export async function createProject(ctx: VaultContext, _actor: Actor, project: string): Promise<void> {
  checkStructName('project', project);
  await withVault(ctx, (d) => {
    if (Object.hasOwn(d.projects, project)) throw new VaultError('exists', `Project already exists: ${project}`);
    d.projects[project] = { envs: {} };
  }, { write: true });
}

export async function createEnv(
  ctx: VaultContext, actor: Actor, project: string, env: string, extendsEnv?: string,
): Promise<void> {
  checkStructName('environment', env);
  await withVault(ctx, (d) => {
    const p = getProject(d, project);
    const exists = Object.hasOwn(p.envs, env);
    if (exists && extendsEnv !== undefined && !isHuman(actor)) {
      forbid('Agents may not change extends of an existing environment');
    }
    if (exists) throw new VaultError('exists', `Environment already exists: ${project}/${env}`);
    if (extendsEnv !== undefined && !Object.hasOwn(p.envs, extendsEnv)) {
      throw new VaultError('not_found', `Environment not found: ${project}/${extendsEnv}`);
    }
    p.envs[env] = extendsEnv !== undefined ? { extends: extendsEnv, entries: {} } : { entries: {} };
    resolveEnv(d, project, env); // chain must be sound (throws cycle/not_found)
  }, { write: true });
}

export async function setEntries(
  ctx: VaultContext, actor: Actor, project: string, env: string,
  pairs: Record<string, string>, visibility?: Visibility,
): Promise<void> {
  for (const name of Object.keys(pairs)) checkEntryName(name);
  if (visibility !== undefined) checkVisibility(visibility);
  if (!isHuman(actor) && visibility === 'hidden') forbid('Agents may not create hidden entries with a value');
  await withVault(ctx, (d) => {
    const e = getEnv(d, project, env);
    const resolved = new Map(resolveEnv(d, project, env).map((r) => [r.name, r]));
    if (!isHuman(actor)) {
      for (const name of Object.keys(pairs)) {
        if (resolved.get(name)?.visibility === 'hidden') forbid(`Agents may not overwrite hidden entry ${name}`);
      }
    }
    const stamp = now();
    for (const [name, value] of Object.entries(pairs)) {
      const prior = resolved.get(name);
      const vis: Visibility = !isHuman(actor) ? 'visible' : (visibility ?? prior?.visibility ?? 'hidden');
      const own = Object.hasOwn(e.entries, name) ? e.entries[name] : undefined;
      const next: Entry = { value: String(value), visibility: vis, pending: false, updatedAt: stamp };
      if (own?.note !== undefined) next.note = own.note;
      e.entries[name] = next;
    }
  }, { write: true });
}

export async function requestSecret(
  ctx: VaultContext, actor: Actor, project: string, env: string, name: string, note?: string,
): Promise<void> {
  checkEntryName(name);
  await withVault(ctx, (d) => {
    const e = getEnv(d, project, env);
    if (!isHuman(actor)) {
      const r = resolveEnv(d, project, env).find((x) => x.name === name);
      if (r?.visibility === 'hidden') forbid(`Agents may not reset existing hidden entry ${name}`);
    }
    const next: Entry = { value: '', visibility: 'hidden', pending: true, updatedAt: now() };
    if (note !== undefined) next.note = note;
    e.entries[name] = next;
  }, { write: true });
}

export async function fillSecret(
  ctx: VaultContext, actor: Actor, project: string, env: string, name: string, value: string,
): Promise<void> {
  requireHuman(actor, 'fill secrets');
  await withVault(ctx, (d) => {
    const entry = getOwnEntry(getEnv(d, project, env), project, env, name);
    entry.value = value;
    entry.pending = false;
    entry.updatedAt = now();
  }, { write: true });
}

export async function setVisibility(
  ctx: VaultContext, actor: Actor, project: string, env: string, name: string, v: Visibility,
): Promise<void> {
  checkVisibility(v);
  await withVault(ctx, (d) => {
    const entry = getOwnEntry(getEnv(d, project, env), project, env, name);
    if (!isHuman(actor) && v === 'visible' && entry.visibility === 'hidden') {
      forbid(`Agents may not make hidden entry ${name} visible`);
    }
    entry.visibility = v;
    entry.updatedAt = now();
  }, { write: true });
}

export async function deleteEntry(
  ctx: VaultContext, actor: Actor, project: string, env: string, name: string,
): Promise<void> {
  requireHuman(actor, 'delete entries');
  await withVault(ctx, (d) => {
    const e = getEnv(d, project, env);
    getOwnEntry(e, project, env, name);
    delete e.entries[name];
  }, { write: true });
}

export async function deleteEnv(ctx: VaultContext, actor: Actor, project: string, env: string): Promise<void> {
  requireHuman(actor, 'delete environments');
  await withVault(ctx, (d) => {
    getEnv(d, project, env);
    const p = getProject(d, project);
    const kids = Object.entries(p.envs).filter(([, e]) => e.extends === env).map(([n]) => n);
    if (kids.length) throw new VaultError('has_children', `Environment ${env} is extended by: ${kids.join(', ')}`);
    delete p.envs[env];
  }, { write: true });
}

export async function setExtends(
  ctx: VaultContext, actor: Actor, project: string, env: string, parent: string | null,
): Promise<void> {
  requireHuman(actor, 'change extends');
  await withVault(ctx, (d) => {
    const e = getEnv(d, project, env);
    if (parent === null) { delete e.extends; return; }
    const p = getProject(d, project);
    if (!Object.hasOwn(p.envs, parent)) throw new VaultError('not_found', `Environment not found: ${project}/${parent}`);
    // The parent's chain must not reach env.
    let cur: string | undefined = parent;
    const seen = new Set<string>();
    while (cur !== undefined && !seen.has(cur)) {
      if (cur === env) throw new VaultError('cycle', `Environment cycle: ${env} -> ${parent}`);
      seen.add(cur);
      cur = Object.hasOwn(p.envs, cur) ? p.envs[cur].extends : undefined;
    }
    e.extends = parent;
  }, { write: true });
}

export async function renameEnv(
  ctx: VaultContext, actor: Actor, project: string, from: string, to: string,
): Promise<void> {
  requireHuman(actor, 'rename environments');
  checkStructName('environment', to);
  await withVault(ctx, (d) => {
    const p = getProject(d, project);
    getEnv(d, project, from);
    if (Object.hasOwn(p.envs, to)) throw new VaultError('exists', `Environment already exists: ${project}/${to}`);
    const next: Record<string, Environment> = {};
    for (const [n, e] of Object.entries(p.envs)) {
      if (e.extends === from) e.extends = to;
      next[n === from ? to : n] = e;
    }
    p.envs = next;
  }, { write: true });
}

export async function revealValue(
  ctx: VaultContext, actor: Actor, project: string, env: string, name: string,
): Promise<string> {
  requireHuman(actor, 'reveal values');
  return withVault(ctx, (d) => {
    const r = resolveEnv(d, project, env).find((x) => x.name === name);
    if (!r) throw new VaultError('not_found', `Entry not found: ${project}/${env}/${name}`);
    return r.value;
  });
}

export async function resolveForRun(
  ctx: VaultContext, project: string, env: string,
): Promise<{ env: Record<string, string>; hidden: Record<string, string> }> {
  return withVault(ctx, (d) => {
    const all = resolveEnv(d, project, env);
    const pending = all.filter((r) => r.pending).map((r) => r.name);
    if (pending.length) {
      throw new VaultError('pending', `pending: ${pending.join(', ')} (fill it in the UI)`);
    }
    const out: { env: Record<string, string>; hidden: Record<string, string> } = { env: {}, hidden: {} };
    for (const r of all) {
      out.env[r.name] = r.value;
      if (r.visibility === 'hidden') out.hidden[r.name] = r.value;
    }
    return out;
  });
}
