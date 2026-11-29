import { VaultError } from './errors.js';

export type Visibility = 'visible' | 'hidden';
export type Actor = 'agent' | 'human';

export interface Entry {
  value: string;
  visibility: Visibility;
  pending: boolean;
  note?: string;
  updatedAt: string;
}
export interface Environment { extends?: string; entries: Record<string, Entry> }
export interface Project { envs: Record<string, Environment> }
export interface VaultData { version: 1; projects: Record<string, Project> }
/** `from` = the env that defines the winning entry. */
export interface ResolvedEntry extends Entry { name: string; from: string }

const NAME_RE = /^[A-Z_][A-Z0-9_]*$/;

export function isValidName(name: string): boolean {
  return NAME_RE.test(name);
}

export function emptyVault(): VaultData {
  return { version: 1, projects: {} };
}

export function resolveEnv(data: VaultData, project: string, env: string): ResolvedEntry[] {
  const proj = Object.hasOwn(data.projects, project) ? data.projects[project] : undefined;
  if (!proj) throw new VaultError('not_found', `Project not found: ${project}`);

  // Walk child -> root, detecting cycles.
  const chain: string[] = [];
  const seen = new Set<string>();
  let cur: string | undefined = env;
  while (cur !== undefined) {
    if (seen.has(cur)) throw new VaultError('cycle', `Environment cycle: ${[...chain, cur].join(' -> ')}`);
    if (!Object.hasOwn(proj.envs, cur)) throw new VaultError('not_found', `Environment not found: ${project}/${cur}`);
    seen.add(cur);
    chain.push(cur);
    cur = proj.envs[cur].extends;
  }

  // Apply root first so children override.
  const merged = new Map<string, ResolvedEntry>();
  for (const envName of chain.reverse()) {
    for (const [name, entry] of Object.entries(proj.envs[envName].entries)) {
      merged.set(name, { ...entry, name, from: envName });
    }
  }
  return [...merged.values()].sort((a, b) => (a.name < b.name ? -1 : a.name > b.name ? 1 : 0));
}
