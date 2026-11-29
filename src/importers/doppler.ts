import { execFileSync } from 'node:child_process';
import { existsSync } from 'node:fs';
import { join } from 'node:path';
import { VaultError } from '../errors.js';
import type { Actor, Visibility } from '../model.js';
import { createEnv, createProject, listEnvs, listProjects, STRUCT_NAME_RE } from '../ops.js';
import type { VaultContext } from '../paths.js';
import { applyEntries, type ImportResult } from './apply.js';

export type Exec = (args: string[]) => string;

function dopplerBin(): string {
  if (process.env.DOPPLER_BIN) return process.env.DOPPLER_BIN;
  if (process.env.LOCALAPPDATA) {
    const winget = join(process.env.LOCALAPPDATA, 'Microsoft', 'WinGet', 'Packages',
      'Doppler.doppler_Microsoft.Winget.Source_8wekyb3d8bbwe', 'doppler.exe');
    if (existsSync(winget)) return winget;
  }
  return 'doppler';
}

export function dopplerExec(): Exec {
  const bin = dopplerBin();
  return (args) => {
    try {
      return execFileSync(bin, args, { encoding: 'utf8', stdio: ['ignore', 'pipe', 'pipe'], maxBuffer: 64 * 1024 * 1024 });
    } catch (e) {
      // Doppler errors carry no secret values; forward only the first stderr line.
      const err = e as { stderr?: Buffer | string; message?: string };
      const line = (String(err.stderr ?? '').trim() || String(err.message ?? '')).split('\n')[0];
      throw new VaultError('invalid_input', `doppler ${args[0]} failed: ${line}`);
    }
  };
}

interface DConfig { name: string; environment: string }
interface DSecret { computed?: string | null; computedVisibility?: string }

function parseJson(s: string, what: string): unknown {
  try {
    return JSON.parse(s);
  } catch {
    throw new VaultError('invalid_input', `Unexpected output from doppler ${what}`);
  }
}

export async function importDoppler(
  ctx: VaultContext, actor: Actor,
  o: { project: string; dopplerProject?: string; overwrite?: boolean; exec?: Exec },
): Promise<ImportResult> {
  // Human-only before anything runs, so an agent cannot even trigger a Doppler read.
  if (actor !== 'human') throw new VaultError('forbidden', 'Importing can only be done by the owner at a terminal');
  const exec = o.exec ?? dopplerExec();
  const dp = o.dopplerProject ?? o.project;
  const configs = parseJson(exec(['configs', '--json', '-p', dp]), 'configs') as DConfig[];
  if (!Array.isArray(configs)) throw new VaultError('invalid_input', 'Unexpected output from doppler configs');

  if (!(await listProjects(ctx)).includes(o.project)) await createProject(ctx, actor, o.project);
  const have = new Set((await listEnvs(ctx, o.project)).map((e) => e.name));

  const res: ImportResult = { imported: 0, skipped: [], invalid: [] };
  const rootCache = new Map<string, Map<string, { name: string; value: string; visibility: Visibility }>>();
  const isRoot = (c: DConfig) => c.name === c.environment;
  const ordered = [...configs.filter(isRoot), ...configs.filter((c) => !isRoot(c))];
  for (const c of ordered) {
    if (!STRUCT_NAME_RE.test(c.name)) { res.invalid.push(c.name); continue; }
    if (!have.has(c.name)) {
      const parent = !isRoot(c) && have.has(c.environment) ? c.environment : undefined;
      await createEnv(ctx, actor, o.project, c.name, parent);
      have.add(c.name);
    }
    const secrets = parseJson(exec(['secrets', '--json', '-p', dp, '-c', c.name]), 'secrets') as Record<string, DSecret>;
    const rootItems = !isRoot(c) ? rootCache.get(c.environment) : undefined;
    const items: { name: string; value: string; visibility: Visibility }[] = [];
    const nulls: string[] = [];
    for (const [name, s] of Object.entries(secrets)) {
      if (name.startsWith('DOPPLER_')) continue;
      if (s?.computed === null || s?.computed === undefined) { nulls.push(name); continue; }
      const item = {
        name,
        value: String(s.computed),
        visibility: s.computedVisibility === 'unmasked' ? ('visible' as const) : ('hidden' as const),
      };
      // Branch secrets are computed (root values included): keep only what differs from the root.
      const inherited = rootItems?.get(name);
      if (inherited && inherited.value === item.value && inherited.visibility === item.visibility) continue;
      items.push(item);
    }
    if (isRoot(c)) rootCache.set(c.name, new Map(items.map((i) => [i.name, i])));
    res.invalid.push(...nulls.map((n) => `${c.name}/${n}`));
    const r = await applyEntries(ctx, o.project, c.name, items, o.overwrite === true);
    res.imported += r.imported;
    // Names repeat across configs; qualify so the report stays unambiguous.
    res.skipped.push(...r.skipped.map((n) => `${c.name}/${n}`));
    res.invalid.push(...r.invalid.map((n) => `${c.name}/${n}`));
  }
  return res;
}
