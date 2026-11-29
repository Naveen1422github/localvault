import { isValidName, type Visibility } from '../model.js';
import { listEntries, setEntries } from '../ops.js';
import type { VaultContext } from '../paths.js';

export interface ImportResult { imported: number; skipped: string[]; invalid: string[] }

/**
 * Write candidate entries into one environment. Entries already defined in that
 * environment itself are skipped unless `overwrite`. Values never leave this call.
 */
export async function applyEntries(
  ctx: VaultContext, project: string, env: string,
  items: { name: string; value: string; visibility: Visibility }[], overwrite: boolean,
): Promise<ImportResult> {
  const res: ImportResult = { imported: 0, skipped: [], invalid: [] };
  const own = new Set((await listEntries(ctx, project, env)).filter((e) => e.from === env).map((e) => e.name));
  const batches = new Map<Visibility, Map<string, string>>([['visible', new Map()], ['hidden', new Map()]]);
  for (const it of items) {
    if (!isValidName(it.name)) res.invalid.push(it.name);
    else if (own.has(it.name) && !overwrite) res.skipped.push(it.name);
    else {
      batches.get(it.visibility)!.set(it.name, it.value);
      res.imported++;
    }
  }
  for (const [vis, m] of batches) {
    if (m.size) await setEntries(ctx, 'human', project, env, Object.fromEntries(m), vis);
  }
  return res;
}
