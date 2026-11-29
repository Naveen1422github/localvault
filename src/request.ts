import { fillSecret, listEntries, setEntries } from './ops.js';
import type { VaultContext } from './paths.js';

/**
 * Human `request`: prompt first, so a cancelled prompt changes nothing.
 * An existing hidden entry of this env is filled in place (its note survives);
 * anything else becomes a new hidden entry.
 */
export async function humanRequest(
  ctx: VaultContext, project: string, env: string, name: string,
  prompt: () => Promise<string>,
  retry: <T>(f: () => Promise<T>) => Promise<T>,
): Promise<void> {
  const value = await prompt();
  const existing = (await retry(() => listEntries(ctx, project, env)))
    .find((e) => e.name === name && e.from === env && e.visibility === 'hidden');
  if (existing) await retry(() => fillSecret(ctx, 'human', project, env, name, value));
  else await retry(() => setEntries(ctx, 'human', project, env, { [name]: value }, 'hidden'));
}
