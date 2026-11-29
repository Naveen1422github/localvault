import { spawn } from 'node:child_process';
import { readFileSync } from 'node:fs';
import { join } from 'node:path';
import type { VaultContext } from '../paths.js';

const POLL_MS = 100;
const MAX_WAIT_MS = 5000;

function readLock(ctx: VaultContext): { port: number; pid: number } | null {
  try {
    const l = JSON.parse(readFileSync(join(ctx.home, 'ui.lock'), 'utf8')) as { port?: unknown; pid?: unknown };
    if (typeof l.port === 'number' && typeof l.pid === 'number') return { port: l.port, pid: l.pid };
  } catch {
    /* missing or corrupt */
  }
  return null;
}

function alive(pid: number): boolean {
  try {
    process.kill(pid, 0);
    return true;
  } catch (e) {
    return (e as NodeJS.ErrnoException).code === 'EPERM';
  }
}

function liveLock(ctx: VaultContext): { port: number } | null {
  const l = readLock(ctx);
  return l && alive(l.pid) ? { port: l.port } : null;
}

/** Reuse a running UI (ui.lock with a live pid) or spawn a detached one and wait up to 5 s. */
export async function ensureUi(ctx: VaultContext): Promise<{ port: number }> {
  const existing = liveLock(ctx);
  if (existing) return existing;

  const entry = process.argv[1];
  if (!entry) throw new Error('cannot locate CLI entry');
  const child = spawn(process.execPath, [...process.execArgv, entry, 'ui', '--no-open'], {
    detached: true,
    stdio: 'ignore',
    windowsHide: true,
    env: { ...process.env, LOCALVAULT_HOME: ctx.home },
  });
  let exited = false;
  child.on('error', () => { exited = true; });
  child.on('exit', () => { exited = true; });
  child.unref();

  const deadline = Date.now() + MAX_WAIT_MS;
  while (Date.now() < deadline) {
    const l = liveLock(ctx);
    if (l) return l;
    if (exited) break;
    await new Promise((r) => setTimeout(r, POLL_MS));
  }
  throw new Error('UI did not start');
}

/** Tell the UI to open the pending entry. Never throws. */
export async function notifyPending(ctx: VaultContext, project: string, env: string, name: string): Promise<void> {
  if (process.env.NODE_ENV === 'test') return; // tests must not spawn a UI process
  try {
    const { port } = await ensureUi(ctx);
    await fetch(`http://127.0.0.1:${port}/internal/open-pending`, {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify({ project, env, name }),
      signal: AbortSignal.timeout(3000),
    });
  } catch {
    /* the entry is already pending in the vault; the UI is a convenience */
  }
}
