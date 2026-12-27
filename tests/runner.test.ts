import { describe, it, expect } from 'vitest';
import { spawnSync } from 'node:child_process';
import { existsSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { pickShell, runCommand } from '../src/runner.js';

const picked = pickShell().file.toLowerCase();
const hasBash = picked.includes('bash') && !picked.includes('\\system32\\');
const t = hasBash ? it : it.skip;
if (!hasBash) console.warn('bash not found: runner tests are skipped');

describe('runCommand', () => {
  t('masks a hidden value in stdout', async () => {
    const r = await runCommand({ command: 'echo "$X"', env: { X: 'supersecret1' }, hidden: { X: 'supersecret1' } });
    expect(r.stdout.trim()).toBe('<X:masked>');
    expect(r.exitCode).toBe(0);
  });

  t('masks stderr', async () => {
    const r = await runCommand({ command: 'echo "$X" >&2', env: { X: 'supersecret1' }, hidden: { X: 'supersecret1' } });
    expect(r.stderr.trim()).toBe('<X:masked>');
    expect(r.stdout).toBe('');
  });

  t('does not leak LOCALVAULT_PASSPHRASE / LOCALVAULT_TEST_KEY to the child', async () => {
    const saved = [process.env.LOCALVAULT_PASSPHRASE, process.env.LOCALVAULT_TEST_KEY];
    process.env.LOCALVAULT_PASSPHRASE = 'pp-leak-check';
    process.env.LOCALVAULT_TEST_KEY = 'key-leak-check';
    try {
      const r = await runCommand({
        command: 'echo "[$LOCALVAULT_PASSPHRASE][$LOCALVAULT_TEST_KEY][$V]"', env: { V: 'ok' }, hidden: {},
      });
      expect(r.stdout.trim()).toBe('[][][ok]');
    } finally {
      for (const [k, v] of [['LOCALVAULT_PASSPHRASE', saved[0]], ['LOCALVAULT_TEST_KEY', saved[1]]] as const) {
        if (v === undefined) delete process.env[k]; else process.env[k] = v;
      }
    }
  });

  t('prints visible vars as-is', async () => {
    const r = await runCommand({ command: 'echo "$V"', env: { V: 'plainvalue' }, hidden: {} });
    expect(r.stdout.trim()).toBe('plainvalue');
  });

  t('injects special-char values exactly', async () => {
    const dir = mkdtempSync(join(tmpdir(), 'lv-run-'));
    try {
      const value = `mongodb+srv://u:p&q?x=$y"z'@h/`;
      const file = join(dir, 'out.txt').replace(/\\/g, '/');
      const r = await runCommand({ command: `printf '%s' "$X" > "${file}"`, env: { X: value }, hidden: { X: value } });
      expect(r.exitCode).toBe(0);
      expect(readFileSync(join(dir, 'out.txt'), 'utf8')).toBe(value);
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });

  t('passes the exit code through', async () => {
    const r = await runCommand({ command: 'exit 3', env: {}, hidden: {} });
    expect(r.exitCode).toBe(3);
    expect(r.timedOut).toBe(false);
  });

  t('times out and kills the process', async () => {
    const start = Date.now();
    const r = await runCommand({ command: 'sleep 5', env: {}, hidden: {}, timeoutSec: 1 });
    expect(r.timedOut).toBe(true);
    expect(r.exitCode).toBeNull();
    expect(Date.now() - start).toBeLessThan(7000);
  });

  t('caps output at 200 KB per stream', async () => {
    const r = await runCommand({
      command: `head -c 300000 /dev/zero | tr '\\0' 'a'`,
      env: {}, hidden: {},
    });
    expect(r.truncated).toBe(true);
    expect(r.stdout.endsWith('\n[output truncated]')).toBe(true);
    expect(r.stdout.length).toBeLessThan(200 * 1024 + 50);
  });

  t('streams masked text to callbacks', async () => {
    let seen = '';
    await runCommand({ command: 'echo "$X"', env: { X: 'supersecret1' }, hidden: { X: 'supersecret1' }, onStdout: (s) => { seen += s; } });
    expect(seen).toContain('<X:masked>');
    expect(seen).not.toContain('supersecret1');
  });
});

// On Windows, cover both <Git>\bin\bash.exe (a launcher) and <Git>\usr\bin\bash.exe (MSYS bash itself).
const gitRoot = process.platform === 'win32'
  ? /^(.*?)[\\/](?:usr[\\/])?bin[\\/]bash\.exe$/i.exec(pickShell().file)?.[1]
  : undefined;
const shells: (string | undefined)[] = gitRoot
  ? [join(gitRoot, 'bin', 'bash.exe'), join(gitRoot, 'usr', 'bin', 'bash.exe')].filter((p) => existsSync(p))
  : [undefined]; // default shell

/** Run fn with LOCALVAULT_SHELL set to the given shell, then restore it. */
async function withShell(shell: string | undefined, fn: (file: string) => Promise<void>): Promise<void> {
  const saved = process.env.LOCALVAULT_SHELL;
  if (shell) process.env.LOCALVAULT_SHELL = shell;
  try {
    await fn(pickShell().file);
  } finally {
    if (saved === undefined) delete process.env.LOCALVAULT_SHELL;
    else process.env.LOCALVAULT_SHELL = saved;
  }
}

// usr\bin\bash.exe started outside Git Bash does not have /usr/bin (sleep) on PATH.
const WITH_TOOLS = 'export PATH="/usr/bin:$PATH"; ';

// node -> shell (cmd.exe on Windows) -> node, as `npm run` does; the inner one prints its pid and
// stays up. A direct node child would die with its parent on Windows and prove nothing.
const NATIVE_TREE = `
const { spawn } = require('node:child_process');
if (process.argv[2] === 'inner') {
  console.log(process.pid);
  setTimeout(() => {}, 60000);
} else {
  const cmd = '"' + process.execPath + '" "' + __filename + '" inner';
  spawn(cmd, { stdio: 'inherit', shell: true });
}
`;

describe('runCommand cleanup', () => {
  for (const shell of shells) {
    const label = shell ?? 'default shell';

    t(`kills grandchildren on timeout (no orphan left running) [${label}]`, () => withShell(shell, async (file) => {
      const start = Date.now();
      const r = await runCommand({
        command: WITH_TOOLS + 'sleep 31 & echo $!; wait', env: {}, hidden: {}, timeoutSec: 3, killGraceMs: 15_000,
      });
      const elapsed = Date.now() - start;
      const pid = r.stdout.trim();
      expect(r.timedOut).toBe(true);
      expect(pid).toMatch(/^\d+$/);
      const alive = () => spawnSync(file, ['-c', `kill -0 ${pid}`], { windowsHide: true }).status;
      const deadline = Date.now() + 3000;
      let status = alive();
      while (status === 0 && Date.now() < deadline) {
        await new Promise((res) => setTimeout(res, 200));
        status = alive();
      }
      expect(status, `sleep (pid ${pid}) still alive`).toBeTypeOf('number');
      expect(status, `sleep (pid ${pid}) still alive`).not.toBe(0);
      expect(elapsed).toBeLessThan(10_000);
    }), 30_000);

    t(`resolves via close (not the grace path) when the tree is killed [${label}]`, () => withShell(shell, async () => {
      const start = Date.now();
      const r = await runCommand({
        command: WITH_TOOLS + 'sleep 31; echo x', env: {}, hidden: {}, timeoutSec: 1, killGraceMs: 15_000,
      });
      expect(r.timedOut).toBe(true);
      expect(Date.now() - start).toBeLessThan(10_000);
    }), 30_000);

    t(`kills a native process tree on timeout [${label}]`, () => withShell(shell, async (file) => {
      const dir = mkdtempSync(join(tmpdir(), 'lv-tree-'));
      let pid = 0;
      const alive = () => {
        try {
          process.kill(pid, 0);
          return true;
        } catch (e) {
          expect((e as NodeJS.ErrnoException).code).toBe('ESRCH');
          return false;
        }
      };
      try {
        const script = join(dir, 'tree.cjs');
        writeFileSync(script, NATIVE_TREE);
        const command = quoteForShell([process.execPath, script].map((p) => p.replace(/\\/g, '/')), { file }) + '; echo x';
        const start = Date.now();
        const r = await runCommand({ command, env: {}, hidden: {}, timeoutSec: 3, killGraceMs: 15_000 });
        const elapsed = Date.now() - start;
        expect(r.timedOut).toBe(true);
        expect(r.stdout.trim()).toMatch(/^\d+$/);
        pid = Number(r.stdout.trim());
        const deadline = Date.now() + 3000;
        while (alive() && Date.now() < deadline) await new Promise((res) => setTimeout(res, 200));
        expect(alive(), `inner node (pid ${pid}) still alive`).toBe(false);
        expect(elapsed).toBeLessThan(12_000);
      } finally {
        if (pid > 0) {
          try { process.kill(pid, 'SIGKILL'); } catch { /* already dead */ }
        }
        rmSync(dir, { recursive: true, force: true });
      }
    }), 40_000);
  }

  t('delivers nothing to callbacks after resolve', async () => {
    let after = false;
    let done = false;
    const p = runCommand({
      command: 'echo start; (sleep 1.5; echo late) & sleep 31',
      env: {}, hidden: {}, timeoutSec: 1,
      onStdout: (s) => { if (done && s.length) after = true; },
    }).then(() => { done = true; });
    await p;
    await new Promise((res) => setTimeout(res, 2000));
    expect(after).toBe(false);
  }, 20_000);
});

import { quoteForShell } from '../src/runner.js';

describe('quoteForShell', () => {
  const bash = { file: 'C:/Program Files/Git/bin/bash.exe' };
  const sh = { file: '/bin/sh' };
  const cmd = { file: 'C:/Windows/System32/cmd.exe' };
  const cmdBack = { file: 'C:\\Windows\\System32\\cmd.exe' };

  it('passes a single arg through on every shell', () => {
    for (const s of [bash, sh, cmd]) expect(quoteForShell(['echo "a b" | cat'], s)).toBe('echo "a b" | cat');
  });

  it('POSIX-quotes multiple args for bash and sh', () => {
    for (const s of [bash, sh]) {
      expect(quoteForShell(['printf', '%s', 'a b', "it's"], s)).toBe(String.raw`printf %s 'a b' 'it'\''s'`);
    }
  });

  it('refuses multiple args for cmd.exe', () => {
    expect(() => quoteForShell(['echo', 'hi'], cmd)).toThrow(/one quoted string/);
    expect(() => quoteForShell(['echo', 'hi'], cmdBack)).toThrow(/one quoted string/);
  });
});
