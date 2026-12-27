import { describe, it, expect } from 'vitest';
import { spawnSync } from 'node:child_process';
import { mkdtempSync, readFileSync, rmSync } from 'node:fs';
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

describe('runCommand cleanup', () => {
  t('kills grandchildren on timeout (no orphan left running)', async () => {
    const marker = `lvtest-${Math.random().toString(36).slice(2)}`;
    const alive = () => spawnSync(pickShell().file, ['-c', `ps -ef 2>/dev/null | grep -c "[s]leep 31 # ${marker}"`], { encoding: 'utf8' }).stdout.trim();
    const r = await runCommand({ command: `sleep 31 # ${marker}\necho x`, env: {}, hidden: {}, timeoutSec: 1 });
    expect(r.timedOut).toBe(true);
    await new Promise((res) => setTimeout(res, 1000));
    expect(alive()).toBe('0');
  }, 20_000);

  t('resolves via close (not the grace path) when the tree is killed', async () => {
    const start = Date.now();
    await runCommand({ command: 'sleep 31; echo x', env: {}, hidden: {}, timeoutSec: 1, killGraceMs: 15_000 });
    expect(Date.now() - start).toBeLessThan(10_000);
  }, 20_000);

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
