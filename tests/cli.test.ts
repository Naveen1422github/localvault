import { describe, it, expect, beforeEach, afterEach } from 'vitest';
import { spawnSync } from 'node:child_process';
import { mkdtempSync, readFileSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { memoryStore } from '../src/keystore.js';
import { createEnv, createProject, setEntries, requestSecret } from '../src/ops.js';
import { pickShell } from '../src/runner.js';
import { initVault } from '../src/store.js';
import type { VaultContext } from '../src/paths.js';

const hasBash = pickShell().file.toLowerCase().includes('bash');
const runIt = hasBash ? it : it.skip;

let home: string;
let ctx: VaultContext;
let keyB64: string;

function lv(...args: string[]) {
  const r = spawnSync(process.execPath, ['--import', 'tsx', 'src/cli.ts', ...args], {
    encoding: 'utf8',
    env: {
      ...process.env,
      NODE_ENV: 'test',
      LOCALVAULT_HOME: home,
      LOCALVAULT_TEST_KEY: keyB64,
      LOCALVAULT_ACTOR: 'agent',
    },
    timeout: 60_000,
  });
  return { code: r.status, out: r.stdout, err: r.stderr };
}

beforeEach(async () => {
  home = mkdtempSync(join(tmpdir(), 'lv-cli-'));
  const keystore = memoryStore();
  ctx = { home, keystore };
  await initVault(ctx); // generates the data key and stores it in the keystore
  keyB64 = (await keystore.get())!.toString('base64');
  await createProject(ctx, 'human', 'app');
  await createEnv(ctx, 'human', 'app', 'dev');
  await setEntries(ctx, 'human', 'app', 'dev', { SECRET_KEY: 'topsecret-value-1' }, 'hidden');
  await setEntries(ctx, 'human', 'app', 'dev', { PLAIN: 'visible-value' }, 'visible');
});

afterEach(() => rmSync(home, { recursive: true, force: true }));

describe('lv cli', { timeout: 20000 }, () => {
  it('ls shows <hidden> and visible values', () => {
    const r = lv('ls', '-p', 'app', '-e', 'dev');
    expect(r.code).toBe(0);
    expect(r.out).toContain('SECRET_KEY = <hidden>');
    expect(r.out).toContain('PLAIN = visible-value');
    expect(r.out).not.toContain('topsecret-value-1');
  });

  it('--version prints the package version and exits 0', () => {
    const { version } = JSON.parse(readFileSync('package.json', 'utf8')) as { version: string };
    expect(lv('--version')).toMatchObject({ code: 0, out: version + '\n' });
  });

  runIt('--version after -- goes to the child command', () => {
    expect(lv('run', '-p', 'app', '-e', 'dev', '--', 'node', '--version').out.trim()).toBe(process.version);
  });

  it('ls marks pending and inherited rows', async () => {
    await createEnv(ctx, 'human', 'app', 'staging', 'dev');
    await requestSecret(ctx, 'agent', 'app', 'staging', 'NEEDED');
    const r = lv('ls', '-p', 'app', '-e', 'staging');
    expect(r.out).toContain('NEEDED = <pending>');
    expect(r.out).toContain('PLAIN = visible-value  (from dev)');
  });

  runIt('run masks hidden values and exits with the child code', () => {
    const r = lv('run', '-p', 'app', '-e', 'dev', '--', 'echo "$SECRET_KEY"; exit 3');
    expect(r.out.trim()).toBe('<SECRET_KEY:masked>');
    expect(r.code).toBe(3);
  });

  runIt('run fails with pending entries', async () => {
    await requestSecret(ctx, 'agent', 'app', 'dev', 'NEEDED');
    const r = lv('run', '-p', 'app', '-e', 'dev', '--', 'echo hi');
    expect(r.code).toBe(1);
    expect(r.err).toContain('lv: pending: NEEDED (fill it in the UI)');
  });

  it('set on a hidden name as agent exits 1 forbidden', () => {
    const r = lv('set', '-p', 'app', '-e', 'dev', 'SECRET_KEY=x');
    expect(r.code).toBe(1);
    expect(r.err).toMatch(/^lv: .*hidden/);
  });

  it('set as agent stores a visible entry', () => {
    expect(lv('set', '-p', 'app', '-e', 'dev', 'NEWV=abc=def').code).toBe(0);
    expect(lv('ls', '-p', 'app', '-e', 'dev').out).toContain('NEWV = abc=def');
  });

  it('recover as agent exits 1', () => {
    const r = lv('recover');
    expect(r.code).toBe(1);
    expect(r.err).toContain('lv:');
  });

  it('import is owner-only: agent exits 1 for both sources', () => {
    const a = lv('import', 'doppler', '-p', 'app');
    expect(a.code).toBe(1);
    expect(a.err).toMatch(/owner/);
    expect(lv('import', 'dotenv', 'x.env', '-p', 'app', '-e', 'dev').code).toBe(1);
  });

  it('init as agent exits 1', () => {
    expect(lv('init').code).toBe(1);
  });

  it('request as agent prints the waiting line without a token', () => {
    const r = lv('request', '-p', 'app', '-e', 'dev', 'API_TOKEN');
    expect(r.code).toBe(0);
    expect(r.out.trim()).toBe('Requested API_TOKEN — waiting for the owner to fill it in the localvault UI.');
    expect(r.out).not.toContain('t=');
    expect(lv('ls', '-p', 'app', '-e', 'dev').out).toContain('API_TOKEN = <pending>');
  });

  runIt('run times out with exit 1 and a message', () => {
    const r = lv('run', '-p', 'app', '-e', 'dev', '--timeout', '1', '--', 'sleep 30');
    expect(r.code).toBe(1);
    expect(r.err).toContain('lv: timed out after 1s');
  });

  runIt('run quotes multiple args under bash', () => {
    const r = lv('run', '-p', 'app', '-e', 'dev', '--', 'printf', '%s', 'a b');
    expect(r.out).toBe('a b');
    expect(r.code).toBe(0);
  });

  it('agent set --hidden still stores a visible entry', () => {
    expect(lv('set', '-p', 'app', '-e', 'dev', '--hidden', 'AGENTV=zzzzzzzz').code).toBe(0);
    expect(lv('ls', '-p', 'app', '-e', 'dev').out).toContain('AGENTV = zzzzzzzz');
  });

  it('set --visible is accepted for agents', () => {
    expect(lv('set', '-p', 'app', '-e', 'dev', '--visible', 'AGENTW=abc').code).toBe(0);
  });

  it('set --hidden with --visible is a usage error', () => {
    expect(lv('set', '-p', 'app', '-e', 'dev', '--hidden', '--visible', 'A=b').code).toBe(2);
  });

  it('init as agent prints no recovery code', () => {
    const r = lv('init');
    expect(r.code).toBe(1);
    expect(r.out).not.toMatch(/[A-Z0-9]{4,}-[A-Z0-9]{4,}/i);
    expect(r.out).not.toMatch(/recovery code/i);
  });

  it('agent request writes nothing to stderr', () => {
    expect(lv('request', '-p', 'app', '-e', 'dev', 'QUIET').err).toBe('');
  });

  it('usage errors exit 2', () => {
    expect(lv('ls').code).toBe(2);
  });

  it('lists projects and envs; creates env and project', () => {
    expect(lv('projects').out).toContain('app');
    expect(lv('env', 'create', 'prod', '-p', 'app', '--extends', 'dev').code).toBe(0);
    expect(lv('envs', '-p', 'app').out).toContain('prod (extends dev)');
    expect(lv('project', 'create', 'other').code).toBe(0);
    expect(lv('rm', 'PLAIN', '-p', 'app', '-e', 'dev').code).toBe(1); // agents may not delete
  });
});
