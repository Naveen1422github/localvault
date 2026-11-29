import { describe, it, expect, beforeEach, afterEach, vi } from 'vitest';
import { mkdtempSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { Client } from '@modelcontextprotocol/sdk/client/index.js';
import { InMemoryTransport } from '@modelcontextprotocol/sdk/inMemory.js';
import { memoryStore } from '../src/keystore.js';
import type { VaultContext } from '../src/paths.js';
import { initVault } from '../src/store.js';
import * as ops from '../src/ops.js';
import { pickShell } from '../src/runner.js';
import { createMcpServer } from '../src/mcp.js';

const notify = vi.hoisted(() => vi.fn(async () => {}));
vi.mock('../src/ui/notify.js', () => ({ notifyPending: notify }));

const HIDDEN = 'hiddenvalue-XYZ-123';
const HIDDEN2 = 'another-secret-987';
const hasBash = pickShell().file.toLowerCase().includes('bash');
const t = hasBash ? it : it.skip;

let home: string;
let ctx: VaultContext;
let client: Client;
const seen: string[] = [];

async function call(name: string, args: Record<string, unknown> = {}) {
  const r = (await client.callTool({ name, arguments: args })) as {
    isError?: boolean; content: { type: string; text: string }[];
  };
  expect(r.content).toHaveLength(1);
  expect(r.content[0].type).toBe('text');
  const text = r.content[0].text;
  seen.push(text);
  return { isError: r.isError === true, text };
}

beforeEach(async () => {
  home = mkdtempSync(join(tmpdir(), 'lv-mcp-'));
  ctx = { home, keystore: memoryStore() };
  await initVault(ctx);
  await ops.createProject(ctx, 'human', 'p');
  await ops.createEnv(ctx, 'human', 'p', 'dev');
  await ops.setEntries(ctx, 'human', 'p', 'dev', { SECRET: HIDDEN, SECRET2: HIDDEN2 }, 'hidden');
  await ops.setEntries(ctx, 'human', 'p', 'dev', { PLAIN: 'plainvalue' }, 'visible');
  const [ct, st] = InMemoryTransport.createLinkedPair();
  await createMcpServer(ctx).connect(st);
  client = new Client({ name: 't', version: '0' });
  await client.connect(ct);
  notify.mockClear();
});
afterEach(async () => {
  // every tool result in the test, including errors, must be free of hidden values
  for (const text of seen) {
    expect(text).not.toContain(HIDDEN);
    expect(text).not.toContain(HIDDEN2);
  }
  seen.length = 0;
  await client.close();
  rmSync(home, { recursive: true, force: true });
});

describe('mcp server', () => {
  it('exposes exactly the 8 tools', async () => {
    const { tools } = await client.listTools();
    expect(tools.map((x) => x.name).sort()).toEqual([
      'create_env', 'create_project', 'list_entries', 'list_envs', 'list_projects',
      'request_secret', 'run_command', 'set_visible',
    ]);
  });

  it('lists projects and envs', async () => {
    expect(JSON.parse((await call('list_projects')).text)).toEqual(['p']);
    expect(JSON.parse((await call('list_envs', { project: 'p' })).text)).toEqual([{ name: 'dev' }]);
  });

  it('list_entries carries no hidden value', async () => {
    const r = await call('list_entries', { project: 'p', env: 'dev' });
    expect(r.isError).toBe(false);
    const rows = JSON.parse(r.text) as { name: string; value?: string }[];
    expect(rows.find((x) => x.name === 'PLAIN')?.value).toBe('plainvalue');
    expect(rows.find((x) => x.name === 'SECRET')?.value).toBeUndefined();
  });

  t('run_command masks hidden output and reports result fields', async () => {
    const r = await call('run_command', { project: 'p', env: 'dev', command: 'echo "$SECRET $PLAIN"; echo "$SECRET2" >&2' });
    expect(r.isError).toBe(false);
    const j = JSON.parse(r.text);
    expect(j.stdout.trim()).toBe('<SECRET:masked> plainvalue');
    expect(j.stderr.trim()).toBe('<SECRET2:masked>');
    expect(j).toMatchObject({ exitCode: 0, timedOut: false, truncated: false });
    expect(Object.keys(j).sort()).toEqual(['exitCode', 'stderr', 'stdout', 'timedOut', 'truncated']);
  });

  it('run_command with a pending entry is an error', async () => {
    await call('request_secret', { project: 'p', env: 'dev', name: 'WANTED' });
    const r = await call('run_command', { project: 'p', env: 'dev', command: 'true' });
    expect(r.isError).toBe(true);
    expect(r.text).toContain('pending');
  });

  it('set_visible writes visible entries as agent', async () => {
    const r = await call('set_visible', { project: 'p', env: 'dev', entries: { NEW_ONE: 'v1' } });
    expect(r.isError).toBe(false);
    const rows = JSON.parse((await call('list_entries', { project: 'p', env: 'dev' })).text);
    expect(rows.find((x: { name: string }) => x.name === 'NEW_ONE')).toMatchObject({ visibility: 'visible', value: 'v1' });
  });

  it('set_visible on a hidden entry is an error', async () => {
    const r = await call('set_visible', { project: 'p', env: 'dev', entries: { SECRET: 'overwrite' } });
    expect(r.isError).toBe(true);
    expect(r.text).toContain('hidden');
  });

  it('request_secret creates a pending entry and notifies', async () => {
    const r = await call('request_secret', { project: 'p', env: 'dev', name: 'API_KEY', note: 'for x' });
    expect(r.isError).toBe(false);
    expect(notify).toHaveBeenCalledWith(ctx, 'p', 'dev', 'API_KEY');
    const rows = JSON.parse((await call('list_entries', { project: 'p', env: 'dev' })).text);
    expect(rows.find((x: { name: string }) => x.name === 'API_KEY')).toMatchObject({ pending: true });
  });

  it('request_secret on an existing hidden entry is an error and does not notify', async () => {
    const r = await call('request_secret', { project: 'p', env: 'dev', name: 'SECRET' });
    expect(r.isError).toBe(true);
    expect(notify).not.toHaveBeenCalled();
  });

  it('create_project and create_env (with extends)', async () => {
    expect((await call('create_project', { project: 'q' })).isError).toBe(false);
    expect((await call('create_env', { project: 'q', env: 'a' })).isError).toBe(false);
    expect((await call('create_env', { project: 'q', env: 'b', extends: 'a' })).isError).toBe(false);
    expect(JSON.parse((await call('list_envs', { project: 'q' })).text)).toEqual([{ name: 'a' }, { name: 'b', extends: 'a' }]);
  });

  it('VaultError messages come back as isError; unknown project', async () => {
    const r = await call('list_entries', { project: 'nope', env: 'dev' });
    expect(r.isError).toBe(true);
    expect(r.text.length).toBeGreaterThan(0);
    expect((await call('create_project', { project: 'p' })).isError).toBe(true);
  });

  it('non-VaultError becomes a generic message', async () => {
    // fresh server whose ctx.home is unusable would be VaultError-or-not; force a plain Error via a poisoned ctx
    const bad = { home, keystore: { get: () => { throw new Error(`boom ${HIDDEN}`); } } } as unknown as VaultContext;
    const [ct, st] = InMemoryTransport.createLinkedPair();
    await createMcpServer(bad).connect(st);
    const c2 = new Client({ name: 't2', version: '0' });
    await c2.connect(ct);
    const r = (await c2.callTool({ name: 'list_projects', arguments: {} })) as { isError?: boolean; content: { text: string }[] };
    await c2.close();
    expect(r.isError).toBe(true);
    expect(r.content[0].text).toBe('internal error');
  });
});
