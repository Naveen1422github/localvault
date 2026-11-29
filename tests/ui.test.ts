import { afterEach, beforeEach, describe, expect, it } from 'vitest';
import { existsSync, mkdtempSync, readFileSync, rmSync, statSync } from 'node:fs';
import { request } from 'node:http';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { memoryStore } from '../src/keystore.js';
import * as ops from '../src/ops.js';
import type { VaultContext } from '../src/paths.js';
import { initVault } from '../src/store.js';
import { startUi, type UiHandle } from '../src/ui/server.js';

let home: string;
let ctx: VaultContext;
let ui: UiHandle;
let opened: string[];
const J = { 'content-type': 'application/json' };

beforeEach(async () => {
  home = mkdtempSync(join(tmpdir(), 'lv-ui-'));
  ctx = { home, keystore: memoryStore() };
  await initVault(ctx);
  await ops.createProject(ctx, 'human', 'p');
  await ops.createEnv(ctx, 'human', 'p', 'base');
  await ops.createEnv(ctx, 'human', 'p', 'dev', 'base');
  await ops.setEntries(ctx, 'human', 'p', 'base', { SECRET: 'hunter2-secret' }, 'hidden');
  await ops.setEntries(ctx, 'human', 'p', 'dev', { PUBLIC: 'plain-value' }, 'visible');
  await ops.requestSecret(ctx, 'agent', 'p', 'dev', 'WANTED', 'for stripe');
  opened = [];
  ui = await startUi(ctx, { openBrowser: (u) => { opened.push(u); } });
});
afterEach(async () => {
  await ui.close();
  rmSync(home, { recursive: true, force: true });
});

const base = () => `http://127.0.0.1:${ui.port}`;

/** Raw request so we can set an arbitrary Host header. */
function raw(path: string, o: { method?: string; host?: string; headers?: Record<string, string>; body?: string } = {}) {
  return new Promise<{ status: number; body: string }>((resolve, reject) => {
    const req = request({
      host: '127.0.0.1', port: ui.port, path, method: o.method ?? 'GET',
      headers: { host: o.host ?? `127.0.0.1:${ui.port}`, ...o.headers },
    }, (res) => {
      let body = '';
      res.on('data', (c) => { body += c; });
      res.on('end', () => resolve({ status: res.statusCode ?? 0, body }));
    });
    req.on('error', reject);
    if (o.body) req.write(o.body);
    req.end();
  });
}

/** Redeem a fresh ticket; returns the auth header. */
async function login(h: UiHandle = ui): Promise<Record<string, string>> {
  const r = await fetch(`${base()}/api/session`, { method: 'POST', headers: J, body: JSON.stringify({ ticket: h.mintTicket() }) });
  return { 'x-lv-session': ((await r.json()) as { session: string }).session };
}

describe('ui server', () => {
  it('rejects foreign Host', async () => {
    expect((await raw('/', { host: 'evil.com' })).status).toBe(403);
    expect((await raw('/api/session', { method: 'POST', host: `evil.com:${ui.port}`, headers: J, body: JSON.stringify({ ticket: ui.mintTicket() }) })).status).toBe(403);
  });

  it('accepts localhost Host', async () => {
    expect((await raw('/', { host: `localhost:${ui.port}` })).status).toBe(200);
  });

  it('rejects missing or invalid session', async () => {
    expect((await fetch(`${base()}/api/state`)).status).toBe(401);
    expect((await fetch(`${base()}/api/state`, { headers: { 'x-lv-session': 'nope' } })).status).toBe(401);
  });

  it('never accepts a cookie as auth, and sets none', async () => {
    const h = await login();
    const sess = h['x-lv-session'];
    expect((await fetch(`${base()}/api/state`, { headers: { cookie: `lv_session=${sess}` } })).status).toBe(401);
    const page = await fetch(`${base()}/?o=${ui.mintTicket()}`);
    expect(page.headers.get('set-cookie')).toBeNull();
  });

  it('serves the page with security headers; GET and HEAD never redeem a ticket', async () => {
    const ticket = ui.mintTicket();
    const page = await fetch(`${base()}/?o=${ticket}`);
    expect(page.status).toBe(200);
    expect(page.headers.get('content-security-policy')).toContain("frame-ancestors 'none'");
    expect(page.headers.get('x-content-type-options')).toBe('nosniff');
    expect(page.headers.get('referrer-policy')).toBe('no-referrer');
    expect(page.headers.get('access-control-allow-origin')).toBeNull();
    expect(await page.text()).toContain('<title>localvault</title>');
    expect((await fetch(`${base()}/?o=${ticket}`, { method: 'HEAD' })).status).toBe(200);
    const r = await fetch(`${base()}/api/session`, { method: 'POST', headers: J, body: JSON.stringify({ ticket }) });
    expect(r.status).toBe(200);
  });

  it('redeeming a ticket mints a session; two tickets give two different sessions', async () => {
    const a = await login();
    const b = await login();
    expect(a['x-lv-session']).toMatch(/^[0-9a-f]{64}$/);
    expect(a['x-lv-session']).not.toBe(b['x-lv-session']);
    expect((await fetch(`${base()}/api/state`, { headers: a })).status).toBe(200);
    expect((await fetch(`${base()}/api/state`, { headers: b })).status).toBe(200);
  });

  it('a ticket is single-use: replay returns 409 and revokes the session it minted', async () => {
    const ticket = ui.mintTicket();
    const body = JSON.stringify({ ticket });
    const first = await fetch(`${base()}/api/session`, { method: 'POST', headers: J, body });
    const h = { 'x-lv-session': ((await first.json()) as { session: string }).session };
    expect((await fetch(`${base()}/api/state`, { headers: h })).status).toBe(200);
    expect((await fetch(`${base()}/api/session`, { method: 'POST', headers: J, body })).status).toBe(409);
    expect((await fetch(`${base()}/api/state`, { headers: h })).status).toBe(401);
  });

  it('rejects unknown and expired tickets', async () => {
    const bad = await fetch(`${base()}/api/session`, { method: 'POST', headers: J, body: JSON.stringify({ ticket: 'nope' }) });
    expect(bad.status).toBe(401);
    await ui.close();
    ui = await startUi(ctx, { ticketTtlMs: 30, openBrowser: () => {} });
    const t = ui.mintTicket();
    await new Promise((r) => setTimeout(r, 120));
    const r = await fetch(`${base()}/api/session`, { method: 'POST', headers: J, body: JSON.stringify({ ticket: t }) });
    expect(r.status).toBe(401);
  });

  it('/api/session needs JSON content-type', async () => {
    const r = await raw('/api/session', { method: 'POST', headers: { 'content-type': 'text/plain' }, body: JSON.stringify({ ticket: ui.mintTicket() }) });
    expect(r.status).toBe(415);
  });

  it('state never includes hidden values', async () => {
    const auth = await login();
    const r = await fetch(`${base()}/api/state?project=p&env=dev`, { headers: auth });
    expect(r.status).toBe(200);
    expect(r.headers.get('cache-control')).toBe('no-store');
    const text = await r.text();
    expect(text).not.toContain('hunter2-secret');
    const j = JSON.parse(text);
    expect(j.entries.find((e: { name: string }) => e.name === 'PUBLIC').value).toBe('plain-value');
    expect(j.entries.find((e: { name: string }) => e.name === 'SECRET').value).toBeUndefined();
    expect(j.pending).toEqual([{ project: 'p', env: 'dev', name: 'WANTED', note: 'for stripe' }]);
  });

  it('reveal returns value with a session, 401 without', async () => {
    const body = JSON.stringify({ project: 'p', env: 'dev', name: 'SECRET' });
    expect((await fetch(`${base()}/api/reveal`, { method: 'POST', headers: J, body })).status).toBe(401);
    const auth = await login();
    const r = await fetch(`${base()}/api/reveal`, { method: 'POST', headers: { ...J, ...auth }, body });
    expect(await r.json()).toEqual({ value: 'hunter2-secret' });
  });

  it('rejects non-JSON state-changing requests with 415', async () => {
    const auth = await login();
    const r = await fetch(`${base()}/api/reveal`, {
      method: 'POST', headers: { 'content-type': 'text/plain', ...auth },
      body: JSON.stringify({ project: 'p', env: 'dev', name: 'SECRET' }),
    });
    expect(r.status).toBe(415);
    const f = await fetch(`${base()}/api/projects`, {
      method: 'POST', headers: { 'content-type': 'application/x-www-form-urlencoded', ...auth }, body: 'project=x',
    });
    expect(f.status).toBe(415);
  });

  it('writes entries, fills pending, toggles visibility, deletes', async () => {
    const auth = await login();
    const post = (path: string, body: object, method = 'POST') =>
      fetch(`${base()}${path}`, { method, headers: { ...J, ...auth }, body: JSON.stringify(body) });
    expect((await post('/api/entries', { project: 'p', env: 'dev', name: 'NEW_ONE', value: 'v1' })).status).toBe(200);
    expect((await post('/api/fill', { project: 'p', env: 'dev', name: 'WANTED', value: 'filled-value' })).status).toBe(200);
    expect((await post('/api/visibility', { project: 'p', env: 'dev', name: 'PUBLIC', visibility: 'hidden' })).status).toBe(200);
    const st = await (await fetch(`${base()}/api/state?project=p&env=dev`, { headers: auth })).json();
    const by = (n: string) => st.entries.find((e: { name: string }) => e.name === n);
    expect(by('NEW_ONE').visibility).toBe('hidden');
    expect(by('WANTED').pending).toBe(false);
    expect(by('PUBLIC').value).toBeUndefined();
    expect(st.pending).toEqual([]);
    expect((await post('/api/entries', { project: 'p', env: 'dev', name: 'NEW_ONE' }, 'DELETE')).status).toBe(200);
    expect((await post('/api/entries', { project: 'p', env: 'dev', name: 'NEW_ONE' }, 'DELETE')).status).toBe(404);
    expect((await post('/api/projects', { project: 'q' })).status).toBe(200);
    expect((await post('/api/envs', { project: 'q', env: 'e1' })).status).toBe(200);
    expect((await post('/api/envs', { project: 'q', env: 'e1' }, 'DELETE')).status).toBe(200);
  });

  it('recovery-code returns a code', async () => {
    const auth = await login();
    const r = await fetch(`${base()}/api/recovery-code`, { method: 'POST', headers: { ...J, ...auth }, body: '{}' });
    expect(typeof (await r.json()).code).toBe('string');
  });

  it('ui.lock has port and pid only, never the token', () => {
    const lockPath = join(home, 'ui.lock');
    const text = readFileSync(lockPath, 'utf8');
    expect(JSON.parse(text)).toEqual({ port: ui.port, pid: process.pid });
    expect(text).not.toContain(ui.mintTicket());
    if (process.platform !== 'win32') expect(statSync(lockPath).mode & 0o777).toBe(0o600);
  });

  it('removes ui.lock on close', async () => {
    await ui.close();
    expect(existsSync(join(home, 'ui.lock'))).toBe(false);
  });

  it('open-pending returns no data, needs no token, checks Host and content-type', async () => {
    const r = await raw('/internal/open-pending', {
      method: 'POST', headers: J, body: JSON.stringify({ project: 'p', env: 'dev', name: 'bad name!' }),
    });
    expect(r.status).toBe(204);
    expect(r.body).toBe('');
    const bad = await raw('/internal/open-pending', {
      method: 'POST', host: 'evil.com', headers: J, body: JSON.stringify({ project: 'p', env: 'dev', name: 'X' }),
    });
    expect(bad.status).toBe(403);
    const form = await raw('/internal/open-pending', { method: 'POST', headers: { 'content-type': 'text/plain' }, body: '{}' });
    expect(form.status).toBe(415);
  });

  it('open-pending opens the browser at a ticket URL with the right hash, and is rate-limited', async () => {
    const send = () => raw('/internal/open-pending', {
      method: 'POST', headers: J, body: JSON.stringify({ project: 'p', env: 'dev', name: 'WANTED' }),
    });
    expect((await send()).status).toBe(204);
    expect((await send()).status).toBe(204);
    expect(opened).toHaveLength(1);
    expect(opened[0]).toMatch(new RegExp(String.raw`^http://127\.0\.0\.1:${ui.port}/\?o=[0-9a-f]+#pending/p/dev/WANTED$`));
    expect(opened[0]).not.toContain('t=');
    // the opened ticket redeems exactly once
    const ticket = /\?o=([0-9a-f]+)/.exec(opened[0])![1];
    const body = JSON.stringify({ ticket });
    expect((await fetch(`${base()}/api/session`, { method: 'POST', headers: J, body })).status).toBe(200);
    expect((await fetch(`${base()}/api/session`, { method: 'POST', headers: J, body })).status).toBe(409);
  });

  it('start with open:true opens a ticket URL', async () => {
    await ui.close();
    ui = await startUi(ctx, { open: true, openBrowser: (u) => { opened.push(u); } });
    expect(opened.at(-1)).toMatch(/\/\?o=[0-9a-f]+$/);
  });

  it('idle timeout closes the server and removes the lock', async () => {
    await ui.close();
    ui = await startUi(ctx, { idleMin: 0.002 });
    await new Promise((r) => setTimeout(r, 600));
    expect(existsSync(join(home, 'ui.lock'))).toBe(false);
    await expect(fetch(`${base()}/api/state`)).rejects.toThrow();
  });
});

describe('ui page source', () => {
  it('fills an inherited pending row in the env it comes from', () => {
    const html = readFileSync(new URL('../src/ui/index.html', import.meta.url), 'utf8');
    expect(html).toContain('fillBox(S.project, e.from, e.name)');
    expect(html).not.toContain('fillBox(S.project, S.env, e.name)');
  });
});
