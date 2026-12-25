import { randomBytes, timingSafeEqual } from 'node:crypto';
import { readFileSync, rmSync, writeFileSync } from 'node:fs';
import { createServer, type IncomingMessage, type Server, type ServerResponse } from 'node:http';
import { join } from 'node:path';
import { openBrowser } from '../browser.js';
import { VaultError } from '../errors.js';
import { isValidName, type Visibility } from '../model.js';
import * as ops from '../ops.js';
import { STRUCT_NAME_RE } from '../ops.js';
import type { VaultContext } from '../paths.js';
import { newRecoverySlot, withVault } from '../store.js';

export interface UiHandle {
  port: number;
  /** Plain page address; carries no credential. */
  url: string;
  /** Mint a one-time sign-in ticket (what the browser is opened with). */
  mintTicket(): string;
  close(): Promise<void>;
}

const ACTOR = 'human' as const;
const SESSION_HEADER = 'x-lv-session';
const MAX_BODY = 256 * 1024;
const OPEN_INTERVAL_MS = 1000;
const TICKET_TTL_MS = 10_000;
const CONSUMED_KEEP_MS = 10 * 60_000;

const PAGE_CSP =
  "default-src 'self'; script-src 'self' 'unsafe-inline'; style-src 'self' 'unsafe-inline'; connect-src 'self'; frame-ancestors 'none'";

function statusFor(e: VaultError): number {
  switch (e.code) {
    case 'not_found': return 404;
    case 'exists': case 'has_children': case 'cycle': return 409;
    case 'forbidden': return 403;
    case 'no_key': case 'locked': case 'newer_format': case 'bad_file': return 503;
    default: return 400;
  }
}

class HttpError extends Error {
  constructor(public status: number, message: string) { super(message); }
}

function safeEqual(a: string, b: string): boolean {
  const x = Buffer.from(a);
  const y = Buffer.from(b);
  return x.length === y.length && timingSafeEqual(x, y);
}

function readBody(req: IncomingMessage): Promise<Record<string, unknown>> {
  return new Promise((resolve, reject) => {
    const chunks: Buffer[] = [];
    let size = 0;
    req.on('data', (c: Buffer) => {
      size += c.length;
      if (size > MAX_BODY) { reject(new HttpError(413, 'body too large')); req.destroy(); return; }
      chunks.push(c);
    });
    req.on('end', () => {
      if (size === 0) return resolve({});
      try {
        const v: unknown = JSON.parse(Buffer.concat(chunks).toString('utf8'));
        if (v && typeof v === 'object' && !Array.isArray(v)) resolve(v as Record<string, unknown>);
        else reject(new HttpError(400, 'body must be a JSON object'));
      } catch {
        reject(new HttpError(400, 'invalid JSON'));
      }
    });
    req.on('error', reject);
  });
}

function str(b: Record<string, unknown>, key: string): string {
  const v = b[key];
  if (typeof v !== 'string') throw new VaultError('invalid_input', `${key} must be a string`);
  return v;
}

function vis(b: Record<string, unknown>): Visibility {
  const v = b.visibility;
  if (v !== 'visible' && v !== 'hidden') throw new VaultError('invalid_input', "visibility must be 'visible' or 'hidden'");
  return v;
}

export async function startUi(
  ctx: VaultContext,
  opts: { port?: number; open?: boolean; idleMin?: number; ticketTtlMs?: number; openBrowser?: (url: string) => void } = {},
): Promise<UiHandle> {
  const open = opts.openBrowser ?? openBrowser;
  const ticketTtl = opts.ticketTtlMs ?? TICKET_TTL_MS;
  const page = readFileSync(new URL('./index.html', import.meta.url));
  const lockPath = join(ctx.home, 'ui.lock');
  const idleMs = (opts.idleMin ?? 30) * 60_000;
  // One-time sign-in tickets (in the browser's argv, so short-lived and single-use). Redeeming one mints a
  // brand-new session secret; a replayed ticket revokes the session it minted. No cookies, no master token.
  const tickets = new Map<string, { exp: number; session?: string }>();
  const sessions = new Set<string>();
  let port = 0;
  let lastOpen = 0;
  let idleTimer: NodeJS.Timeout | undefined;
  let closing: Promise<void> | undefined;

  const hostOk = (h: string | undefined) => h === `127.0.0.1:${port}` || h === `localhost:${port}`;

  const authed = (req: IncomingMessage): boolean => {
    const h = req.headers[SESSION_HEADER];
    if (typeof h !== 'string' || !h) return false;
    let ok = false;
    for (const s of sessions) if (safeEqual(h, s)) ok = true;
    return ok;
  };

  const mintTicket = (): string => {
    const t = randomBytes(24).toString('hex');
    const now = Date.now();
    for (const [k, v] of tickets) if (v.exp + CONSUMED_KEEP_MS < now) tickets.delete(k);
    tickets.set(t, { exp: now + ticketTtl });
    return t;
  };

  /** 200 {session} | 409 replay (session revoked) | 401 unknown or expired. */
  const redeem = (t: string): { status: number; session?: string } => {
    const rec = tickets.get(t);
    if (!rec) return { status: 401 };
    if (rec.session !== undefined) {
      sessions.delete(rec.session);
      return { status: 409 };
    }
    if (rec.exp < Date.now()) { tickets.delete(t); return { status: 401 }; }
    rec.session = randomBytes(32).toString('hex');
    sessions.add(rec.session);
    return { status: 200, session: rec.session };
  };

  const armIdle = () => {
    if (idleTimer) clearTimeout(idleTimer);
    idleTimer = setTimeout(() => { void close(); }, idleMs);
    idleTimer.unref();
  };

  const send = (res: ServerResponse, status: number, body?: unknown, headers: Record<string, string> = {}) => {
    const h: Record<string, string> = {
      'X-Content-Type-Options': 'nosniff', 'Referrer-Policy': 'no-referrer', ...headers,
    };
    if (body === undefined) { res.writeHead(status, h); res.end(); return; }
    h['Content-Type'] = 'application/json; charset=utf-8';
    h['Cache-Control'] = 'no-store';
    res.writeHead(status, h);
    res.end(JSON.stringify(body));
  };

  async function state(url: URL) {
    const reqProject = url.searchParams.get('project') ?? '';
    const reqEnv = url.searchParams.get('env') ?? '';
    const s = await withVault(ctx, (d) => {
      const projects = Object.keys(d.projects);
      const project = projects.includes(reqProject) ? reqProject : (projects[0] ?? '');
      const envs = project
        ? Object.entries(d.projects[project].envs).map(([name, e]) => ({ name, extends: e.extends }))
        : [];
      const env = envs.some((e) => e.name === reqEnv) ? reqEnv : (envs[0]?.name ?? '');
      const pending: { project: string; env: string; name: string; note?: string }[] = [];
      for (const [pn, p] of Object.entries(d.projects)) {
        for (const [en, e] of Object.entries(p.envs)) {
          for (const [name, entry] of Object.entries(e.entries)) {
            if (entry.pending) {
              pending.push({ project: pn, env: en, name, ...(entry.note !== undefined ? { note: entry.note } : {}) });
            }
          }
        }
      }
      return { projects, project, envs, env, pending };
    });
    const entries = s.project && s.env ? await ops.listEntries(ctx, s.project, s.env) : [];
    return { ...s, entries, dataDir: ctx.home };
  }

  async function api(req: IncomingMessage, url: URL): Promise<unknown> {
    const m = req.method;
    const p = url.pathname;
    if (p === '/api/state' && m === 'GET') return state(url);
    if (m !== 'POST' && m !== 'DELETE') throw new HttpError(405, 'method not allowed');
    const b = await readBody(req);
    const project = () => str(b, 'project');
    const env = () => str(b, 'env');
    const name = () => str(b, 'name');
    if (p === '/api/entries' && m === 'POST') {
      await ops.setEntries(ctx, ACTOR, project(), env(), { [name()]: str(b, 'value') },
        b.visibility === undefined ? undefined : vis(b));
      return {};
    }
    if (p === '/api/entries' && m === 'DELETE') { await ops.deleteEntry(ctx, ACTOR, project(), env(), name()); return {}; }
    if (p === '/api/fill' && m === 'POST') {
      await ops.fillSecret(ctx, ACTOR, project(), env(), name(), str(b, 'value'));
      return {};
    }
    if (p === '/api/visibility' && m === 'POST') {
      await ops.setVisibility(ctx, ACTOR, project(), env(), name(), vis(b));
      return {};
    }
    if (p === '/api/reveal' && m === 'POST') return { value: await ops.revealValue(ctx, ACTOR, project(), env(), name()) };
    if (p === '/api/envs' && m === 'POST') {
      await ops.createEnv(ctx, ACTOR, project(), env(), typeof b.extends === 'string' && b.extends ? b.extends : undefined);
      return {};
    }
    if (p === '/api/envs' && m === 'DELETE') { await ops.deleteEnv(ctx, ACTOR, project(), env()); return {}; }
    if (p === '/api/projects' && m === 'POST') { await ops.createProject(ctx, ACTOR, project()); return {}; }
    if (p === '/api/recovery-code' && m === 'POST') return { code: await newRecoverySlot(ctx) };
    throw new HttpError(404, 'not found');
  }

  function openPending(body: Record<string, unknown>): void {
    const now = Date.now();
    if (now - lastOpen < OPEN_INTERVAL_MS) return;
    const { project, env, name } = body;
    if (typeof project !== 'string' || typeof env !== 'string' || typeof name !== 'string') return;
    if (!STRUCT_NAME_RE.test(project) || !STRUCT_NAME_RE.test(env) || !isValidName(name)) return;
    lastOpen = now;
    open(`http://127.0.0.1:${port}/?o=${mintTicket()}#pending/${project}/${env}/${name}`);
  }

  const handler = async (req: IncomingMessage, res: ServerResponse): Promise<void> => {
    if (!hostOk(req.headers.host)) return send(res, 403, { error: 'forbidden host' });
    const url = new URL(req.url ?? '/', `http://127.0.0.1:${port}`);
    const m = req.method ?? 'GET';
    const p = url.pathname;

    if (m !== 'GET' && m !== 'HEAD') {
      if (!/^application\/json\s*(;|$)/i.test(req.headers['content-type'] ?? '')) {
        return send(res, 415, { error: 'content-type must be application/json' });
      }
    }

    if (p === '/internal/open-pending') {
      if (m !== 'POST') return send(res, 405, { error: 'method not allowed' });
      try { openPending(await readBody(req)); } catch { /* always 204 */ }
      return send(res, 204);
    }

    if (p === '/' && (m === 'GET' || m === 'HEAD')) {
      // The page holds no secret; it redeems its own ticket via POST /api/session. GET/HEAD never redeem.
      res.writeHead(200, {
        'Content-Type': 'text/html; charset=utf-8',
        'Content-Security-Policy': PAGE_CSP,
        'X-Content-Type-Options': 'nosniff',
        'Referrer-Policy': 'no-referrer',
        'Cache-Control': 'no-store',
      });
      res.end(m === 'HEAD' ? undefined : page);
      return;
    }

    if (p === '/api/session') {
      if (m !== 'POST') return send(res, 405, { error: 'method not allowed' });
      let ticket: unknown;
      try { ticket = (await readBody(req)).ticket; } catch { return send(res, 400, { error: 'bad request' }); }
      const r = typeof ticket === 'string' ? redeem(ticket) : { status: 401 };
      if (r.status === 200) { armIdle(); return send(res, 200, { session: r.session }); }
      return send(res, r.status, { error: r.status === 409 ? 'ticket already used; session revoked' : 'invalid or expired ticket' });
    }

    if (p.startsWith('/api/')) {
      if (!authed(req)) return send(res, 401, { error: 'not signed in' });
      armIdle();
      try {
        return send(res, 200, await api(req, url));
      } catch (e) {
        if (e instanceof HttpError) return send(res, e.status, { error: e.message });
        if (e instanceof VaultError) return send(res, statusFor(e), { error: e.message, code: e.code });
        return send(res, 500, { error: 'internal error' });
      }
    }
    return send(res, 404, { error: 'not found' });
  };

  const server: Server = createServer((req, res) => {
    handler(req, res).catch(() => {
      if (!res.headersSent) send(res, 500, { error: 'internal error' });
      else res.destroy();
    });
  });
  await new Promise<void>((resolve, reject) => {
    server.once('error', reject);
    server.listen(opts.port ?? 0, '127.0.0.1', () => resolve());
  });
  port = (server.address() as { port: number }).port;

  writeFileSync(lockPath, JSON.stringify({ port, pid: process.pid }), { mode: 0o600 });
  armIdle();

  function close(): Promise<void> {
    closing ??= new Promise<void>((resolve) => {
      if (idleTimer) clearTimeout(idleTimer);
      try {
        const l = JSON.parse(readFileSync(lockPath, 'utf8')) as { pid?: number };
        if (l.pid === process.pid) rmSync(lockPath, { force: true });
      } catch { /* already gone */ }
      server.close(() => resolve());
      server.closeAllConnections();
    });
    return closing;
  }

  if (opts.open) open(`http://127.0.0.1:${port}/?o=${mintTicket()}`);
  return { port, url: `http://127.0.0.1:${port}/`, mintTicket, close };
}
