import { spawn, spawnSync } from 'node:child_process';
import { randomBytes } from 'node:crypto';
import { existsSync } from 'node:fs';
import { StringDecoder } from 'node:string_decoder';
import { Masker } from './mask.js';

export interface RunOptions {
  command: string;
  env: Record<string, string>;
  hidden: Record<string, string>;
  cwd?: string;
  timeoutSec?: number;
  /** Test seam: how long to wait for close after a kill (default KILL_GRACE_MS). Not exposed in CLI or MCP. */
  killGraceMs?: number;
  onStdout?: (s: string) => void;
  onStderr?: (s: string) => void;
}

export interface RunResult {
  stdout: string;
  stderr: string;
  exitCode: number | null;
  timedOut: boolean;
  truncated: boolean;
}

const OUTPUT_CAP = 200 * 1024;
const TRUNCATED_MARK = '\n[output truncated]';
const KILL_GRACE_MS = 5000;
const isWin = process.platform === 'win32';

type Which = (name: string) => string[];

function realWhich(name: string): string[] {
  const probe = spawnSync(isWin ? 'where' : 'which', [name], { encoding: 'utf8', windowsHide: true });
  if (probe.status !== 0) return [];
  return probe.stdout.split(/\r?\n/).map((l) => l.trim()).filter(Boolean);
}

/** On Windows, System32 / WindowsApps bash.exe is the WSL launcher, not a usable shell. */
function isWslLauncher(p: string, env: NodeJS.ProcessEnv): boolean {
  const low = p.toLowerCase().replace(/\//g, '\\');
  const sys = (env.SystemRoot || env.windir || 'C:\\Windows').toLowerCase().replace(/\//g, '\\');
  return low.startsWith(sys + '\\system32\\') || low.includes('\\windowsapps\\');
}

function findWindowsBash(env: NodeJS.ProcessEnv, which: Which, exists: (p: string) => boolean): string | null {
  const override = env.LOCALVAULT_SHELL;
  if (override && exists(override)) return override;

  for (const c of which('bash')) if (!isWslLauncher(c, env) && exists(c)) return c;

  // <Git>\cmd\git.exe -> <Git>\bin\bash.exe
  for (const g of which('git')) {
    const m = /^(.*)[\\/](?:cmd|bin|mingw64[\\/]bin)[\\/]git(?:\.exe)?$/i.exec(g);
    if (m) {
      const c = m[1] + '\\bin\\bash.exe';
      if (exists(c)) return c;
    }
  }

  const roots = [
    env.LOCALAPPDATA && env.LOCALAPPDATA + '\\Programs\\Git',
    env.ProgramFiles && env.ProgramFiles + '\\Git',
    env['ProgramFiles(x86)'] && env['ProgramFiles(x86)'] + '\\Git',
  ];
  for (const r of roots) {
    if (!r) continue;
    const c = r + '\\bin\\bash.exe';
    if (exists(c)) return c;
  }
  return null;
}

export function pickShell(
  env: NodeJS.ProcessEnv = process.env,
  which: Which = realWhich,
  exists: (p: string) => boolean = existsSync,
  platform: NodeJS.Platform = process.platform,
): { file: string; args: (cmd: string) => string[] } {
  if (platform === 'win32') {
    const bash = findWindowsBash(env, which, exists);
    if (bash) return { file: bash, args: (cmd) => ['-c', cmd] };
    return { file: env.ComSpec || 'cmd.exe', args: (cmd) => ['/d', '/s', '/c', cmd] };
  }
  const bash = which('bash')[0];
  if (bash) return { file: bash, args: (cmd) => ['-c', cmd] };
  return { file: '/bin/sh', args: (cmd) => ['-c', cmd] };
}

/** Join argv into one command line for the chosen shell. Multi-arg needs a POSIX shell. */
export function quoteForShell(args: string[], shell: { file: string }): string {
  if (args.length === 1) return args[0];
  if (/(^|[\\/])cmd(\.exe)?$/i.test(shell.file)) {
    throw new Error('pass the command as one quoted string (bash not found, using cmd.exe)');
  }
  return args
    .map((a) => (/^[A-Za-z0-9_\-.,:/=@%+]+$/.test(a) ? a : "'" + a.replace(/'/g, "'\\''") + "'"))
    .join(' ');
}

// MSYS children of Git Bash are not linked to bash.exe by Windows parentage, so
// taskkill /T from here misses them. Walk the MSYS process table (ps) instead.
// Git\bin\bash.exe is only a launcher for usr\bin\bash.exe, so child.pid ($1) is not
// in ps: the run's processes are also found by the LOCALVAULT_RUN_ID ($2) they
// inherit. ps does not list the children of native programs (npm's node -> cmd ->
// node), so taskkill /T runs on each match first, while those parent links are
// intact; kill -9 then gets the MSYS processes. The script's own processes are
// skipped. PATH and $SYSTEMROOT are used because neither may be on the caller's PATH.
const MSYS_KILL = `
PATH=/usr/bin:$PATH
tagged=$(grep -lsaF "LOCALVAULT_RUN_ID=$2" /proc/[0-9]*/environ | cut -d/ -f3 | tr '\\n' ' ')
matched=$(ps | awk -v w="$1" -v tagged="$tagged" -v self="$$" '
  BEGIN { n = split(tagged, a, " "); for (i = 1; i <= n; i++) root[a[i]] = 1 }
  NR > 1 { sub(/^[A-Z]/, ""); parent[$1] = $2; win[$1] = $4; if ($4 == w) root[$1] = 1 }
  END {
    for (pid in parent) {
      x = pid
      while ((x in parent) && !(x in root) && x != self) x = parent[x]
      if (x != self && (x in root) && pid + 0 > 0) print pid, win[pid]
    }
  }')
[ -n "$matched" ] || exit 0
flags=$(echo "$matched" | awk '$2 + 0 > 0 { printf " /PID %d", $2 }')
[ -z "$flags" ] || MSYS_NO_PATHCONV=1 "$SYSTEMROOT/System32/taskkill.exe" /T /F $flags >/dev/null 2>&1
echo "$matched" | awk '{ print $1 }' | xargs -r kill -9 2>/dev/null
true
`;

function killTree(pid: number | undefined, shellFile: string, runId: string): void {
  if (pid === undefined) return;
  try {
    if (!isWin) {
      process.kill(-pid, 'SIGKILL');
      return;
    }
    const taskkill = () =>
      spawn('taskkill', ['/pid', String(pid), '/T', '/F'], { stdio: 'ignore', windowsHide: true }).on('error', () => {});
    if (/bash/i.test(shellFile)) {
      spawn(shellFile, ['-c', MSYS_KILL, 'lv-kill', String(pid), runId], { stdio: 'ignore', windowsHide: true })
        .on('error', taskkill)
        .on('close', taskkill);
    } else {
      taskkill();
    }
  } catch {
    /* already gone */
  }
}

/** One output stream: UTF-8 decode -> mask -> cap -> callback. */
class StreamSink {
  private readonly decoder = new StringDecoder('utf8');
  private readonly masker: Masker;
  private text = '';
  truncated = false;
  private ended = false;

  constructor(hidden: Record<string, string>, private readonly cb?: (s: string) => void) {
    this.masker = new Masker(hidden);
  }

  write(chunk: Buffer): void {
    if (this.ended) return;
    this.accept(this.masker.push(this.decoder.write(chunk)));
  }

  end(): void {
    if (this.ended) return;
    this.accept(this.masker.push(this.decoder.end()) + this.masker.flush());
    this.ended = true; // nothing may re-enter the masker or callbacks after the flush
  }

  result(): string {
    return this.truncated ? this.text + TRUNCATED_MARK : this.text;
  }

  private accept(masked: string): void {
    if (!masked || this.truncated) return; // after the cap: keep draining, discard
    const room = OUTPUT_CAP - this.text.length;
    const piece = masked.length > room ? masked.slice(0, room) : masked;
    if (masked.length > room) this.truncated = true;
    this.text += piece;
    if (piece && this.cb) this.cb(piece);
  }
}

export function runCommand(o: RunOptions): Promise<RunResult> {
  const timeoutSec = Math.min(600, Math.max(1, o.timeoutSec ?? 120));
  const shell = pickShell();

  // Vault-unlocking material must never reach a child process.
  const childEnv: Record<string, string | undefined> = { ...process.env, ...o.env };
  delete childEnv.LOCALVAULT_PASSPHRASE;
  delete childEnv.LOCALVAULT_TEST_KEY;
  // Tags this run's process tree for the Windows kill script.
  const runId = randomBytes(8).toString('hex');
  if (isWin) childEnv.LOCALVAULT_RUN_ID = runId;

  return new Promise<RunResult>((resolve, reject) => {
    const child = spawn(shell.file, shell.args(o.command), {
      cwd: o.cwd,
      env: childEnv,
      stdio: ['ignore', 'pipe', 'pipe'],
      detached: !isWin,
      windowsHide: true,
    });

    const out = new StreamSink(o.hidden, o.onStdout);
    const err = new StreamSink(o.hidden, o.onStderr);
    let timedOut = false;
    let settled = false;
    let graceTimer: NodeJS.Timeout | undefined;

    const finish = (exitCode: number | null) => {
      if (settled) return;
      settled = true;
      clearTimeout(timer);
      if (graceTimer) clearTimeout(graceTimer);
      out.end();
      err.end();
      child.stdout.destroy();
      child.stderr.destroy();
      resolve({
        stdout: out.result(),
        stderr: err.result(),
        exitCode: timedOut ? null : exitCode,
        timedOut,
        truncated: out.truncated || err.truncated,
      });
    };

    child.stdout.on('data', (c: Buffer) => out.write(c));
    child.stderr.on('data', (c: Buffer) => err.write(c));

    // Never echo the error message: it can include the command/env context.
    child.on('error', (e: NodeJS.ErrnoException) => {
      if (settled) return;
      settled = true;
      clearTimeout(timer);
      reject(new Error(`failed to start shell${e.code ? ` (${e.code})` : ''}`));
    });

    child.on('close', (code) => finish(code));

    const timer = setTimeout(() => {
      timedOut = true;
      killTree(child.pid, shell.file, runId);
      graceTimer = setTimeout(() => finish(null), o.killGraceMs ?? KILL_GRACE_MS);
    }, timeoutSec * 1000);
  });
}
