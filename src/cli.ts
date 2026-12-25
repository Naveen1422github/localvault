#!/usr/bin/env node
import { realpathSync } from 'node:fs';
import { createInterface } from 'node:readline';
import { fileURLToPath } from 'node:url';
import { Command, CommanderError, Option } from 'commander';
import { VaultError } from './errors.js';
import type { Actor } from './model.js';
import {
  createEnv, createProject, deleteEntry, deleteEnv, listEntries, listEnvs, listProjects,
  renameEnv, requestSecret, resolveForRun, setEntries, setExtends,
} from './ops.js';
import { defaultContext, type VaultContext } from './paths.js';
import { importDoppler } from './importers/doppler.js';
import { importDotenv } from './importers/dotenv.js';
import { pickShell, quoteForShell, runCommand } from './runner.js';
import { humanRequest } from './request.js';
import { startMcp } from './mcp.js';
import { hasPassphraseSlot, initVault, recoverVault, vaultExists } from './store.js';
import { notifyPending } from './ui/notify.js';
import { startUi } from './ui/server.js';
import { VERSION } from './version.js';
import { CLAUDE_DENY_RULES, applyClaude, claudeMcpCommand, defaultClaudeSettingsPath, realRunner } from './setup/claude.js';

export function detectActor(): Actor {
  const tty = Boolean(process.stdin.isTTY && process.stdout.isTTY);
  return tty && process.env.LOCALVAULT_ACTOR !== 'agent' ? 'human' : 'agent';
}

/** Read a line from the terminal without echoing it. */
function promptHidden(prompt: string): Promise<string> {
  return new Promise((resolve, reject) => {
    const stdin = process.stdin;
    if (!stdin.isTTY) {
      reject(new VaultError('forbidden', 'No terminal available for input'));
      return;
    }
    process.stderr.write(prompt);
    let buf = '';
    stdin.setRawMode(true);
    stdin.resume();
    stdin.setEncoding('utf8');
    const done = (fn: () => void) => {
      stdin.setRawMode(false);
      stdin.pause();
      stdin.removeListener('data', onData);
      process.stderr.write('\n');
      fn();
    };
    const onData = (chunk: string) => {
      for (const ch of chunk) {
        if (ch === '\r' || ch === '\n' || ch === '\u0004') return done(() => resolve(buf));
        if (ch === '\u0003') return done(() => reject(new VaultError('forbidden', 'Cancelled')));
        if (ch === '\u007f' || ch === '\b') buf = buf.slice(0, -1);
        else buf += ch;
      }
    };
    stdin.on('data', onData);
  });
}

/** Injectable seams (tests replace these; production uses the defaults). */
export interface CliDeps {
  context: () => VaultContext;
  actor: () => Actor;
  promptHidden: (prompt: string) => Promise<string>;
  confirm: (question: string) => Promise<boolean>;
}

function promptConfirm(question: string): Promise<boolean> {
  if (!process.stdin.isTTY) return Promise.resolve(false);
  return new Promise((resolve) => {
    const rl = createInterface({ input: process.stdin, output: process.stderr });
    rl.question(question, (answer) => {
      rl.close();
      resolve(/^(y|yes)$/i.test(answer.trim()));
    });
  });
}

let deps: CliDeps = {
  context: defaultContext,
  actor: detectActor,
  promptHidden,
  confirm: promptConfirm,
};

function die(msg: string, code = 1): never {
  process.stderr.write(`lv: ${msg}\n`);
  process.exit(code);
}

type Retry = <T>(f: () => Promise<T>) => Promise<T>;
interface Env {
  ctx: VaultContext;
  actor: Actor;
  /** Runs f; on no_key a human is asked once for the passphrase and f is retried. */
  retry: Retry;
}

function makeEnv(): Env {
  const ctx = deps.context();
  if (process.env.LOCALVAULT_PASSPHRASE) ctx.passphrase = process.env.LOCALVAULT_PASSPHRASE;
  const actor = deps.actor();
  const retry: Retry = async (f) => {
    try {
      return await f();
    } catch (e) {
      if (
        e instanceof VaultError && e.code === 'no_key' && actor === 'human' && !ctx.passphrase &&
        (await hasPassphraseSlot(ctx))
      ) {
        ctx.passphrase = await deps.promptHidden('Vault passphrase: ');
        return f();
      }
      throw e;
    }
  };
  return { ctx, actor, retry };
}

/** Wrap a handler: commander passes (...args, opts, command); errors become `lv: msg` + exit 1. */
function act<A extends unknown[], O>(fn: (e: Env, args: A, opts: O) => Promise<void>) {
  return async (...raw: unknown[]): Promise<void> => {
    const opts = raw[raw.length - 2] as O;
    const args = raw.slice(0, -2) as A;
    try {
      await fn(makeEnv(), args, opts);
    } catch (e) {
      die(e instanceof Error ? e.message : String(e));
    }
  };
}

function requireHuman(actor: Actor, what: string): void {
  if (actor !== 'human') throw new VaultError('forbidden', `${what} can only be done by the owner at a terminal`);
}

const out = (s: string) => process.stdout.write(s + '\n');

interface Scope { project: string; env: string }
interface Proj { project: string }

export function buildProgram(overrides: Partial<CliDeps> = {}): Command {
  deps = { context: defaultContext, actor: detectActor, promptHidden, confirm: promptConfirm, ...overrides };
  const program = new Command();
  program.name('lv').description('localvault: a local encrypted secrets vault').version(VERSION).exitOverride().showHelpAfterError();

  const pOpt = <C extends Command>(c: C): C => c.requiredOption('-p, --project <project>', 'project name') as C;
  const peOpt = <C extends Command>(c: C): C =>
    pOpt(c).requiredOption('-e, --env <env>', 'environment name') as C;

  program.command('init').description('create the vault').action(act<[], object>(async ({ ctx, actor }) => {
    requireHuman(actor, 'init');
    if (vaultExists(ctx)) throw new VaultError('exists', 'Vault already exists');
    const { recoveryCode } = await initVault(ctx);
    out('Vault created.');
    out(`Recovery code: ${recoveryCode}`);
    out('Save this now. It is shown once and is the only way to recover the vault if the keychain key is lost.');
  }));

  program.command('projects').description('list projects').action(act<[], object>(async ({ ctx, retry }) => {
    for (const p of await retry(() => listProjects(ctx))) out(p);
  }));

  pOpt(program.command('envs').description('list environments of a project'))
    .action(act<[], Proj>(async ({ ctx, retry }, _a, { project }) => {
      for (const e of await retry(() => listEnvs(ctx, project))) {
        out(e.extends ? `${e.name} (extends ${e.extends})` : e.name);
      }
    }));

  peOpt(program.command('ls').description('list entries (hidden values are never shown)'))
    .action(act<[], Scope>(async ({ ctx, retry }, _a, { project, env }) => {
      for (const r of await retry(() => listEntries(ctx, project, env))) {
        const shown = r.pending ? '<pending>' : r.visibility === 'hidden' ? '<hidden>' : (r.value ?? '');
        out(`${r.name} = ${shown}${r.from !== env ? `  (from ${r.from})` : ''}${r.tooShortToMask ? '  (too short to mask)' : ''}`);
      }
    }));

  peOpt(program.command('run').description('run a command with the environment injected, output masked'))
    .option('-t, --timeout <seconds>', 'timeout in seconds (default 120, max 600)')
    .argument('<cmd...>', 'command to run (after --)')
    .action(act<[string[]], Scope & { timeout?: string }>(async ({ ctx, retry }, [words], { project, env, timeout }) => {
      let command: string;
      try {
        command = quoteForShell(words, pickShell());
      } catch (e) {
        die((e as Error).message, 2);
      }
      const timeoutSec = timeout !== undefined ? Number(timeout) : undefined;
      if (timeoutSec !== undefined && !(timeoutSec > 0)) {
        throw new VaultError('invalid_input', 'timeout must be a positive number');
      }
      const resolved = await retry(() => resolveForRun(ctx, project, env));
      const r = await runCommand({
        command, env: resolved.env, hidden: resolved.hidden, timeoutSec,
        onStdout: (s) => { process.stdout.write(s); },
        onStderr: (s) => { process.stderr.write(s); },
      });
      if (r.timedOut) process.stderr.write(`lv: timed out after ${Math.min(600, Math.max(1, timeoutSec ?? 120))}s\n`);
      process.exitCode = r.exitCode ?? 1;
    }));

  peOpt(program.command('set').description('set NAME=value entries'))
    .addOption(new Option('--hidden', 'store as hidden (owner only; default for the owner)').conflicts('visible'))
    .addOption(new Option('--visible', 'store as visible (owner only; agents are always visible)').conflicts('hidden'))
    .argument('<pairs...>', 'NAME=value')
    .action(act<[string[]], Scope & { hidden?: boolean; visible?: boolean }>(async ({ ctx, actor, retry }, [items], { project, env, hidden, visible }) => {
      const pairs: Record<string, string> = {};
      for (const p of items) {
        const i = p.indexOf('=');
        if (i < 1) throw new VaultError('invalid_input', `Expected NAME=value, got: ${p.split('=')[0]}`);
        pairs[p.slice(0, i)] = p.slice(i + 1);
      }
      const vis = actor !== 'human' ? undefined : hidden ? 'hidden' : visible ? 'visible' : undefined;
      await retry(() => setEntries(ctx, actor, project, env, pairs, vis));
      out(`Set ${Object.keys(pairs).join(', ')}`);
    }));

  peOpt(program.command('request').description('ask the owner for a secret'))
    .argument('<name>', 'entry name')
    .option('--note <note>', 'what the secret is for')
    .action(act<[string], Scope & { note?: string }>(async ({ ctx, actor, retry }, [name], { project, env, note }) => {
      if (actor === 'human') {
        await humanRequest(ctx, project, env, name, () => deps.promptHidden(`Value for ${name}: `), retry);
        out(`Stored ${name}`);
      } else {
        await retry(() => requestSecret(ctx, actor, project, env, name, note));
        await notifyPending(ctx, project, env, name);
        out(`Requested ${name} — waiting for the owner to fill it in the localvault UI.`);
      }
    }));

  peOpt(program.command('rm').description('delete an entry (owner only)'))
    .argument('<name>', 'entry name')
    .option('-y, --yes', 'skip the confirmation prompt')
    .action(act<[string], Scope & { yes?: boolean }>(async ({ ctx, actor, retry }, [name], { project, env, yes }) => {
      if (actor === 'human' && !yes && !(await deps.confirm(`Delete ${name} from ${project}/${env}? [y/N] `))) {
        out('Aborted.');
        return;
      }
      await retry(() => deleteEntry(ctx, actor, project, env, name));
      out(`Removed ${name}`);
    }));

  const envCmd = program.command('env').description('manage environments');

  pOpt(envCmd.command('create').argument('<name>').option('--extends <env>', 'parent environment'))
    .action(act<[string], Proj & { extends?: string }>(async ({ ctx, actor, retry }, [name], { project, extends: parent }) => {
      await retry(() => createEnv(ctx, actor, project, name, parent));
      out(`Created ${project}/${name}`);
    }));

  pOpt(envCmd.command('extends').argument('<name>').argument('<parent>'))
    .action(act<[string, string], Proj>(async ({ ctx, actor, retry }, [name, parent], { project }) => {
      await retry(() => setExtends(ctx, actor, project, name, parent));
      out(`${name} now extends ${parent}`);
    }));

  pOpt(envCmd.command('rm').argument('<name>').option('-y, --yes', 'skip the confirmation prompt'))
    .action(act<[string], Proj & { yes?: boolean }>(async ({ ctx, actor, retry }, [name], { project, yes }) => {
      if (actor === 'human' && !yes && !(await deps.confirm(`Delete environment ${name} from ${project}? [y/N] `))) {
        out('Aborted.');
        return;
      }
      await retry(() => deleteEnv(ctx, actor, project, name));
      out(`Removed ${project}/${name}`);
    }));

  pOpt(envCmd.command('rename').argument('<from>').argument('<to>'))
    .action(act<[string, string], Proj>(async ({ ctx, actor, retry }, [from, to], { project }) => {
      await retry(() => renameEnv(ctx, actor, project, from, to));
      out(`Renamed ${from} to ${to}`);
    }));

  program.command('project').description('manage projects')
    .command('create').argument('<name>')
    .action(act<[string], object>(async ({ ctx, actor, retry }, [name]) => {
      await retry(() => createProject(ctx, actor, name));
      out(`Created project ${name}`);
    }));

  const importCmd = program.command('import').description('import entries from Doppler or a .env file (owner only)');
  const report = (r: { imported: number; skipped: string[]; invalid: string[] }) =>
    out(`Imported ${r.imported} entries; skipped: ${r.skipped.join(', ') || 'none'}; invalid: ${r.invalid.join(', ') || 'none'}`);

  pOpt(importCmd.command('doppler').description('import every config of a Doppler project'))
    .option('--doppler-project <name>', 'Doppler project name (default: same as --project)')
    .option('--overwrite', 'replace entries that already exist')
    .action(act<[], Proj & { dopplerProject?: string; overwrite?: boolean }>(async ({ ctx, actor, retry }, _a, { project, dopplerProject, overwrite }) => {
      requireHuman(actor, 'import');
      report(await retry(() => importDoppler(ctx, actor, { project, dopplerProject, overwrite })));
    }));

  peOpt(importCmd.command('dotenv').description('import a .env file into one environment'))
    .argument('<file>', '.env file')
    .option('--visible <names>', 'comma-separated names to store as visible (others are hidden)')
    .option('--overwrite', 'replace entries that already exist')
    .action(act<[string], Scope & { visible?: string; overwrite?: boolean }>(async ({ ctx, actor, retry }, [file], { project, env, visible, overwrite }) => {
      requireHuman(actor, 'import');
      const names = visible?.split(',').map((n) => n.trim()).filter(Boolean);
      report(await retry(() => importDotenv(ctx, actor, { file, project, env, visible: names, overwrite })));
    }));

  program.command('recover').description('restore access with the recovery code')
    .action(act<[], object>(async ({ ctx, actor }) => {
      requireHuman(actor, 'recover');
      const code = await promptHidden('Recovery code: ');
      await recoverVault(ctx, code);
      out('Vault key restored to the OS keychain.');
    }));

  program.command('mcp').description('run the MCP server on stdio (for AI agents)')
    .action(async () => {
      try {
        await startMcp(defaultContext());
      } catch (e) {
        die(e instanceof Error ? e.message : String(e));
      }
    });

  program.command('ui').description('open the local web UI (the only place to reveal hidden values)')
    .option('--no-open', 'do not open a browser')
    .action(async (opts: { open: boolean }) => {
      try {
        const h = await startUi(defaultContext(), { open: opts.open });
        const stop = () => { void h.close().then(() => process.exit(0)); };
        process.once('SIGINT', stop);
        process.once('SIGTERM', stop);
        // The session token is deliberately never printed: agents can read this process's output.
        process.stderr.write(`localvault UI ${opts.open ? 'opened in your browser' : 'running (no browser opened)'}. Ctrl+C to stop.\n`);
      } catch (e) {
        die(e instanceof Error ? e.message : String(e));
      }
    });

  program.command('setup').description('set up an AI agent client')
    .command('claude').description('print (or with --apply, install) the Claude Code MCP entry and deny rules')
    .option('--apply', 'run the MCP command and merge deny rules into ~/.claude/settings.json (owner only)')
    .action(act<[], { apply?: boolean }>(async ({ actor }, _a, { apply }) => {
      const path = defaultClaudeSettingsPath();
      if (apply) {
        requireHuman(actor, 'setup claude --apply');
        applyClaude({ settingsPath: path, run: realRunner });
        out(`Deny rules merged into ${path} (backup: settings.json.bak). MCP server registered.`);
        return;
      }
      out('1. Register the MCP server:');
      out(`   ${claudeMcpCommand()}`);
      out('');
      out(`2. Add these to permissions.deny in ${path}:`);
      for (const r of CLAUDE_DENY_RULES) out(`   ${r}`);
      out('');
      out('Or let localvault do both (owner, at a terminal): lv setup claude --apply');
    }));

  return program;
}

async function main(): Promise<void> {
  try {
    await buildProgram().parseAsync(process.argv);
  } catch (e) {
    if (e instanceof CommanderError) process.exit(e.exitCode === 0 ? 0 : 2);
    die(e instanceof Error ? e.message : String(e));
  }
}

const isEntry = (() => {
  try {
    return realpathSync(process.argv[1]) === realpathSync(fileURLToPath(import.meta.url));
  } catch {
    return false;
  }
})();
if (isEntry) void main();
