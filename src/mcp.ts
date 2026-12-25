import { McpServer } from '@modelcontextprotocol/sdk/server/mcp.js';
import { StdioServerTransport } from '@modelcontextprotocol/sdk/server/stdio.js';
import { z } from 'zod';
import { VaultError } from './errors.js';
import {
  createEnv, createProject, listEntries, listEnvs, listProjects, requestSecret, resolveForRun, setEntries,
} from './ops.js';
import type { VaultContext } from './paths.js';
import { runCommand } from './runner.js';
import { notifyPending } from './ui/notify.js';
import { VERSION } from './version.js';

const ACTOR = 'agent' as const;

type ToolResult = { content: { type: 'text'; text: string }[]; isError?: boolean };

const ok = (value: unknown): ToolResult => ({ content: [{ type: 'text', text: JSON.stringify(value) }] });

/** Only a VaultError message is ever sent back; anything else could carry env or secrets. */
function fail(e: unknown): ToolResult {
  const text = e instanceof VaultError ? e.message : 'internal error';
  return { isError: true, content: [{ type: 'text', text }] };
}

async function guard(f: () => Promise<unknown>): Promise<ToolResult> {
  try {
    return ok(await f());
  } catch (e) {
    return fail(e);
  }
}

export function createMcpServer(ctx: VaultContext): McpServer {
  const server = new McpServer({ name: 'localvault', version: VERSION });
  const project = z.string().describe('project name');
  const env = z.string().describe('environment name');

  server.registerTool('list_projects', { description: 'List projects in the vault', inputSchema: {} },
    () => guard(() => listProjects(ctx)));

  server.registerTool('list_envs',
    { description: 'List environments of a project', inputSchema: { project } },
    ({ project }) => guard(() => listEnvs(ctx, project)));

  server.registerTool('list_entries',
    { description: 'List entries of an environment. Hidden values are never returned.', inputSchema: { project, env } },
    ({ project, env }) => guard(() => listEntries(ctx, project, env)));

  server.registerTool('run_command',
    {
      description: 'Run a shell command with the environment injected. Hidden values are masked in the output.',
      inputSchema: {
        project, env,
        command: z.string().describe('shell command'),
        cwd: z.string().optional(),
        timeoutSec: z.number().optional().describe('default 120, max 600'),
      },
    },
    ({ project, env, command, cwd, timeoutSec }) => guard(async () => {
      const resolved = await resolveForRun(ctx, project, env);
      const r = await runCommand({
        command, env: resolved.env, hidden: resolved.hidden, cwd, timeoutSec,
      });
      return {
        exitCode: r.exitCode, timedOut: r.timedOut, truncated: r.truncated, stdout: r.stdout, stderr: r.stderr,
      };
    }));

  server.registerTool('set_visible',
    {
      description: 'Set visible (non-secret) entries. Cannot create or overwrite hidden entries.',
      inputSchema: { project, env, entries: z.record(z.string(), z.string()) },
    },
    ({ project, env, entries }) => guard(async () => {
      await setEntries(ctx, ACTOR, project, env, entries);
      return { ok: true, set: Object.keys(entries) };
    }));

  server.registerTool('request_secret',
    {
      description: 'Ask the owner to provide a secret value in the UI. The entry stays pending until filled.',
      inputSchema: { project, env, name: z.string(), note: z.string().optional() },
    },
    ({ project, env, name, note }) => guard(async () => {
      await requestSecret(ctx, ACTOR, project, env, name, note);
      await notifyPending(ctx, project, env, name);
      return { ok: true, pending: name };
    }));

  server.registerTool('create_project',
    { description: 'Create a project', inputSchema: { project } },
    ({ project }) => guard(async () => {
      await createProject(ctx, ACTOR, project);
      return { ok: true };
    }));

  server.registerTool('create_env',
    {
      description: 'Create an environment, optionally extending another',
      inputSchema: { project, env, extends: z.string().optional() },
    },
    ({ project, env, extends: parent }) => guard(async () => {
      await createEnv(ctx, ACTOR, project, env, parent);
      return { ok: true };
    }));

  return server;
}

export async function startMcp(ctx: VaultContext): Promise<void> {
  await createMcpServer(ctx).connect(new StdioServerTransport());
}
