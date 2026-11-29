import { execSync } from 'node:child_process';
import { constants, copyFileSync, existsSync, mkdirSync, readFileSync, renameSync, writeFileSync } from 'node:fs';
import { homedir } from 'node:os';
import { dirname, join } from 'node:path';
import { VaultError } from '../errors.js';

/** Claude Code permission deny rules (Tool(pattern) form) that close the obvious reveal paths. */
export const CLAUDE_DENY_RULES: string[] = [
  'Bash(lv recover*)',
  'Bash(localvault recover*)',
  'Bash(cmdkey*)',
  'PowerShell(*Get-StoredCredential*)',
  'Bash(security find-generic-password*)',
  'Bash(secret-tool*)',
  'Bash(lv import*)',
  'Bash(localvault import*)',
  'PowerShell(*lv recover*)',
  'PowerShell(*cmdkey*)',
  'PowerShell(*localvault recover*)',
  'PowerShell(*lv import*)',
  'PowerShell(*localvault import*)',
];

export function claudeMcpCommand(): string {
  return 'claude mcp add localvault -s user -- lv mcp';
}

export function defaultClaudeSettingsPath(): string {
  return join(homedir(), '.claude', 'settings.json');
}

const bad = (why: string) => new VaultError('invalid_input', `Claude settings file is not usable (${why}); left untouched`);

/** Adds missing deny rules; keeps every other key and existing rule. Output is 2-space JSON + newline. */
export function mergeDenyRules(settingsJson: string): string {
  let data: unknown;
  try {
    data = JSON.parse(settingsJson.trim() === '' ? '{}' : settingsJson);
  } catch {
    throw bad('invalid JSON');
  }
  if (typeof data !== 'object' || data === null || Array.isArray(data)) throw bad('not a JSON object');
  const obj = data as Record<string, unknown>;
  const perms = obj.permissions ?? {};
  if (typeof perms !== 'object' || perms === null || Array.isArray(perms)) throw bad('"permissions" is not an object');
  const p = perms as Record<string, unknown>;
  const deny = p.deny ?? [];
  if (!Array.isArray(deny)) throw bad('"permissions.deny" is not an array');
  for (const r of CLAUDE_DENY_RULES) if (!deny.includes(r)) deny.push(r);
  p.deny = deny;
  obj.permissions = p;
  return JSON.stringify(obj, null, 2) + '\n';
}

export interface ApplyOptions {
  settingsPath: string;
  /** Runs the `claude mcp add` command; injected so tests never call the real CLI. */
  run: (command: string) => void;
}

export function realRunner(command: string): void {
  execSync(command, { stdio: 'inherit' });
}

/**
 * Writes settings.json.bak (original bytes, never overwritten), then the merged settings atomically,
 * then runs the MCP command. If the command fails the settings stay written and the error says so.
 */
export function applyClaude({ settingsPath, run }: ApplyOptions): void {
  const exists = existsSync(settingsPath);
  const merged = mergeDenyRules(exists ? readFileSync(settingsPath, 'utf8') : '{}'); // throws before any write
  if (exists) {
    try {
      copyFileSync(settingsPath, settingsPath + '.bak', constants.COPYFILE_EXCL);
    } catch (e) {
      if ((e as NodeJS.ErrnoException).code !== 'EEXIST') throw e; // keep the first backup
    }
  } else {
    mkdirSync(dirname(settingsPath), { recursive: true });
  }
  const tmp = `${settingsPath}.${process.pid}.tmp`;
  writeFileSync(tmp, merged);
  renameSync(tmp, settingsPath);
  try {
    run(claudeMcpCommand());
  } catch {
    throw new VaultError(
      'invalid_input',
      `Deny rules written to ${settingsPath}. MCP registration failed — run: ${claudeMcpCommand()}`,
    );
  }
}
