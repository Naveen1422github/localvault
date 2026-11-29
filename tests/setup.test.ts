import { describe, expect, it } from 'vitest';
import { mkdtempSync, readFileSync, writeFileSync, existsSync, readdirSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { CLAUDE_DENY_RULES, applyClaude, claudeMcpCommand, mergeDenyRules } from '../src/setup/claude.js';
import { VaultError } from '../src/errors.js';

describe('claude setup', () => {
  it('prints the exact mcp command', () => {
    expect(claudeMcpCommand()).toBe('claude mcp add localvault -s user -- lv mcp');
  });

  it('has the required deny rules', () => {
    for (const r of [
      'Bash(lv recover*)', 'Bash(localvault recover*)', 'Bash(cmdkey*)',
      'PowerShell(*Get-StoredCredential*)', 'Bash(security find-generic-password*)', 'Bash(secret-tool*)',
      'Bash(lv import*)', 'Bash(localvault import*)', 'PowerShell(*lv recover*)', 'PowerShell(*cmdkey*)',
      'PowerShell(*localvault recover*)', 'PowerShell(*lv import*)', 'PowerShell(*localvault import*)',
    ]) expect(CLAUDE_DENY_RULES).toContain(r);
  });

  it('adds all rules to {}', () => {
    const out = JSON.parse(mergeDenyRules('{}'));
    expect(out.permissions.deny).toEqual(CLAUDE_DENY_RULES);
  });

  it('keeps existing deny rules and other keys, no duplicates', () => {
    const input = JSON.stringify({ model: 'x', permissions: { allow: ['Bash(ls)'], deny: ['Bash(rm*)', CLAUDE_DENY_RULES[0]] } }, null, 2);
    const text = mergeDenyRules(input);
    const out = JSON.parse(text);
    expect(out.model).toBe('x');
    expect(out.permissions.allow).toEqual(['Bash(ls)']);
    expect(out.permissions.deny.slice(0, 2)).toEqual(['Bash(rm*)', CLAUDE_DENY_RULES[0]]);
    expect(out.permissions.deny.filter((r: string) => r === CLAUDE_DENY_RULES[0])).toHaveLength(1);
    expect(new Set(out.permissions.deny).size).toBe(out.permissions.deny.length);
    expect(text).toBe(JSON.stringify(out, null, 2) + '\n');
    expect(mergeDenyRules(text)).toBe(text);
  });

  it('rejects invalid json without guessing', () => {
    expect(() => mergeDenyRules('{ nope')).toThrow(VaultError);
    expect(() => mergeDenyRules('[1]')).toThrow(VaultError);
  });

  it('apply: backs up, merges, runs the command', () => {
    const dir = mkdtempSync(join(tmpdir(), 'lvset-'));
    const p = join(dir, 'settings.json');
    const original = '{"model":"x"}';
    writeFileSync(p, original);
    const ran: string[] = [];
    applyClaude({ settingsPath: p, run: (c) => { ran.push(c); } });
    expect(readFileSync(p + '.bak', 'utf8')).toBe(original);
    expect(JSON.parse(readFileSync(p, 'utf8')).permissions.deny).toEqual(CLAUDE_DENY_RULES);
    expect(ran).toEqual([claudeMcpCommand()]);
  });

  it('apply: creates a missing file with only permissions, no backup', () => {
    const dir = mkdtempSync(join(tmpdir(), 'lvset-'));
    const p = join(dir, 'sub', 'settings.json');
    applyClaude({ settingsPath: p, run: () => {} });
    expect(Object.keys(JSON.parse(readFileSync(p, 'utf8')))).toEqual(['permissions']);
    expect(existsSync(p + '.bak')).toBe(false);
  });

  it('apply: invalid file is left untouched and nothing runs', () => {
    const dir = mkdtempSync(join(tmpdir(), 'lvset-'));
    const p = join(dir, 'settings.json');
    writeFileSync(p, '{ broken');
    let ran = false;
    expect(() => applyClaude({ settingsPath: p, run: () => { ran = true; } })).toThrow(VaultError);
    expect(readFileSync(p, 'utf8')).toBe('{ broken');
    expect(ran).toBe(false);
  });

  it('apply twice keeps the original bytes in .bak', () => {
    const dir = mkdtempSync(join(tmpdir(), 'lvset-'));
    const p = join(dir, 'settings.json');
    const original = '{"model":"x"}';
    writeFileSync(p, original);
    applyClaude({ settingsPath: p, run: () => {} });
    applyClaude({ settingsPath: p, run: () => {} });
    expect(readFileSync(p + '.bak', 'utf8')).toBe(original);
  });

  it('apply: run failure reports partial state, settings merged once', () => {
    const dir = mkdtempSync(join(tmpdir(), 'lvset-'));
    const p = join(dir, 'settings.json');
    writeFileSync(p, '{}');
    let err: unknown;
    try { applyClaude({ settingsPath: p, run: () => { throw new Error('claude not found'); } }); } catch (e) { err = e; }
    expect(err).toBeInstanceOf(VaultError);
    expect((err as Error).message).toContain(`Deny rules written to ${p}.`);
    expect((err as Error).message).toContain('MCP registration failed');
    expect((err as Error).message).toContain('claude mcp add localvault -s user -- lv mcp');
    const deny = JSON.parse(readFileSync(p, 'utf8')).permissions.deny;
    expect(deny).toEqual(CLAUDE_DENY_RULES);
    expect(readdirSync(dir).sort()).toEqual(['settings.json', 'settings.json.bak']);
  });
});
