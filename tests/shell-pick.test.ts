import { describe, it, expect } from 'vitest';
import { pickShell } from '../src/runner.js';

const env = {
  SystemRoot: 'C:\\Windows',
  LOCALAPPDATA: 'C:\\Users\\u\\AppData\\Local',
  ProgramFiles: 'C:\\Program Files',
  'ProgramFiles(x86)': 'C:\\Program Files (x86)',
  ComSpec: 'C:\\Windows\\System32\\cmd.exe',
} as NodeJS.ProcessEnv;
const gitDir = 'C:\\Users\\u\\AppData\\Local\\Programs\\Git';

describe('pickShell (windows)', () => {
  it('skips System32 bash and derives Git Bash from where git', () => {
    const which = (n: string) => (n === 'bash' ? ['C:\\Windows\\System32\\bash.exe'] : [gitDir + '\\cmd\\git.exe']);
    const exists = (p: string) => p === gitDir + '\\bin\\bash.exe';
    expect(pickShell(env, which, exists, 'win32').file).toBe(gitDir + '\\bin\\bash.exe');
  });
  it('skips WindowsApps bash', () => {
    const which = (n: string) => (n === 'bash' ? ['C:\\Users\\u\\AppData\\Local\\Microsoft\\WindowsApps\\bash.exe'] : []);
    const exists = (p: string) => p === gitDir + '\\bin\\bash.exe';
    expect(pickShell(env, which, exists, 'win32').file).toBe(gitDir + '\\bin\\bash.exe');
  });
  it('LOCALVAULT_SHELL wins', () => {
    const e = { ...env, LOCALVAULT_SHELL: 'D:\\x\\bash.exe' };
    expect(pickShell(e, () => [], (p) => p === 'D:\\x\\bash.exe', 'win32').file).toBe('D:\\x\\bash.exe');
  });
  it('nothing found falls back to cmd', () => {
    const s = pickShell(env, () => [], () => false, 'win32');
    expect(s.file.toLowerCase()).toContain('cmd.exe');
  });
});
