import { spawn } from 'node:child_process';

export function openBrowser(url: string): void {
  let file: string;
  let args: string[];
  if (process.platform === 'win32') {
    file = 'cmd';
    args = ['/c', 'start', '""', url];
  } else if (process.platform === 'darwin') {
    file = 'open';
    args = [url];
  } else {
    file = 'xdg-open';
    args = [url];
  }
  try {
    const child = spawn(file, args, { detached: true, stdio: 'ignore', windowsHide: true });
    child.on('error', () => {});
    child.unref();
  } catch {
    /* best effort */
  }
}
