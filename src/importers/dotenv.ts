import { readFileSync } from 'node:fs';
import { VaultError } from '../errors.js';
import type { Actor } from '../model.js';
import type { VaultContext } from '../paths.js';
import { applyEntries, type ImportResult } from './apply.js';

const ESCAPES: Record<string, string> = { n: '\n', r: '\r', t: '\t', '"': '"', '\\': '\\' };

/** KEY=VAL lines; `export` prefix, # comments, single/double quotes (quoted values may span lines). */
export function parseDotenv(text: string): Record<string, string> {
  const out = new Map<string, string>();
  const src = text.replace(/^﻿/, '').replace(/\r\n?/g, '\n');
  let i = 0;
  while (i < src.length) {
    let eol = src.indexOf('\n', i);
    if (eol < 0) eol = src.length;
    const line = src.slice(i, eol);
    const m = /^\s*(?:export\s+)?([^\s=#]+)\s*=/.exec(line);
    if (!m) { i = eol + 1; continue; }
    const key = m[1];
    let pos = i + m[0].length;
    while (pos < eol && (src[pos] === ' ' || src[pos] === '\t')) pos++;
    const q = src[pos];
    if (q === '"' || q === "'") {
      let j = pos + 1;
      let val = '';
      let closed = false;
      while (j < src.length) {
        const c = src[j];
        if (q === '"' && c === '\\' && j + 1 < src.length) {
          const n = src[j + 1];
          val += ESCAPES[n] ?? c + n;
          j += 2;
          continue;
        }
        if (c === q) { closed = true; break; }
        val += c;
        j++;
      }
      if (closed) {
        out.set(key, val);
        const e2 = src.indexOf('\n', j);
        i = e2 < 0 ? src.length : e2 + 1;
        continue;
      }
      // unterminated quote: treat the rest of the line as a plain value
    }
    let val = src.slice(pos, eol);
    const c = /(^|\s)#/.exec(val);
    if (c) val = val.slice(0, c.index);
    out.set(key, val.trim());
    i = eol + 1;
  }
  return Object.fromEntries(out);
}

export async function importDotenv(
  ctx: VaultContext, actor: Actor,
  o: { file: string; project: string; env: string; visible?: string[]; overwrite?: boolean },
): Promise<ImportResult> {
  if (actor !== 'human') throw new VaultError('forbidden', 'Importing can only be done by the owner at a terminal');
  let text: string;
  try {
    text = readFileSync(o.file, 'utf8');
  } catch {
    throw new VaultError('not_found', `Cannot read file: ${o.file}`);
  }
  const visible = new Set(o.visible ?? []);
  const items = Object.entries(parseDotenv(text)).map(([name, value]) => ({
    name, value, visibility: visible.has(name) ? ('visible' as const) : ('hidden' as const),
  }));
  return applyEntries(ctx, o.project, o.env, items, o.overwrite === true);
}
