import { describe, it, expect } from 'vitest';
import { Masker, maskForms, secretParts, MIN_MASK_LEN } from '../src/mask.js';

function stream(m: Masker, chunks: string[]): string {
  return chunks.map((c) => m.push(c)).join('') + m.flush();
}

describe('maskForms', () => {
  it('returns raw, url-encoded and base64 forms, unique and non-empty', () => {
    const forms = maskForms('p@ss word!');
    expect(forms).toContain('p@ss word!');
    expect(forms).toContain(encodeURIComponent('p@ss word!'));
    expect(forms).toContain(Buffer.from('p@ss word!').toString('base64'));
    expect(new Set(forms).size).toBe(forms.length);
  });
  it('dedupes when forms coincide', () => {
    expect(maskForms('abcdef')).toEqual(['abcdef', Buffer.from('abcdef').toString('base64')]);
  });
});

describe('secretParts', () => {
  it('returns the URL password, both encoded and decoded', () => {
    expect(secretParts('mongodb+srv://user:Pa%40ss123@host/db')).toEqual(['Pa%40ss123', 'Pa@ss123']);
  });
  it('skips the username, short passwords and non-URL values', () => {
    expect(secretParts('mongodb://user:abc@host/db')).toEqual([]);
    expect(secretParts('mongodb://user@host/db')).toEqual([]);
    expect(secretParts('plain-api-key-123')).toEqual([]);
  });
  it('masks a bare password from a URI secret, while the full URI still masks whole', () => {
    const m = new Masker({ MONGO_URI: 'mongodb://u:Pass1234@host/db' });
    expect(m.maskAll('auth failed: Pass1234')).toBe('auth failed: <MONGO_URI:masked>');
    expect(m.maskAll('to mongodb://u:Pass1234@host/db ok')).toBe('to <MONGO_URI:masked> ok');
  });
});

describe('Masker', () => {
  it('masks the raw value', () => {
    expect(new Masker({ TOKEN: 'sekret-value' }).maskAll('x sekret-value y')).toBe('x <TOKEN:masked> y');
  });
  it('masks the URL-encoded form', () => {
    const v = 'a b&c=dddd';
    expect(new Masker({ T: v }).maskAll(`q=${encodeURIComponent(v)}`)).toBe('q=<T:masked>');
  });
  it('masks the base64 form', () => {
    const v = 'sekret-value';
    expect(new Masker({ T: v }).maskAll(`h ${Buffer.from(v).toString('base64')}`)).toBe('h <T:masked>');
  });
  it('replaces longer forms first (URI containing PASS)', () => {
    const m = new Masker({ PASS: 'hunter22', URI: 'db://u:hunter22@host' });
    expect(m.maskAll('conn db://u:hunter22@host ok')).toBe('conn <URI:masked> ok');
  });
  it('ignores values shorter than the minimum', () => {
    expect(MIN_MASK_LEN).toBe(6);
    expect(new Masker({ S: '12345' }).maskAll('a 12345 b')).toBe('a 12345 b');
  });
  it('masks value containing regex metacharacters', () => {
    expect(new Masker({ R: 'a+b(c)$[x]?' }).maskAll('v=a+b(c)$[x]? end')).toBe('v=<R:masked> end');
  });
  it('masks across chunk boundaries', () => {
    const text = 'before sekret-value after sekret-value';
    const expected = new Masker({ T: 'sekret-value' }).maskAll(text);
    for (const size of [1, 2, 3, 5, 7, 13]) {
      const chunks: string[] = [];
      for (let i = 0; i < text.length; i += size) chunks.push(text.slice(i, i + size));
      expect(stream(new Masker({ T: 'sekret-value' }), chunks)).toBe(expected);
    }
  });
  it('masks a value split across 3 pushes', () => {
    expect(stream(new Masker({ T: 'sekret-value' }), ['a sek', 'ret-', 'value b'])).toBe('a <T:masked> b');
  });
  it('never emits a prefix of a form that straddles the cut', () => {
    const m = new Masker({ T: 'sekret-value' });
    const out = m.push('xxxxxxxxxxxxxxxxxxxx sekret-val');
    expect(out).not.toContain('sekret');
  });
  it('passes through with zero holdback when nothing is maskable', () => {
    const m = new Masker({ S: '123' });
    expect(m.push('hello')).toBe('hello');
    expect(m.flush()).toBe('');
  });
  it('holds back at most maxFormLen-1 chars', () => {
    const v = 'sekret-value';
    const maxLen = Math.max(...maskForms(v).map((f) => f.length));
    const m = new Masker({ T: v });
    const input = 'a'.repeat(100);
    const out = m.push(input);
    expect(input.length - out.length).toBeLessThanOrEqual(maxLen - 1);
    expect(out + m.flush()).toBe(input);
  });
  it('maskAll is independent of push buffer', () => {
    const m = new Masker({ T: 'sekret-value' });
    m.push('sekret-');
    expect(m.maskAll('sekret-value')).toBe('<T:masked>');
  });
});

describe('Masker partial overlaps (R15)', () => {
  const leaks = (out: string, secrets: string[]) =>
    secrets.some((s) => { for (let i = 0; i + 2 <= s.length; i++) for (let j = i + 2; j <= s.length; j++) if (out.includes(s.slice(i, j)) && j - i >= 2) return true; return false; });
  const chunked = (text: string, size: number) => { const c: string[] = []; for (let i = 0; i < text.length; i += size) c.push(text.slice(i, i + size)); return c; };

  it('streaming: suffix of A equals prefix of B', () => {
    const hidden = { A: 'yxxxxx', B: 'xxyyxx' };
    const text = 'zzzyxxxxxyyyzxxxyyy';
    const text2 = 'zxxxyyy';
    for (const t of [text, text2, 'q yxxxxxyyxx q']) {
      const expected = new Masker(hidden).maskAll(t);
      for (let size = 1; size <= 7; size++) expect(stream(new Masker(hidden), chunked(t, size))).toBe(expected);
    }
  });
  it('maskAll leaves no raw fragment on partial overlap', () => {
    const hidden = { A: 'xyxyyx', B: 'yyxxxy' };
    const t = 'zxyxyyxxxyz';
    const out = new Masker(hidden).maskAll(t);
    expect(out).not.toMatch(/[xy]{2}/);
    for (let size = 1; size <= 7; size++) expect(stream(new Masker(hidden), chunked(t, size))).toBe(out);
  });
  it('nested URI/PASS streamed', () => {
    const hidden = { PASS: 'hunter22', URI: 'db://u:hunter22@host' };
    const t = 'a db://u:hunter22@host b hunter22 c';
    const expected = new Masker(hidden).maskAll(t);
    expect(expected).toBe('a <URI:masked> b <PASS:masked> c');
    for (let size = 1; size <= 7; size++) expect(stream(new Masker(hidden), chunked(t, size))).toBe(expected);
  });
  it('randomized property: streamed equals maskAll, no secret leaks', () => {
    let s = 12345;
    const rnd = (n: number) => { s = (s * 1103515245 + 12345) & 0x7fffffff; return s % n; };
    const word = (alpha: string, min: number, max: number) => Array.from({ length: min + rnd(max - min + 1) }, () => alpha[rnd(alpha.length)]).join('');
    for (let k = 0; k < 2000; k++) {
      const a = word('xy', 6, 7), b = word('xy', 6, 7);
      if (a === b) continue;
      const hidden = { A: a, B: b };
      const text = word('xyz', 0, 40);
      const m = new Masker(hidden);
      const expected = m.maskAll(text);
      const chunks: string[] = [];
      for (let i = 0; i < text.length; ) { const n = 1 + rnd(8); chunks.push(text.slice(i, i + n)); i += n; }
      const got = stream(new Masker(hidden), chunks);
      expect(got, `${a} ${b} ${text}`).toBe(expected);
      expect(got.includes(a) || got.includes(b)).toBe(false);
    }
  });
});
