export const MIN_MASK_LEN = 6;

/** Every spelling of a secret that could show up in output: raw, URL-encoded, base64. */
export function maskForms(value: string): string[] {
  // Build the three spellings, then drop empties and duplicates (a Set keeps first-seen order).
  const spellings = [
    value,                                         // raw text
    encodeURIComponent(value),                     // as seen in URLs / query strings
    Buffer.from(value).toString('base64'),         // as seen in Basic-auth headers etc.
    ...secretParts(value),                         // sensitive pieces inside a structured value
  ];
  return [...new Set(spellings.filter((s) => s.length > 0))];
}

/**
 * Sensitive fragments hidden inside a structured secret, e.g. the password in
 * `mongodb+srv://user:PASSWORD@host/db`, so output that prints only the fragment
 * (driver logs, stack traces, a URI rebuilt with another host) is still masked.
 * Return [] when the value has no recognisable structure.
 */
export function secretParts(value: string): string[] {
  // Owner ruling 2026-11-29: password only (username stays readable in logs);
  // fragments shorter than MIN_MASK_LEN are skipped, same rule as whole secrets.
  let password: string;
  try {
    password = new URL(value).password;            // throws for non-URL values (plain API keys)
  } catch {
    return [];
  }
  if (!password) return [];
  // URL() keeps the password percent-encoded; logs may print either spelling.
  let decoded = password;
  try { decoded = decodeURIComponent(password); } catch { /* malformed escape: keep encoded */ }
  return [...new Set([password, decoded])].filter((p) => p.length >= MIN_MASK_LEN);
}

export class Masker {
  private readonly entries: { form: string; label: string }[] = [];
  private readonly maxLen: number;
  private pending = '';

  constructor(hidden: Record<string, string>) {
    for (const [name, value] of Object.entries(hidden)) {
      if (value.length < MIN_MASK_LEN) continue;
      for (const form of maskForms(value)) this.entries.push({ form, label: `<${name}:masked>` });
    }
    // Longest first so a secret containing a shorter secret is masked whole.
    this.entries.sort((a, b) => b.form.length - a.form.length);
    this.maxLen = this.entries.length ? this.entries[0].form.length : 0;
  }

  /** Merged spans of overlapping/touching form occurrences, each with the label of its longest occurrence. */
  private spans(text: string): { start: number; end: number; label: string }[] {
    const occ: { start: number; end: number; label: string }[] = [];
    for (const { form, label } of this.entries) {   // sorted: ties resolve to first name
      for (let i = text.indexOf(form); i !== -1; i = text.indexOf(form, i + 1)) {
        occ.push({ start: i, end: i + form.length, label });
      }
    }
    occ.sort((p, q) => p.start - q.start);
    const spans: { start: number; end: number; label: string; best: number }[] = [];
    for (const o of occ) {
      const last = spans[spans.length - 1];
      const len = o.end - o.start;
      if (last && o.start <= last.end) {
        last.end = Math.max(last.end, o.end);
        if (len > last.best) { last.best = len; last.label = o.label; }
      } else {
        spans.push({ start: o.start, end: o.end, label: o.label, best: len });
      }
    }
    return spans;
  }

  maskAll(text: string): string {
    let out = "";
    let pos = 0;
    for (const sp of this.spans(text)) {
      out += text.slice(pos, sp.start) + sp.label;
      pos = sp.end;
    }
    return out + text.slice(pos);
  }

  push(chunk: string): string {
    if (this.maxLen === 0) return chunk;
    const raw = this.pending + chunk;
    let cut = raw.length - (this.maxLen - 1);
    if (cut <= 0) {
      this.pending = raw;
      return "";
    }
    // Move the cut LEFT to the start of any span that crosses or touches it, so no
    // partial secret is emitted and spans are never split into two labels.
    for (const sp of this.spans(raw)) {
      if (sp.start < cut && sp.end >= cut) cut = sp.start;
    }
    this.pending = raw.slice(cut);
    return this.maskAll(raw.slice(0, cut));
  }

  flush(): string {
    const rest = this.maskAll(this.pending);
    this.pending = '';
    return rest;
  }
}
