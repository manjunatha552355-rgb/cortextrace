// WS-F strings rule: every user-visible string in the pages WS-F owns goes through t() (src/renderer/ui/strings.ts).
// Heuristic (documented, deliberately simple, line based; no JSX parser):
//   1. JSX text: a run of text between `>` and `<` on one line that contains a word of 2+ letters.
//   2. Attributes aria-label, title, placeholder, alt, aria-description given a literal ("..." or {'...'}) containing a letter.
//   3. `|| '...'`-style literals are NOT checked, nor are data tables (labels in objects): those need review.
// Text inside {...} expressions is skipped, as are comments. Allow-list: single-word technical tokens in MONO_OK.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { join } from 'node:path';

export const OWNED_PAGES = ['home', 'incident', 'live', 'policy-builder', 'reports', 'health-check', 'help', 'gate'];
const MONO_OK = new Set<string>([]);

export function inlineLiterals(src: string): string[] {
  const out: string[] = [];
  src.split(/\r?\n/).forEach((raw, i) => {
    const line = raw.replace(/\/\/.*$/, '').replace(/\{\/\*.*?\*\/\}/g, '');
    if (/^\s*(import|export type|\*|\/\*)/.test(line)) return;
    for (const m of line.matchAll(/>([^<>{}=]*?)(?=<)/g)) {
      const txt = m[1]!.trim();
      if (/[A-Za-z]{2,}/.test(txt) && !MONO_OK.has(txt) && !/^[\w.-]+\s*(=>|&&|\|\|)/.test(txt)) out.push(`${i + 1}: text "${txt}"`);
    }
    for (const m of line.matchAll(/\b(aria-label|title|placeholder|alt|aria-description)=(?:"([^"]*)"|\{'([^']*)'\})/g)) {
      const v = m[2] ?? m[3] ?? '';
      if (/[A-Za-z]/.test(v)) out.push(`${i + 1}: ${m[1]} "${v}"`);
    }
  });
  return out;
}

test('heuristic catches inline text and attributes, accepts t()', () => {
  assert.equal(inlineLiterals('<h1>{t(\'a.b\')}</h1>').length, 0);
  assert.equal(inlineLiterals('<h1>Hello there</h1>').length, 1);
  assert.equal(inlineLiterals('<button aria-label="Close">{t(\'x.y\')}</button>').length, 1);
  assert.equal(inlineLiterals('<span>{n}</span> · <b>{m}</b>').length, 0);
});

for (const p of OWNED_PAGES) {
  test(`page ${p}.tsx has no inline user-visible English`, () => {
    const bad = inlineLiterals(readFileSync(join(import.meta.dirname, '..', 'src', 'renderer', 'pages', `${p}.tsx`), 'utf8'));
    assert.deepEqual(bad, [], `move these to src/renderer/ui/strings.ts:\n${bad.join('\n')}`);
  });
}
