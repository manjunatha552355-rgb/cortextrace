// WS-F strings rule: every user-visible string in every desktop page (src/renderer/pages/*.tsx) goes through t()
// (src/renderer/ui/strings.ts and strings-pages.ts). Heuristic (documented, deliberately simple, line based; no JSX parser):
//   1. JSX text: a run of text between `>` and `<` on one line that contains a word of 2+ letters.
//   2. Attributes aria-label, title, placeholder, alt, aria-description, sub, label, hint, desc given a literal ("..." or {'...'}) containing a letter.
//   3. Quoted literals that start like a sentence or a label ('Running', 'Verify now'), anywhere in the line: option labels, ternaries,
//      object tables, return values. Not flagged: the right side of ===, !== and case, string-method arguments, IPC channel names.
//   5. Words between a tag or expression and the next tag or expression ({n} events).
//   4. Copy at the start of a line before a tag, or after the last tag of a line (three or more words, capitalised).
//   Text that starts with : ? ) & | , ; or ends with ` ?`, `&&`, `||` is JS between two elements, not copy.
//   Escape hatch for text that is data, not UI (sample config or policy content): put `// i18n-ok: <why>` on the same line.
// Not checked: template literals with English words, and text inside {...} expressions other than quoted literals (review those).
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync, readdirSync } from 'node:fs';
import { join } from 'node:path';

const PAGES = join(import.meta.dirname, '..', 'src', 'renderer', 'pages');
export const OWNED_PAGES = readdirSync(PAGES).filter((f) => f.endsWith('.tsx')).map((f) => f.replace('.tsx', '')).sort();
const SKIP_BEFORE = /(===|!==|==|!=|\bcase|\.includes\(|\.startsWith\(|\.endsWith\(|\.split\(|\.replace\(|\.indexOf\(|\.getItem\(|\.setItem\(|\.removeItem\(|\.querySelector\(|\.localeCompare\(|\bkey:|\binvoke\(|\buseQuery\(|\bmutate\(|\bnav\(|\bset\w+\(|\bcreateElement\()\s*$/;

export function inlineLiterals(src: string): string[] {
  const out: string[] = [];
  src.split(/\r?\n/).forEach((raw, i) => {
    if (/i18n-ok/.test(raw)) return;
    const line = raw.replace(/\/\/.*$/, '').replace(/\{\/\*.*?\*\/\}/g, '').replace(/=>/g, '')
      .replace(/\b(invoke|useQuery|Promise|Array|Record|useState|Map|Set|useRef|mutate|Omit|Partial)<[^()]*?>/g, '$1'); // generics and arrows are not tags
    if (/^\s*(import|export type|type |interface|\*|\/\*)/.test(line)) return;
    for (const m of line.matchAll(/>([^<>{}=]*?)(?=<)/g)) {
      const txt = m[1]!.trim();
      if (/[A-Za-z]{2,}/.test(txt) && !/^[:?)&|,;]/.test(txt) && !/&&|\|\||=>|\)\s*;|;\s*$|[{}]\s*;/.test(txt) && !/\s(\?|&&|\|\|)$/.test(txt)) out.push(`${i + 1}: text "${txt}"`);
    }
    for (const m of line.matchAll(/\b(aria-label|title|placeholder|alt|aria-description|sub|label|hint|desc)=(?:"([^"]*)"|\{'([^']*)'\})/g)) {
      const v = m[2] ?? m[3] ?? '';
      if (/[A-Za-z]/.test(v)) out.push(`${i + 1}: ${m[1]} "${v}"`);
    }
    // 4. copy at the start of a line before a tag, or after the last tag to the end of the line (a sentence that wraps around elements)
    const lead = /^\s*([A-Z][a-z]+(?: [^\s<>{}=;()]+){2,})\s*(?=<)/.exec(line), tail = /(?:^|>)\s*([A-Za-z][a-z]*(?: [^\s<>{}=;()]+){2,}[.:!?]?)\s*$/.exec(line);
    for (const m of [lead, tail]) if (m && !/^\s*(return|else|case|default|const|let|var|import|export|function|type|interface)\b/.test(line)) out.push(`${i + 1}: text "${m[1]}"`);
    // 5. words between a tag or expression and the next tag or expression ({n} events, Switch to Enforce with {n} items)
    for (const m of line.matchAll(/[>}]([^<>{}=;()[\]'"`|&?:,]*?)(?=[<{])/g)) {
      const txt = m[1]!.trim();
      if (/[A-Za-z]{3,}/.test(txt) && txt.split(/\s+/).length >= 2 && !/^[a-z]+$/.test(txt)) out.push(`${i + 1}: text "${txt}"`);
    }
    for (const m of line.matchAll(/'([A-Z][a-z][^'\\\n]*)'/g)) {
      const before = line.slice(0, m.index);
      if (SKIP_BEFORE.test(before) || /\w$/.test(before) || (before.match(/'/g) ?? []).length % 2 === 1) continue;
      out.push(`${i + 1}: literal '${m[1]}'`);
    }
  });
  return [...new Set(out)];
}

test('heuristic catches inline text and attributes, accepts t()', () => {
  assert.equal(inlineLiterals('<h1>{t(\'a.b\')}</h1>').length, 0);
  assert.equal(inlineLiterals('<h1>Hello there</h1>').length, 1);
  assert.equal(inlineLiterals('<button aria-label="Close">{t(\'x.y\')}</button>').length, 1);
  assert.equal(inlineLiterals('<span>{n}</span> · <b>{m}</b>').length, 0);
  assert.equal(inlineLiterals('<Empty>Found here; read it there.</Empty>').length, 1, 'a semicolon in a sentence is still copy');
  assert.equal(inlineLiterals('        Each entry becomes an adapter with id <span>{x}</span>').length, 1, 'copy at the start of a wrapped line');
  assert.equal(inlineLiterals('<b>{x}</b> translates your event names into types. See docs.').length, 1, 'copy after the last tag');
  assert.equal(inlineLiterals('  const rows = items.filter((a) => a.x > 0);').length, 0, 'code with a comparison is not copy');
  assert.equal(inlineLiterals("options={[{ id: 'a', label: 'Running' }]}").length, 1, 'label in a data table');
  assert.equal(inlineLiterals("{ok ? 'Verify now' : t('x.y')}").length, 1, 'ternary result');
  assert.equal(inlineLiterals("if (e.key === 'Enter') go();").length, 0, 'comparison operand');
  assert.equal(inlineLiterals("const a = { name: 'Sample' }; // i18n-ok: sample data").length, 0, 'explicit escape hatch');
  assert.equal(inlineLiterals("invoke<Promise<void>>('x'); const f = (a: number) => a > 1 ? 2 : 3; <b>{x}</b>").length, 0, 'generics and arrows');
});

test('every page is covered', () => {
  assert.ok(OWNED_PAGES.length >= 17, `found ${OWNED_PAGES.join(', ')}`);
  for (const p of ['home', 'incident', 'live', 'policy-builder', 'reports', 'report-settings', 'health-check', 'help', 'agents', 'gate', 'settings', 'threats', 'audit',
    // pages that arrived from M1 to M5 (secrets, MCP and tools, packages, classification, AI providers, threat intel, consent, escalations, rules, posture, identity, AI inventory, notifications, SIEM, connectors)
    'secrets', 'supply', 'governance', 'integrations']) assert.ok(OWNED_PAGES.includes(p), p);
});

for (const p of OWNED_PAGES) {
  test(`page ${p}.tsx has no inline user-visible English`, () => {
    const bad = inlineLiterals(readFileSync(join(PAGES, `${p}.tsx`), 'utf8'));
    assert.deepEqual(bad, [], `move these to src/renderer/ui/strings-pages.ts (or strings.ts): ${bad.join(' | ')}`);
  });
}

// The frame around the pages and the shared components follow the same rule. Names of keys are not copy, and neither is a parameter list.
const KEY_OR_CODE = /literal '(Arrow\w+|Home|End|Ctrl\/⌘)'|text "(Ctrl K|\(p: \w+)"/;
const SHARED = ['App', 'ui', 'charts', 'ui/replay', 'ui/inbox', 'ui/components', 'ui/chain-view', 'ui/screens'];
for (const p of SHARED) {
  test(`shared ${p}.tsx has no inline user-visible English`, () => {
    const bad = inlineLiterals(readFileSync(join(PAGES, '..', `${p}.tsx`), 'utf8')).filter((b) => !KEY_OR_CODE.test(b));
    assert.deepEqual(bad, [], `move these to src/renderer/ui/strings-pages.ts (or strings.ts): ${bad.join(' | ')}`);
  });
}
