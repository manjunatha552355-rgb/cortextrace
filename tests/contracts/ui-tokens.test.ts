import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { SEVERITIES } from '../../src/core/schema.ts';
import { COLORS, COLOR_ROLES, THEMES, TEXT_ROLES, SURFACE_ROLES, ON_FILL, SEVERITY, SPACE, TYPE, RADII, MOTION, contrast, riskLevel, tokensCss } from '../../src/renderer/ui/tokens.ts';
import { STRINGS_EN, t } from '../../src/renderer/ui/strings.ts';

test('contract 7: every severity has a colour, text colour, icon and label', () => {
  for (const s of SEVERITIES) {
    const m = SEVERITY[s];
    assert.match(m.color, /^var\(--sev-[a-z]+\)$/, s);
    assert.match(m.text, /^var\(--sev-[a-z]+-text\)$/, s);
    assert.match(m.icon, /^M[\d.\sMmLlHhVvAaZz-]+$/, `${s}: an SVG path`);
    assert.ok(m.label.length > 0, s);
    assert.equal(t(`severity.${s}`), m.label, `${s}: label is externalised`);
  }
  assert.equal(new Set(SEVERITIES.map((s) => SEVERITY[s].icon)).size, SEVERITIES.length, 'distinct icons, so severity never depends on colour');
  assert.equal(riskLevel(90), 'CRITICAL');
  assert.equal(riskLevel(0), 'INFO');
});

test('contract 7: all three themes define every colour role', () => {
  assert.deepEqual([...THEMES], ['light', 'dark', 'high-contrast']);
  for (const th of THEMES) assert.deepEqual(Object.keys(COLORS[th]).sort(), [...COLOR_ROLES].sort(), th);
  const css = tokensCss();
  for (const th of ['dark', 'high-contrast']) assert.ok(css.includes(`:root[data-theme='${th}']`), th);
  assert.ok(css.includes('@media (prefers-color-scheme: dark)'), 'follows the OS by default');
  assert.ok(css.includes('@media (prefers-contrast: more)'));
  assert.match(css, /@media \(prefers-reduced-motion: reduce\)[^}]*--duration-base: 0ms/);
  for (const k of [...Object.keys(SPACE).map((x) => `space-${x}`), ...Object.keys(TYPE), ...Object.keys(RADII), ...Object.keys(MOTION)]) assert.ok(css.includes(`--${k}:`), k);
});

test('contract 7: text tokens reach 4.5:1 on every surface in every theme', () => {
  const fails: string[] = [];
  for (const th of THEMES) {
    const c = COLORS[th];
    for (const fg of TEXT_ROLES) for (const bg of SURFACE_ROLES) {
      const r = contrast(c[fg], c[bg], c.bg);
      if (r < 4.5) fails.push(`${th}: ${fg} on ${bg} = ${r.toFixed(2)}`);
    }
    for (const [fg, bg] of ON_FILL) { const r = contrast(c[fg], c[bg]); if (r < 4.5) fails.push(`${th}: ${fg} on ${bg} = ${r.toFixed(2)}`); }
  }
  assert.deepEqual(fails, []);
  assert.ok(Math.abs(contrast('#000000', '#ffffff') - 21) < 0.01, 'contrast() matches WCAG');
});

test('contract 7: the shared stylesheets use only defined tokens', () => {
  const defined = new Set(tokensCss().match(/--[a-z0-9-]+(?=:)/g));
  for (const f of ['../../src/renderer/ui/components.css', '../../src/renderer/styles.css']) {
    const css = readFileSync(new URL(f, import.meta.url), 'utf8');
    const used = [...css.matchAll(/var\((--[a-z0-9-]+)/g)].map((m) => m[1]!);
    assert.deepEqual([...new Set(used.filter((v) => !defined.has(v)))], [], `${f} uses undefined tokens`);
  }
});

test('contract 7: strings are externalised with safe placeholders', () => {
  assert.equal(t('state.denied.role', { role: 'responder' }), 'This needs the responder role. Ask an admin to grant it.');
  assert.equal(t('list.selected', { count: 3 }, { 'list.selected': '{count} चयनित' }), '3 चयनित');
  assert.equal(t('state.error.support_id'), 'Support log ID: {id}', 'missing vars stay visible, not undefined');
  for (const v of Object.values(STRINGS_EN)) assert.ok(!/<[a-z]/i.test(v), 'no markup in strings');
});
