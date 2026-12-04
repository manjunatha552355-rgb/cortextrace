// In-house accessibility and contrast check for the web console e2e (the repo has no axe-core). `pageAudit` runs inside
// the page (it is serialised with toString(), so it must stay self-contained) and returns the problems it finds:
//   - accessible names on buttons, links, inputs, selects, textareas and svg images
//   - one h1, a main landmark, a lang attribute, unique ids, aria references that resolve, table header cells with scope
//   - text contrast against the composited background (WCAG 2.2 AA: 4.5:1, or 3:1 for large text), in the active theme
//   - target size of at least 24 by 24 CSS pixels for buttons and form controls (WCAG 2.2 criterion 2.5.8)
//   - no horizontal page overflow (tablet and mobile widths)
// The pure maths (`ratio`) is also exported for the unit test.
function ratio(fg, bg) {
  const lum = (c) => { const f = (v) => { v /= 255; return v <= 0.03928 ? v / 12.92 : ((v + 0.055) / 1.055) ** 2.4; }; return 0.2126 * f(c[0]) + 0.7152 * f(c[1]) + 0.0722 * f(c[2]); };
  const a = lum(fg), b = lum(bg);
  return (Math.max(a, b) + 0.05) / (Math.min(a, b) + 0.05);
}

function pageAudit(opts) {
  const o = Object.assign({ contrast: true, targets: true }, opts || {});
  const problems = [];
  const desc = (el) => `${el.tagName.toLowerCase()}${el.id ? '#' + el.id : ''}${typeof el.className === 'string' && el.className ? '.' + el.className.trim().split(/\s+/).slice(0, 2).join('.') : ''} "${(el.textContent || '').trim().replace(/\s+/g, ' ').slice(0, 28)}"`;
  const add = (kind, el, detail) => { if (problems.length < 60) problems.push({ kind, el: desc(el), detail }); };
  const shown = (el) => el.checkVisibility({ visibilityProperty: true, opacityProperty: true, contentVisibilityAuto: true });

  // ---------- parsing and compositing colours ----------
  const parse = (s) => {
    let m = /^rgba?\(([^)]+)\)$/.exec(s);
    if (m) { const p = m[1].split(/[ ,/]+/).filter(Boolean).map(Number); return [p[0], p[1], p[2], p.length > 3 ? p[3] : 1]; }
    m = /^color\(srgb ([^)]+)\)$/.exec(s);
    if (m) { const p = m[1].split(/[ /]+/).filter(Boolean).map(Number); return [p[0] * 255, p[1] * 255, p[2] * 255, p.length > 3 ? p[3] : 1]; }
    return null;
  };
  const over = (top, under) => { const a = top[3]; return [top[0] * a + under[0] * (1 - a), top[1] * a + under[1] * (1 - a), top[2] * a + under[2] * (1 - a), 1]; };
  const bgOf = (el) => {
    const layers = [];
    for (let e = el; e; e = e.parentElement) {
      const c = parse(getComputedStyle(e).backgroundColor);
      if (c && c[3] > 0) { layers.push(c); if (c[3] >= 1) break; }
    }
    let base = [255, 255, 255, 1];
    const root = parse(getComputedStyle(document.body).backgroundColor);
    if (root && root[3] >= 1) base = root;
    for (let i = layers.length - 1; i >= 0; i--) base = over(layers[i], base);
    return base;
  };
  const opacityOf = (el) => { let o2 = 1; for (let e = el; e; e = e.parentElement) o2 *= Number(getComputedStyle(e).opacity); return o2; };

  // ---------- document level ----------
  if (!document.documentElement.lang) add('lang', document.documentElement, 'html has no lang attribute');
  const h1 = document.querySelectorAll('h1');
  if (h1.length !== 1) add('h1', document.body, `expected exactly one h1, found ${h1.length}`);
  if (!document.querySelector('main')) add('landmark', document.body, 'no main landmark');
  const ids = new Map();
  for (const el of document.querySelectorAll('[id]')) { if (ids.has(el.id)) add('duplicate-id', el, `id ${el.id} is used twice`); ids.set(el.id, 1); }
  for (const el of document.querySelectorAll('[aria-labelledby],[aria-controls],[aria-describedby]')) {
    for (const a of ['aria-labelledby', 'aria-controls', 'aria-describedby']) {
      const v = el.getAttribute(a);
      if (v) for (const id of v.split(/\s+/)) if (!document.getElementById(id) && shown(el)) add('aria-ref', el, `${a} points at missing id ${id}`);
    }
  }
  for (const th of document.querySelectorAll('th')) if (!th.getAttribute('scope')) add('th-scope', th, 'th without scope');
  for (const t of document.querySelectorAll('table')) if (!t.getAttribute('aria-label') && !t.querySelector('caption')) add('table-name', t, 'table without an accessible name');

  // ---------- accessible names ----------
  const text = (el) => (el.innerText || el.textContent || '').trim();
  const nameOf = (el) => {
    const lb = el.getAttribute('aria-labelledby');
    if (lb) return lb.split(/\s+/).map((i) => { const n = document.getElementById(i); return n ? n.textContent : ''; }).join(' ').trim();
    if (el.getAttribute('aria-label')) return el.getAttribute('aria-label').trim();
    if (el.labels && el.labels.length) return [...el.labels].map((l) => l.textContent).join(' ').trim();
    if (el.tagName === 'INPUT' && ['submit', 'button'].includes(el.type)) return el.value;
    return text(el) || el.getAttribute('title') || '';
  };
  for (const el of document.querySelectorAll('button, a[href], input:not([type=hidden]), select, textarea, summary, [role=button], [role=tab], [role=switch]')) {
    if (!shown(el) && !el.closest('.sr-only')) continue;
    if (!nameOf(el)) add('name', el, 'interactive element without an accessible name');
  }
  for (const el of document.querySelectorAll('img')) if (!el.hasAttribute('alt')) add('img-alt', el, 'img without alt');
  for (const el of document.querySelectorAll('svg[role=img]')) if (!el.getAttribute('aria-label') && !el.getAttribute('aria-labelledby')) add('svg-name', el, 'svg role=img without a name');
  for (const el of document.querySelectorAll('[role=dialog]')) if (!el.getAttribute('aria-label') && !el.getAttribute('aria-labelledby')) add('dialog-name', el, 'dialog without a name');

  // ---------- contrast ----------
  if (o.contrast) {
    const walker = document.createTreeWalker(document.body, NodeFilter.SHOW_TEXT);
    const seen = new Set();
    for (let n = walker.nextNode(); n; n = walker.nextNode()) {
      if (!n.nodeValue || !n.nodeValue.trim()) continue;
      const el = n.parentElement;
      if (!el || seen.has(el) || el.closest('.sr-only, script, style, [aria-hidden=true], option')) continue;
      seen.add(el);
      if (!shown(el)) continue;
      const cs = getComputedStyle(el);
      if (el.closest(':disabled')) continue;
      const fg = parse(cs.color);
      if (!fg) continue;
      const bg = bgOf(el);
      const alpha = fg[3] * opacityOf(el);
      const eff = over([fg[0], fg[1], fg[2], alpha], bg);
      const size = parseFloat(cs.fontSize), bold = Number(cs.fontWeight) >= 700;
      const need = size >= 24 || (size >= 18.66 && bold) ? 3 : 4.5;
      const r = ratio(eff, bg);
      if (r < need) add('contrast', el, `contrast ${r.toFixed(2)}:1 is below ${need}:1 (${cs.color} on rgb(${bg.slice(0, 3).map(Math.round).join(',')}))`);
    }
  }

  // ---------- target size and overflow ----------
  if (o.targets) {
    for (const el of document.querySelectorAll('button, input:not([type=hidden]):not([type=checkbox]):not([type=radio]), select, textarea, summary, [role=tab], [role=switch]')) {
      if (!shown(el) || el.closest('.sr-only')) continue;
      const r = el.getBoundingClientRect();
      if (r.width < 24 - 0.5 || r.height < 24 - 0.5) add('target-size', el, `${Math.round(r.width)}x${Math.round(r.height)} px is below 24x24`);
    }
  }
  const root = document.documentElement;
  if (root.scrollWidth > window.innerWidth + 1) add('overflow', root, `page is ${root.scrollWidth}px wide in a ${window.innerWidth}px window`);
  const main = document.getElementById('main');
  if (main && main.scrollWidth > main.clientWidth + 1) add('overflow', main, `main is ${main.scrollWidth}px wide in ${main.clientWidth}px`);
  return { problems, text: (main || document.body).innerText.length, h1: h1.length, title: h1[0] ? h1[0].textContent.trim() : '' };
}

module.exports = { ratio, pageAudit };
