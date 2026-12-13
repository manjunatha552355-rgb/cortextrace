// Renderer-side accessibility checker (item 59, decision WSF-2): the automated WCAG 2.2 AA checks that e2e runs on
// every page of the desktop app and the console, instead of axe-core (MPL-2.0 is not on the allowed licence list).
// It covers the rules it can verify from the DOM: text contrast, accessible names, roles, dialog labels, landmarks,
// focus order (positive tabindex), focusable content hidden from assistive tech, duplicate ids and target size.
// A full axe-core pass with the browser extension stays a manual check (docs/V2_MANUAL_CHECKS.md).

export interface A11yViolation { rule: string; impact: 'serious' | 'moderate'; target: string; message: string }

// ---------- colour (pure, unit tested) ----------
export type RGBA = [number, number, number, number];

/** Parses computed colours: rgb()/rgba() in comma or space syntax and color(srgb ...). Returns null when unknown. */
export function parseColor(c: string): RGBA | null {
  const s = c.trim();
  if (s === 'transparent') return [0, 0, 0, 0];
  let m = /^rgba?\(\s*([\d.]+)[\s,]+([\d.]+)[\s,]+([\d.]+)(?:\s*[,/]\s*([\d.]+%?))?\s*\)$/.exec(s);
  if (m) return [Number(m[1]), Number(m[2]), Number(m[3]), alpha(m[4])];
  m = /^color\(srgb\s+([\d.e-]+)\s+([\d.e-]+)\s+([\d.e-]+)(?:\s*\/\s*([\d.]+%?))?\s*\)$/.exec(s);
  if (m) return [Number(m[1]) * 255, Number(m[2]) * 255, Number(m[3]) * 255, alpha(m[4])];
  m = /^#([0-9a-f]{6})$/i.exec(s);
  if (m) { const n = parseInt(m[1]!, 16); return [(n >> 16) & 255, (n >> 8) & 255, n & 255, 1]; }
  return null;
}
const alpha = (a: string | undefined) => (a == null ? 1 : a.endsWith('%') ? Number(a.slice(0, -1)) / 100 : Number(a));

/** `top` drawn over an opaque `under`. */
export const over = (top: RGBA, under: RGBA): RGBA => [top[0] * top[3] + under[0] * (1 - top[3]), top[1] * top[3] + under[1] * (1 - top[3]), top[2] * top[3] + under[2] * (1 - top[3]), 1];
const lin = (v: number) => { const x = v / 255; return x <= 0.03928 ? x / 12.92 : ((x + 0.055) / 1.055) ** 2.4; };
const lum = (c: RGBA) => 0.2126 * lin(c[0]) + 0.7152 * lin(c[1]) + 0.0722 * lin(c[2]);
export function ratio(fg: RGBA, bg: RGBA): number {
  const a = lum(fg), b = lum(bg);
  return (Math.max(a, b) + 0.05) / (Math.min(a, b) + 0.05);
}
/** WCAG large text: at least 24 px, or 18.66 px bold. */
export const isLarge = (px: number, weight: number) => px >= 24 || (px >= 18.66 && weight >= 700);

// ---------- DOM rules ----------
const ROLES = new Set(['alert', 'alertdialog', 'application', 'article', 'banner', 'button', 'cell', 'checkbox', 'columnheader', 'combobox', 'complementary', 'contentinfo', 'dialog', 'document', 'feed', 'figure', 'form', 'grid', 'gridcell', 'group', 'heading', 'img', 'link', 'list', 'listbox', 'listitem', 'log', 'main', 'marquee', 'math', 'menu', 'menubar', 'menuitem', 'menuitemcheckbox', 'menuitemradio', 'navigation', 'none', 'note', 'option', 'presentation', 'progressbar', 'radio', 'radiogroup', 'region', 'row', 'rowgroup', 'rowheader', 'scrollbar', 'search', 'searchbox', 'separator', 'slider', 'spinbutton', 'status', 'switch', 'tab', 'table', 'tablist', 'tabpanel', 'term', 'textbox', 'timer', 'toolbar', 'tooltip', 'tree', 'treegrid', 'treeitem', 'graphics-document', 'graphics-object', 'graphics-symbol']);
const NEEDS_NAME = 'button, a[href], input:not([type=hidden]), select, textarea, [role=button], [role=switch], [role=tab], [role=checkbox], [role=link], [role=slider], [role=menuitem], [role=option], [role=dialog], [role=alertdialog], dialog[open], [role=img], [role=listbox], [role=tabpanel]';
const FOCUSABLE = 'a[href], button:not([disabled]), input:not([disabled]):not([type=hidden]), select:not([disabled]), textarea:not([disabled]), [tabindex]:not([tabindex="-1"]), summary';
const TARGETS = 'button, a[href], input:not([type=hidden]), select, [role=button], [role=switch], [role=tab], [role=checkbox], summary';

function describe(el: Element): string {
  const id = el.id ? `#${el.id}` : '';
  const cls = typeof el.className === 'string' && el.className ? `.${el.className.trim().split(/\s+/).slice(0, 2).join('.')}` : '';
  const text = (el.textContent ?? '').trim().slice(0, 30);
  return `${el.tagName.toLowerCase()}${id}${cls}${text ? ` "${text}"` : ''}`;
}

function visible(el: Element): boolean {
  if (!(el instanceof HTMLElement || el instanceof SVGElement)) return false;
  if (el.closest('[aria-hidden="true"], [hidden], .sr-only')) return false;
  const r = el.getBoundingClientRect();
  if (r.width === 0 && r.height === 0) return false;
  for (let e: Element | null = el; e; e = e.parentElement) {
    const s = getComputedStyle(e);
    if (s.display === 'none' || s.visibility === 'hidden' || s.contentVisibility === 'hidden') return false;
    // content of a closed <details> is not rendered (only its summary is)
    if (e instanceof HTMLDetailsElement && !e.open && !el.closest('summary')) return false;
  }
  return true;
}

function accessibleName(el: Element, doc: Document): string {
  const aria = el.getAttribute('aria-label');
  if (aria?.trim()) return aria.trim();
  const by = el.getAttribute('aria-labelledby');
  if (by) { const t = by.split(/\s+/).map((id) => doc.getElementById(id)?.textContent ?? '').join(' ').trim(); if (t) return t; }
  if (el instanceof HTMLInputElement || el instanceof HTMLSelectElement || el instanceof HTMLTextAreaElement) {
    const labels = el.labels ? [...el.labels].map((l) => l.textContent ?? '').join(' ').trim() : '';
    if (labels) return labels;
    if (el instanceof HTMLInputElement && ['button', 'submit', 'reset'].includes(el.type) && el.value) return el.value;
    const ph = el.getAttribute('placeholder');
    if (ph?.trim()) return ph.trim();
  }
  if (el.tagName === 'IMG') return (el.getAttribute('alt') ?? '').trim();
  const text = (el as HTMLElement).innerText ?? el.textContent ?? '';
  if (text.trim()) return text.trim();
  // names from child images or labelled svgs
  const img = el.querySelector('img[alt], [role=img][aria-label]');
  if (img) return (img.getAttribute('alt') ?? img.getAttribute('aria-label') ?? '').trim();
  return (el.getAttribute('title') ?? '').trim();
}

function effectiveBackground(el: Element): RGBA | null {
  const layers: RGBA[] = [];
  for (let e: Element | null = el; e; e = e.parentElement) {
    const s = getComputedStyle(e);
    if (s.backgroundImage && s.backgroundImage !== 'none') return null; // gradients and images: cannot verify
    const c = parseColor(s.backgroundColor);
    if (!c) return null;
    if (c[3] > 0) layers.push(c);
    if (c[3] >= 1) break;
  }
  let bg: RGBA = [255, 255, 255, 1];
  if (!layers.length || layers[layers.length - 1]![3] < 1) {
    const root = parseColor(getComputedStyle(document.documentElement).backgroundColor);
    if (root && root[3] > 0) bg = over(root, bg);
  }
  for (const l of layers.reverse()) bg = over(l, bg);
  return bg;
}

function translucentAncestor(el: Element): boolean {
  for (let e: Element | null = el; e; e = e.parentElement) if (Number(getComputedStyle(e).opacity) < 1) return true;
  return false;
}

/** Runs every rule on the document. `serious` violations fail e2e. */
/** Text cut with an ellipsis shows its full value as a tooltip on hover, everywhere: set when the pointer reaches a truncated box. */
export function showFullTextOnHover(doc: Document) {
  doc.addEventListener('pointerover', (e) => {
    for (let el = e.target as HTMLElement | null; el && el !== doc.body; el = el.parentElement) {
      if (getComputedStyle(el).textOverflow !== 'ellipsis') continue;
      if (el.scrollWidth > el.clientWidth + 1 && !el.title) el.title = (el.textContent ?? '').trim();
      return;
    }
  });
}

export function checkDocument(doc: Document = document): A11yViolation[] {
  const out: A11yViolation[] = [];
  const add = (rule: string, impact: A11yViolation['impact'], el: Element | null, message: string) => out.push({ rule, impact, target: el ? describe(el) : 'document', message });
  if (!doc.documentElement.getAttribute('lang')) add('html-lang', 'serious', null, 'The html element has no lang attribute.');
  if (!doc.title.trim()) add('document-title', 'serious', null, 'The document has no title.');
  const mains = [...doc.querySelectorAll('main, [role=main]')].filter(visible);
  if (mains.length !== 1) add('landmark-one-main', 'moderate', null, `Expected one main landmark, found ${mains.length}.`);
  const ids = new Map<string, number>();
  for (const el of doc.querySelectorAll('[id]')) ids.set(el.id, (ids.get(el.id) ?? 0) + 1);
  for (const [id, n] of ids) if (n > 1 && id) add('duplicate-id', 'serious', doc.getElementById(id), `id "${id}" is used ${n} times.`);
  for (const el of doc.querySelectorAll('[role]')) {
    const roles = (el.getAttribute('role') ?? '').split(/\s+/).filter(Boolean);
    if (!roles.length || !roles.some((r) => ROLES.has(r))) add('aria-roles', 'serious', el, `role="${el.getAttribute('role')}" is not a valid ARIA role.`);
  }
  for (const el of doc.querySelectorAll('[tabindex]')) if (Number(el.getAttribute('tabindex')) > 0) add('tabindex', 'serious', el, 'A positive tabindex breaks the focus order.');
  for (const el of doc.querySelectorAll('tr.clickable')) if (visible(el) && !el.hasAttribute('tabindex') && !el.querySelector(FOCUSABLE)) add('keyboard-row', 'serious', el, 'This row opens on click but cannot be reached with the keyboard (use openRow).');
  for (const el of doc.querySelectorAll('[aria-hidden="true"]')) {
    const f = [el, ...el.querySelectorAll(FOCUSABLE)].find((x) => x.matches(FOCUSABLE) && !(x as HTMLElement).inert);
    if (f) add('aria-hidden-focus', 'serious', f, 'A focusable element is hidden from assistive technology.');
  }
  for (const el of doc.querySelectorAll(NEEDS_NAME)) {
    if (!visible(el) && !el.matches('dialog[open], [role=dialog], [role=alertdialog]')) continue;
    if (el.matches('[role=tabpanel]') && !el.getAttribute('aria-labelledby') && !el.getAttribute('aria-label')) { add('aria-name', 'serious', el, 'Tab panel has no name (aria-labelledby).'); continue; }
    const name = el.matches('[role=dialog], [role=alertdialog], dialog') ? (el.getAttribute('aria-label') || (el.getAttribute('aria-labelledby') && accessibleName(el, doc)) || '') : accessibleName(el, doc);
    if (!name) add(el.matches('input, select, textarea') ? 'label' : 'accessible-name', 'serious', el, 'This control has no accessible name.');
  }
  for (const el of doc.querySelectorAll('img')) if (!el.hasAttribute('alt') && visible(el)) add('image-alt', 'serious', el, 'Image without alt text.');
  // text contrast (1.4.3)
  const walker = doc.createTreeWalker(doc.body, NodeFilter.SHOW_TEXT);
  const seen = new Set<Element>();
  for (let n = walker.nextNode(); n; n = walker.nextNode()) {
    const el = n.parentElement;
    if (!el || seen.has(el) || !n.textContent?.trim()) continue;
    seen.add(el);
    if (el.closest('svg, [aria-hidden="true"], .sr-only, option') || !visible(el)) continue;
    if (el.closest('[disabled], [aria-disabled="true"], :disabled')) continue; // inactive controls are exempt (1.4.3)
    if (translucentAncestor(el)) continue;
    const s = getComputedStyle(el);
    const fg = parseColor(s.color), bg = effectiveBackground(el);
    if (!fg || !bg) continue;
    const r = ratio(over(fg, bg), bg);
    const need = isLarge(parseFloat(s.fontSize), Number(s.fontWeight)) ? 3 : 4.5;
    if (r + 0.02 < need) add('color-contrast', 'serious', el, `Contrast ${r.toFixed(2)}:1 is below ${need}:1 (${s.color} on rgb(${bg.slice(0, 3).map(Math.round).join(', ')})).`);
  }
  // text that does not fit its box (1.4.10/1.4.12): spilling out of it or clipped without an ellipsis
  const tw = doc.createTreeWalker(doc.body, NodeFilter.SHOW_TEXT);
  const fit = new Set<Element>();
  for (let n = tw.nextNode(); n; n = tw.nextNode()) {
    const el = n.parentElement;
    if (!el || fit.has(el) || !n.textContent?.trim() || el.closest('svg, .sr-only, option, script, style, [aria-hidden="true"]') || !visible(el)) continue;
    fit.add(el);
    let box: Element = el;
    while (box.parentElement && getComputedStyle(box).display.startsWith('inline') && box !== doc.body) box = box.parentElement;
    const s = getComputedStyle(box), b = box.getBoundingClientRect();
    if (!b.width) continue;
    const range = doc.createRange(); range.selectNodeContents(n);
    const t = range.getBoundingClientRect();
    if (!t.width) continue;
    const out1 = t.right > b.right + 1 || t.left < b.left - 1;
    const scrolls = /auto|scroll/.test(s.overflowX);
    // CSS ellipsis is visual only (assistive technology reads the full text; showFullTextOnHover gives it to pointer users)
    if (s.textOverflow !== 'ellipsis' && out1 && !scrolls) {
      add(s.overflowX === 'visible' ? 'text-overflow' : 'text-clipped', 'moderate', box, `Text runs past its box by ${Math.round(Math.max(t.right - b.right, b.left - t.left))} px: "${n.textContent.trim().slice(0, 60)}".`);
    } else if (!out1 && s.whiteSpace === 'nowrap' && box.parentElement) {
      // a nowrap box (a button, a chip) sized by its text can itself run past its container
      const p = box.parentElement, pb = p.getBoundingClientRect();
      if ((b.right > pb.right + 1 || b.left < pb.left - 1) && !/auto|scroll/.test(getComputedStyle(p).overflowX)) add('text-overflow', 'moderate', box, `Box runs past its container by ${Math.round(Math.max(b.right - pb.right, pb.left - b.left))} px: "${n.textContent.trim().slice(0, 60)}".`);
    }
  }
  // SVG node text (attack chain) must stay inside its node shape; SVG has no CSS overflow, so a long label just spills out
  for (const g of doc.querySelectorAll('.chain-node')) {
    const shape = g.querySelector('path')?.getBoundingClientRect();
    if (!shape) continue;
    for (const tx of g.querySelectorAll('text')) {
      const r = tx.getBoundingClientRect();
      if (r.width && (r.right > shape.right + 1 || r.left < shape.left - 1)) add('svg-text-overflow', 'serious', tx, `Text runs past its node by ${Math.round(Math.max(r.right - shape.right, shape.left - r.left))} px: "${(tx.textContent ?? '').slice(0, 60)}".`);
    }
  }
  // reflow (1.4.10): the page pane must not scroll sideways; name the outermost element that pushes past its edge
  for (const c of doc.querySelectorAll<HTMLElement>('.content')) {
    if (c.scrollWidth <= c.clientWidth + 1) continue;
    const edge = c.getBoundingClientRect().left + c.clientWidth;
    const pushes = (el: Element) => el.getBoundingClientRect().right > edge + 1;
    for (const el of c.querySelectorAll('*')) {
      if (!pushes(el) || el.parentElement !== c && pushes(el.parentElement!) || el.closest('svg') && el.tagName !== 'svg') continue;
      let p = el.parentElement, inScroller = false;
      for (; p && p !== c; p = p.parentElement) if (/auto|scroll|hidden|clip/.test(getComputedStyle(p).overflowX)) { inScroller = true; break; }
      if (!inScroller) add('page-scroll-x', 'moderate', el, `Page scrolls sideways: this box ends ${Math.round(el.getBoundingClientRect().right - edge)} px past the pane.`);
    }
  }
  // target size (2.5.8): undersized targets pass when no other target is within the 24 px square around them
  const targets = [...doc.querySelectorAll(TARGETS)].filter((el) => visible(el) && !el.closest('p, li > a:only-child'));
  const rects = targets.map((el) => el.getBoundingClientRect());
  targets.forEach((el, i) => {
    const r = rects[i]!;
    if (r.width >= 24 && r.height >= 24) return;
    if (el.matches('input[type=checkbox], input[type=radio]') && el.closest('label')) return; // the label is the target
    const cx = r.left + r.width / 2, cy = r.top + r.height / 2;
    const clash = rects.some((o, j) => j !== i && !targets[j]!.contains(el) && !el.contains(targets[j]!) && o.left < cx + 12 && o.right > cx - 12 && o.top < cy + 12 && o.bottom > cy - 12);
    if (clash) add('target-size', 'serious', el, `Target is ${Math.round(r.width)}x${Math.round(r.height)} px and too close to another target.`);
  });
  return out;
}
