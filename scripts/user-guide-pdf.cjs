// Builds the designed user guide (HTML + PDF) from docs/user-guide/*.md.
// Run: npx electron scripts/user-guide-pdf.cjs   -> docs/user-guide/CortexTrace-User-Guide.{html,pdf}
// Run: npx electron scripts/user-guide-pdf.cjs product   -> product-release/CortexTrace-Product-Guide.{html,pdf}, from one Markdown file
// The Markdown stays the source of truth; this only lays it out for print. It handles the subset the guide uses:
// headings, paragraphs, lists, tables, block quotes, code blocks, images, links, bold, italics and inline code.
const { app, BrowserWindow } = require('electron');
const { readFileSync, writeFileSync, readdirSync } = require('node:fs');
const { join, resolve } = require('node:path');
const { pathToFileURL } = require('node:url');

const product = process.argv.includes('product');
const dir = product ? resolve(__dirname, '..', 'product-release') : resolve(__dirname, '..', 'docs', 'user-guide');
const name = product ? 'Product Guide' : 'User Guide', out = `CortexTrace-${name.replace(' ', '-')}`;
const lede = product ? 'See what your AI agents do. Stop the risky action before it runs. Prove it afterwards.' : 'See what the AI agents on your computer are doing, get told when it looks risky, and stop a risky action before it runs.';
const { version } = require('../package.json');
const esc = (s) => s.replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;');
const slug = (s) => s.toLowerCase().replace(/<[^>]+>/g, '').replace(/[^a-z0-9 -]/g, '').trim().replace(/ /g, '-');

function inline(s, file) {
  const codes = [];
  s = s.replace(/`([^`]+)`/g, (_, c) => `\u0000${codes.push(esc(c)) - 1}\u0000`);
  s = esc(s)
    .replace(/!\[([^\]]*)\]\(([^)]+)\)/g, (_, alt, src) => `<figure><img src="${src}" alt="${alt}"><figcaption>${alt}</figcaption></figure>`)
    .replace(/\[([^\]]+)\]\(([^)]+)\)/g, (_, t, href) => {
      const m = href.match(/^([0-9a-z-]+\.md|README\.md)?(#[a-z0-9-]+)?$/i);
      if (m && (m[1] || m[2])) return `<a href="#${m[2] ? m[2].slice(1) : 'ch-' + (m[1] || file).replace(/\.md$/, '')}">${t}</a>`;
      // a relative link would become a file:// path of this computer in the PDF
      return `<a href="${new URL(href, `https://github.com/manjunatha552355-rgb/cortextrace/blob/main/${product ? 'product-release' : 'docs/user-guide'}/`).href}">${t}</a>`;
    })
    .replace(/\*\*([^*]+)\*\*/g, '<strong>$1</strong>').replace(/(^|[\s(])\*([^*\s][^*]*)\*/g, '$1<em>$2</em>');
  return s.replace(/\u0000(\d+)\u0000/g, (_, i) => `<code>${codes[+i]}</code>`);
}

function md(src, file) {
  const out = [], lines = src.replace(/\r/g, '').split('\n');
  for (let i = 0; i < lines.length;) {
    const l = lines[i];
    if (!l.trim() || /^---$/.test(l)) { i++; continue; }
    if (l.startsWith('<p align') || l.startsWith('<h1 align')) { i++; continue; } // GitHub-only centring header; the cover replaces it
    if (l.startsWith('```')) { const b = []; for (i++; i < lines.length && !lines[i].startsWith('```'); i++) b.push(esc(lines[i])); i++; out.push(`<pre>${b.join('\n')}</pre>`); continue; }
    const h = l.match(/^(#{1,3}) (.*)$/);
    if (h) { const n = h[1].length, t = inline(h[2], file); out.push(`<h${n} id="${n === 1 ? 'ch-' + file.replace(/\.md$/, '') : slug(h[2])}">${t}</h${n}>`); i++; continue; }
    if (l.startsWith('|')) {
      const rows = []; for (; i < lines.length && lines[i].startsWith('|'); i++) rows.push(lines[i]);
      const cells = (r) => r.replace(/^\||\|$/g, '').split(/(?<!\\)\|/).map((c) => inline(c.trim().replace(/\\\|/g, '|'), file));
      const head = cells(rows[0]), body = rows.slice(2).map(cells);
      out.push(`<table><thead><tr>${head.map((c) => `<th>${c}</th>`).join('')}</tr></thead><tbody>${body.map((r) => `<tr>${r.map((c) => `<td>${c}</td>`).join('')}</tr>`).join('')}</tbody></table>`);
      continue;
    }
    if (l.startsWith('>')) { const b = []; for (; i < lines.length && lines[i].startsWith('>'); i++) b.push(lines[i].replace(/^> ?/, '')); out.push(`<aside>${inline(b.join(' '), file)}</aside>`); continue; }
    if (/^(\d+\.|-) /.test(l)) {
      const ordered = /^\d+\./.test(l), start = ordered ? ` start="${parseInt(l, 10)}"` : '', items = [];
      for (; i < lines.length && /^(\d+\.|-|  +[-\w`*])/.test(lines[i]) && lines[i].trim(); i++) {
        if (/^(\d+\.|-) /.test(lines[i])) items.push(lines[i].replace(/^(\d+\.|-) /, ''));
        else items[items.length - 1] += (/^\s+- /.test(lines[i]) ? '<br>• ' : ' ') + lines[i].trim().replace(/^- /, '');
      }
      out.push(`<${ordered ? 'ol' : 'ul'}${start}>${items.map((t) => `<li>${inline(t, file).replace(/&lt;br&gt;• /g, '<br>• ')}</li>`).join('')}</${ordered ? 'ol' : 'ul'}>`);
      continue;
    }
    const p = []; for (; i < lines.length && lines[i].trim() && !/^(#|\||>|```|(\d+\.|-) )/.test(lines[i]); i++) p.push(lines[i]);
    const html = inline(p.join(' '), file);
    out.push(html.startsWith('<figure>') ? html : `<p>${html}</p>`);
  }
  return out.join('\n');
}

// chapters: one file each in the user guide, one "# " heading each in the product guide
const parts = product
  ? readFileSync(join(dir, `${out}.md`), 'utf8').replace(/\r/g, '').split(/^(?=# )/m).filter((s) => s.trim()).map((s, i) => [`product-${i + 1}.md`, s])
  : readdirSync(dir).filter((f) => /^\d\d-.*\.md$/.test(f)).sort().map((f) => [f, readFileSync(join(dir, f), 'utf8')]);
const strip = (s) => s.replace(/^\[Guide home\].*$/m, ''); // chapter nav lines are for GitHub; the PDF has contents and page numbers
const intro = product ? '' : `<section class="front"><h1 id="ch-README">Welcome</h1>${md(readFileSync(join(dir, 'README.md'), 'utf8').replace(/^# .*$/m, ''), 'README.md')}</section>`;
const chapters = parts.map(([f, src]) => `<section class="chapter">${md(strip(src), f)}</section>`).join('\n');
const toc = parts.map(([f, src]) => { const t = src.match(/^# (.*)$/m)[1]; return `<li><a href="#ch-${f.replace(/\.md$/, '')}">${esc(t)}</a></li>`; }).join('');
const logo = readFileSync(resolve(__dirname, '..', 'build', 'logo.svg'), 'utf8');

const html = `<!doctype html><html lang="en"><head><meta charset="utf-8"><title>CortexTrace ${name} ${version}</title>
<style>
@page { size: A4; margin: 22mm 20mm 24mm; }
@page :first { margin: 0; }
:root { --ink: #16181d; --ink-2: #4a4f59; --ink-3: #6b7180; --line: #e3e5ea; --wash: #f5f6f8; --accent: #1f6fd1; --accent-wash: #eaf2fc; }
* { box-sizing: border-box; }
html { font: 10.5pt/1.55 "Segoe UI", -apple-system, "SF Pro Text", "Helvetica Neue", Arial, sans-serif; color: var(--ink); -webkit-print-color-adjust: exact; }
body { margin: 0; }
.cover { height: 297mm; padding: 34mm 24mm 26mm; display: flex; flex-direction: column; background: #0f1724; color: #fff; page-break-after: always; }
.cover .mark { width: 22mm; height: 22mm; } .cover .mark svg { width: 100%; height: 100%; }
.cover .kicker { margin-top: 62mm; font-size: 10pt; letter-spacing: .16em; text-transform: uppercase; color: #8fb6ec; font-weight: 600; }
.cover h1 { font-size: 40pt; line-height: 1.05; margin: 6mm 0 0; letter-spacing: -.02em; font-weight: 700; }
.cover .lede { font-size: 13pt; color: #c9d3e2; max-width: 128mm; margin-top: 8mm; line-height: 1.5; }
.cover .foot { margin-top: auto; display: flex; justify-content: space-between; font-size: 9pt; color: #8d99ad; border-top: 1px solid #2a3547; padding-top: 5mm; }
.front, .chapter { page-break-before: always; }
.toc ol { padding: 0; list-style: none; counter-reset: c; } .toc li { counter-increment: c; padding: 3mm 0; border-bottom: 1px solid var(--line); font-size: 12pt; }
.toc a { color: var(--ink); text-decoration: none; }
h1 { font-size: 24pt; letter-spacing: -.015em; line-height: 1.15; margin: 0 0 6mm; padding-bottom: 4mm; border-bottom: 3px solid var(--accent); }
h2 { font-size: 14.5pt; margin: 9mm 0 2.5mm; letter-spacing: -.005em; page-break-after: avoid; }
h3 { font-size: 11.5pt; margin: 6mm 0 2mm; color: var(--ink); page-break-after: avoid; }
p, li { color: var(--ink-2); } p { margin: 0 0 3mm; } strong { color: var(--ink); font-weight: 600; }
ul, ol { padding-left: 6mm; margin: 0 0 3.5mm; } li { margin: 1mm 0; break-inside: avoid; }
p:has(> strong:only-child) { break-after: avoid; } h2 + p, h3 + p { break-before: avoid; }
a { color: var(--accent); text-decoration: none; }
code { font: 9pt/1.4 Consolas, "SF Mono", Menlo, monospace; background: var(--wash); border: 1px solid var(--line); border-radius: 3px; padding: 0 1.2mm; color: var(--ink); overflow-wrap: anywhere; }
pre { font: 9pt/1.5 Consolas, "SF Mono", Menlo, monospace; background: #0f1724; color: #e6edf7; padding: 4mm 5mm; border-radius: 2mm; white-space: pre-wrap; overflow-wrap: anywhere; page-break-inside: avoid; margin: 0 0 4mm; }
table { width: 100%; border-collapse: collapse; margin: 1mm 0 5mm; font-size: 9.5pt; page-break-inside: auto; }
th { text-align: left; font-weight: 600; color: var(--ink); background: var(--wash); border-bottom: 1.5px solid var(--ink-3); padding: 2mm 2.5mm; }
td { border-bottom: 1px solid var(--line); padding: 2mm 2.5mm; vertical-align: top; color: var(--ink-2); }
tr { page-break-inside: avoid; }
aside { background: var(--accent-wash); border-left: 3px solid var(--accent); padding: 3mm 4.5mm; margin: 0 0 4.5mm; border-radius: 0 1.5mm 1.5mm 0; color: var(--ink-2); page-break-inside: avoid; }
figure { margin: 2mm 0 6mm; page-break-inside: avoid; }
figure img { break-inside: avoid; width: 100%; border: 1px solid var(--line); border-radius: 2mm; box-shadow: 0 1mm 4mm rgb(15 23 36 / .08); display: block; }
figcaption { font-size: 8.5pt; color: var(--ink-3); margin-top: 2mm; }
${product ? 'figure { width: 84%; margin-bottom: 4mm; }' : ''}
</style></head><body>
<section class="cover">
  <div class="mark">${logo}</div>
  <div class="kicker">${name} · Version ${version}</div>
  <h1>CortexTrace</h1>
  <div class="lede">${lede}</div>
  <div class="foot"><span>Windows · macOS · Linux</span><span>December 2026</span></div>
</section>
<section class="front toc"><h1 id="contents">Contents</h1><ol>${toc}</ol></section>
${intro}
${chapters}
</body></html>`;

const htmlPath = join(dir, `${out}.html`);
writeFileSync(htmlPath, html);

app.whenReady().then(async () => {
  const w = new BrowserWindow({ show: false, webPreferences: { offscreen: true } });
  await w.loadURL(pathToFileURL(htmlPath).href);
  await w.webContents.executeJavaScript('Promise.all([...document.images].map((i) => i.complete ? 0 : new Promise((r) => { i.onload = i.onerror = r; })))');
  const pdf = await w.webContents.printToPDF({
    pageSize: 'A4', printBackground: true, preferCSSPageSize: true, displayHeaderFooter: true,
    headerTemplate: '<span></span>',
    footerTemplate: `<div style="width:100%;font:8px Segoe UI,Arial,sans-serif;color:#6b7180;padding:0 20mm;display:flex;justify-content:space-between"><span>CortexTrace ${name} · ${version}</span><span><span class="pageNumber"></span> / <span class="totalPages"></span></span></div>`,
  });
  writeFileSync(join(dir, `${out}.pdf`), pdf);
  console.log(`${name.toLowerCase()}: ${parts.length} chapters, ${(pdf.length / 1024 / 1024).toFixed(1)} MB PDF`);
  app.quit();
});
