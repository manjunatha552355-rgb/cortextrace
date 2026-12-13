// Builds the web console (console/) with Vite into dist/console, served by the fleet server under /console/.
// Checks the output against what the server can serve and what the strict CSP allows: text assets only, no inline
// script or style in index.html.
import { build } from 'vite';
import react from '@vitejs/plugin-react';
import { readFileSync, readdirSync, rmSync, statSync } from 'node:fs';
import { extname, join, dirname } from 'node:path';
import { fileURLToPath } from 'node:url';

const root = join(dirname(fileURLToPath(import.meta.url)), '..');
const out = join(root, 'dist', 'console');
rmSync(out, { recursive: true, force: true });

await build({
  root: join(root, 'console'),
  base: '/console/',
  plugins: [react()],
  logLevel: 'warn',
  build: { outDir: out, emptyOutDir: true, sourcemap: false, assetsInlineLimit: 0, chunkSizeWarningLimit: 1500, modulePreload: { polyfill: false } },
});

const ok = new Set(['.html', '.js', '.css', '.svg', '.json', '.txt', '.webmanifest']);
const bad = [];
const walk = (d) => { for (const f of readdirSync(d)) { const p = join(d, f); if (statSync(p).isDirectory()) walk(p); else if (!ok.has(extname(f).toLowerCase())) bad.push(p); } };
walk(out);
if (bad.length) throw new Error(`dist/console holds files the server does not serve (text assets only): ${bad.join(', ')}`);
const index = readFileSync(join(out, 'index.html'), 'utf8');
if (/<script(?![^>]*\bsrc=)|<style|\son[a-z]+=/i.test(index)) throw new Error('dist/console/index.html has inline script, style or handlers; the strict CSP would block them');
console.log('console build complete -> dist/console/');
