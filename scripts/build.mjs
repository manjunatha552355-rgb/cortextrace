// Bundles main + preload with esbuild and the renderer with Vite into dist/.
import { build } from 'esbuild';
import { build as viteBuild } from 'vite';
import react from '@vitejs/plugin-react';
import { cpSync, mkdirSync, rmSync, existsSync, readFileSync } from 'node:fs';
import { join, dirname } from 'node:path';
import { fileURLToPath } from 'node:url';

const root = join(dirname(fileURLToPath(import.meta.url)), '..');
const dist = join(root, 'dist');
const dev = process.argv.includes('--dev');

rmSync(dist, { recursive: true, force: true });
mkdirSync(dist, { recursive: true });

const common = { bundle: true, platform: 'node', target: 'node24', format: 'cjs', external: ['electron'], sourcemap: dev ? 'inline' : false, minify: !dev, logLevel: 'warning', legalComments: 'external' };
// Main watches and reads arbitrary user paths. Electron's patched fs treats any *.asar as an archive and keeps it
// open for the life of the process, so a stat of another app's .asar locked it (EBUSY for that app's builds and
// updates). Main never reads its own app.asar through fs (preload, icons and renderer load via Electron APIs), so
// it uses original-fs: plain files, no archive handling.
const originalFs = {
  name: 'original-fs',
  setup(b) {
    b.onResolve({ filter: /^(node:)?fs$/ }, () => ({ path: 'original-fs', external: true }));
    b.onResolve({ filter: /^(node:)?fs\/promises$/ }, () => ({ path: 'fs-promises', namespace: 'original-fs' }));
    b.onLoad({ filter: /.*/, namespace: 'original-fs' }, () => ({ contents: "module.exports = require('original-fs').promises;", loader: 'js' }));
  },
};
await build({ ...common, entryPoints: [join(root, 'src/main/main.ts')], outfile: join(dist, 'main.cjs'), plugins: [originalFs] });
if (/require\("(node:)?fs(\/promises)?"\)/.test(readFileSync(join(dist, 'main.cjs'), 'utf8'))) throw new Error('main.cjs requires asar-aware fs; it must use original-fs');
await build({ ...common, entryPoints: [join(root, 'src/main/preload.ts')], outfile: join(dist, 'preload.cjs') });

await viteBuild({
  root: join(root, 'src/renderer'),
  base: './',
  plugins: [react()],
  logLevel: 'warn',
  build: { outDir: join(dist, 'renderer'), emptyOutDir: true, sourcemap: dev, chunkSizeWarningLimit: 1500 },
});

for (const f of ['tray.png', 'trayTemplate.png', 'trayTemplate@2x.png']) {
  const src = join(root, 'build', f);
  if (existsSync(src)) cpSync(src, join(dist, f));
  else console.warn(`missing build/${f}; run: npx electron scripts/icons.cjs`);
}
console.log('build complete -> dist/');
