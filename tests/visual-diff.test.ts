// Visual-regression comparer (item 52): the tolerance, the failure modes and the "never overwrite a baseline" rule.
import test from 'node:test';
import assert from 'node:assert/strict';
import { mkdtempSync, readFileSync, writeFileSync, existsSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { VISUAL_TOLERANCE, compareDirs, decodePng, diffImages, encodePng, type Image } from '../scripts/visual.ts';

const img = (w: number, h: number, fill: [number, number, number, number]): Image => { const rgba = new Uint8Array(w * h * 4); for (let i = 0; i < w * h; i++) rgba.set(fill, i * 4); return { width: w, height: h, rgba }; };
const dirs = () => { const r = mkdtempSync(join(tmpdir(), 'ct-visual-')); return { base: join(r, 'base'), actual: join(r, 'actual'), diff: join(r, 'diff'), root: r }; };
const put = (dir: string, name: string, i: Image) => { writeFileSync(join(dir, name), encodePng(i)); };

test('png: encode then decode returns the same pixels', () => {
  const a = img(7, 5, [10, 200, 30, 255]); a.rgba.set([1, 2, 3, 4], 8);
  const b = decodePng(encodePng(a));
  assert.deepEqual([b.width, b.height], [7, 5]);
  assert.deepEqual([...b.rgba], [...a.rgba]);
});

test('diff: identical passes; a shift within the channel tolerance passes; a changed block fails', () => {
  const base = img(100, 100, [255, 255, 255, 255]);
  assert.equal(diffImages(base, img(100, 100, [255, 255, 255, 255])).differing, 0);
  assert.ok(diffImages(base, img(100, 100, [255 - VISUAL_TOLERANCE.channel, 255, 255, 255])).pass, 'rounding noise is tolerated');
  assert.ok(!diffImages(base, img(100, 100, [255 - VISUAL_TOLERANCE.channel - 1, 255, 255, 255])).pass, 'every pixel beyond the channel tolerance fails');
  const moved = img(100, 100, [255, 255, 255, 255]);
  for (let y = 0; y < 10; y++) for (let x = 0; x < 10; x++) moved.rgba.set([0, 0, 0, 255], (y * 100 + x) * 4); // 1 % of the pixels
  const d = diffImages(base, moved);
  assert.equal(d.differing, 100);
  assert.ok(!d.pass && d.ratio === 0.01);
  const few = img(100, 100, [255, 255, 255, 255]);
  for (let x = 0; x < 5; x++) few.rgba.set([0, 0, 0, 255], x * 4); // 5 of 10,000 = 0.05 %: at the limit
  assert.ok(diffImages(base, few).pass);
  few.rgba.set([0, 0, 0, 255], 5 * 4); // 6 pixels: over it
  assert.ok(!diffImages(base, few).pass);
  assert.ok(!diffImages(base, img(100, 99, [255, 255, 255, 255])).pass, 'a different size fails');
});

test('compare: a diff fails the run and writes a diff image; a missing baseline fails; nothing is overwritten', async () => {
  const { mkdirSync } = await import('node:fs');
  const d = dirs(); mkdirSync(d.base); mkdirSync(d.actual);
  put(d.base, 'light-home.png', img(20, 20, [255, 255, 255, 255]));
  put(d.actual, 'light-home.png', img(20, 20, [255, 255, 255, 255]));
  put(d.actual, 'dark-home.png', img(20, 20, [0, 0, 0, 255]));
  let r = compareDirs({ baselineDir: d.base, actualDir: d.actual, diffDir: d.diff });
  assert.equal(r.compared, 1);
  assert.equal(r.failures.length, 1);
  assert.match(r.failures[0]!, /no baseline for dark-home\.png/);
  // approving writes the missing baseline only
  r = compareDirs({ baselineDir: d.base, actualDir: d.actual, diffDir: d.diff, approveNew: true });
  assert.deepEqual(r.written, ['dark-home.png']);
  assert.deepEqual(r.failures, []);
  // a changed screen fails even with approveNew set: the existing baseline is not replaced
  const before = readFileSync(join(d.base, 'light-home.png'));
  put(d.actual, 'light-home.png', img(20, 20, [200, 0, 0, 255]));
  r = compareDirs({ baselineDir: d.base, actualDir: d.actual, diffDir: d.diff, approveNew: true });
  assert.equal(r.failures.length, 1);
  assert.match(r.failures[0]!, /light-home\.png differs/);
  assert.ok(existsSync(join(d.diff, 'light-home.png')));
  assert.deepEqual(readFileSync(join(d.base, 'light-home.png')), before);
  // a baseline whose screen was not captured fails; an empty capture dir fails
  put(d.base, 'hc-home.png', img(20, 20, [1, 1, 1, 255]));
  assert.ok(compareDirs({ baselineDir: d.base, actualDir: d.actual, diffDir: d.diff }).failures.some((f) => /baseline hc-home\.png was not captured/.test(f)));
  assert.ok(compareDirs({ baselineDir: d.base, actualDir: join(d.root, 'none'), diffDir: d.diff }).failures.some((f) => /no screenshots/.test(f)));
});
