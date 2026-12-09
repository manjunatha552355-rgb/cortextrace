// Visual regression for the e2e runs (item 52): compares the screenshots the Electron e2e captured against committed baselines.
// No image dependency: Electron's toPNG output (8-bit, non-interlaced) is decoded with node:zlib. A failing diff fails the run;
// a baseline is only ever written when none exists and E2E_VISUAL_APPROVE_NEW=1 is set, never overwritten, so a changed screen
// cannot be "fixed" by re-recording (delete the file on purpose, review the new image in the PR).
import { crc32, deflateSync, inflateSync } from 'node:zlib';
import { existsSync, mkdirSync, readFileSync, readdirSync, writeFileSync } from 'node:fs';
import { join } from 'node:path';

/**
 * Tolerance, stated once: a pixel differs when any RGBA channel is more than `channel` (of 255) away from the baseline; 8 absorbs
 * anti-aliasing and compositor rounding on the same machine. A screenshot passes when at most `ratio` of its pixels differ
 * (0.05 %: a few glyphs of a changed word, never a moved or recoloured element) and the sizes are identical.
 */
export const VISUAL_TOLERANCE = { channel: 8, ratio: 0.0005 } as const;
export interface Image { width: number; height: number; rgba: Uint8Array }

export function decodePng(buf: Uint8Array): Image {
  const b = Buffer.from(buf);
  if (b.readUInt32BE(0) !== 0x89504e47) throw new Error('not a PNG');
  let off = 8, width = 0, height = 0, depth = 0, color = 0, interlace = 0;
  const idat: Buffer[] = [];
  while (off < b.length) {
    const len = b.readUInt32BE(off), type = b.toString('latin1', off + 4, off + 8), data = b.subarray(off + 8, off + 8 + len);
    if (type === 'IHDR') { width = data.readUInt32BE(0); height = data.readUInt32BE(4); depth = data[8]!; color = data[9]!; interlace = data[12]!; }
    else if (type === 'IDAT') idat.push(data);
    else if (type === 'IEND') break;
    off += 12 + len;
  }
  if (depth !== 8 || (color !== 6 && color !== 2) || interlace !== 0) throw new Error(`unsupported PNG (depth ${depth}, colour ${color}, interlace ${interlace})`);
  const bpp = color === 6 ? 4 : 3, stride = width * bpp;
  const raw = inflateSync(Buffer.concat(idat));
  const out = new Uint8Array(width * height * 4);
  const prev = new Uint8Array(stride), cur = new Uint8Array(stride);
  for (let y = 0; y < height; y++) {
    const f = raw[y * (stride + 1)]!;
    for (let i = 0; i < stride; i++) {
      const x = raw[y * (stride + 1) + 1 + i]!, a = i >= bpp ? cur[i - bpp]! : 0, up = prev[i]!, c = i >= bpp ? prev[i - bpp]! : 0;
      const p = a + up - c, pa = Math.abs(p - a), pb = Math.abs(p - up), pc = Math.abs(p - c);
      cur[i] = (x + (f === 0 ? 0 : f === 1 ? a : f === 2 ? up : f === 3 ? (a + up) >> 1 : (pa <= pb && pa <= pc ? a : pb <= pc ? up : c))) & 255;
    }
    for (let px = 0; px < width; px++) { for (let k = 0; k < 3; k++) out[(y * width + px) * 4 + k] = cur[px * bpp + k]!; out[(y * width + px) * 4 + 3] = bpp === 4 ? cur[px * 4 + 3]! : 255; }
    prev.set(cur);
  }
  return { width, height, rgba: out };
}

export function encodePng(img: Image): Buffer {
  const chunk = (type: string, data: Buffer) => { const h = Buffer.alloc(8); h.writeUInt32BE(data.length, 0); h.write(type, 4, 'latin1'); const c = Buffer.alloc(4); c.writeUInt32BE(crc32(Buffer.concat([h.subarray(4), data])), 0); return Buffer.concat([h, data, c]); };
  const ihdr = Buffer.alloc(13); ihdr.writeUInt32BE(img.width, 0); ihdr.writeUInt32BE(img.height, 4); ihdr[8] = 8; ihdr[9] = 6;
  const raw = Buffer.alloc((img.width * 4 + 1) * img.height);
  for (let y = 0; y < img.height; y++) Buffer.from(img.rgba.buffer, img.rgba.byteOffset + y * img.width * 4, img.width * 4).copy(raw, y * (img.width * 4 + 1) + 1);
  return Buffer.concat([Buffer.from([0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a]), chunk('IHDR', ihdr), chunk('IDAT', deflateSync(raw)), chunk('IEND', Buffer.alloc(0))]);
}

export interface Diff { same_size: boolean; differing: number; ratio: number; max_delta: number; pass: boolean; image: Image | null }
export function diffImages(base: Image, actual: Image, tol: { channel: number; ratio: number } = VISUAL_TOLERANCE): Diff {
  if (base.width !== actual.width || base.height !== actual.height) return { same_size: false, differing: base.width * base.height, ratio: 1, max_delta: 255, pass: false, image: null };
  const n = base.width * base.height;
  const mark = new Uint8Array(n * 4);
  let differing = 0, max = 0;
  for (let i = 0; i < n; i++) {
    let d = 0;
    for (let k = 0; k < 4; k++) d = Math.max(d, Math.abs(base.rgba[i * 4 + k]! - actual.rgba[i * 4 + k]!));
    max = Math.max(max, d);
    if (d > tol.channel) { differing++; mark.set([255, 0, 0, 255], i * 4); } else mark.set([actual.rgba[i * 4]! >> 2, actual.rgba[i * 4 + 1]! >> 2, actual.rgba[i * 4 + 2]! >> 2, 255], i * 4);
  }
  const ratio = differing / n;
  return { same_size: true, differing, ratio, max_delta: max, pass: ratio <= tol.ratio, image: { width: base.width, height: base.height, rgba: mark } };
}

/**
 * Compares every PNG in actualDir with the same-named baseline in baselineDir. Returns one message per failure (empty = pass).
 * A baseline with no capture also fails (a screen stopped rendering). Diff images are written to diffDir for review.
 */
export function compareDirs(o: { baselineDir: string; actualDir: string; diffDir: string; approveNew?: boolean; tol?: { channel: number; ratio: number } }): { failures: string[]; compared: number; written: string[] } {
  const failures: string[] = [], written: string[] = [];
  const actual = existsSync(o.actualDir) ? readdirSync(o.actualDir).filter((f) => f.endsWith('.png')).sort() : [];
  const baselines = existsSync(o.baselineDir) ? readdirSync(o.baselineDir).filter((f) => f.endsWith('.png')) : [];
  if (!actual.length) failures.push(`visual: no screenshots were captured in ${o.actualDir}`);
  let compared = 0;
  for (const f of actual) {
    const bp = join(o.baselineDir, f);
    const shot = readFileSync(join(o.actualDir, f));
    if (!existsSync(bp)) {
      if (o.approveNew) { mkdirSync(o.baselineDir, { recursive: true }); writeFileSync(bp, shot); written.push(f); }
      else failures.push(`visual: no baseline for ${f} in ${o.baselineDir} (review the capture, then add it deliberately with E2E_VISUAL_APPROVE_NEW=1; existing baselines are never overwritten)`);
      continue;
    }
    compared++;
    const base = decodePng(readFileSync(bp)), act = decodePng(shot);
    const d = diffImages(base, act, o.tol);
    if (d.pass) continue;
    if (d.image) { mkdirSync(o.diffDir, { recursive: true }); writeFileSync(join(o.diffDir, f), encodePng(d.image)); }
    failures.push(d.same_size
      ? `visual: ${f} differs from its baseline: ${d.differing} pixels (${(d.ratio * 100).toFixed(3)} %, max channel delta ${d.max_delta}); tolerance ${(VISUAL_TOLERANCE.ratio * 100).toFixed(2)} % of pixels beyond ${VISUAL_TOLERANCE.channel}/255; diff image in ${o.diffDir}`
      : `visual: ${f} is ${act.width}x${act.height}, its baseline ${base.width}x${base.height} (window or display scale changed)`);
  }
  for (const f of baselines) if (!actual.includes(f)) failures.push(`visual: baseline ${f} was not captured this run (the screen stopped rendering or was removed)`);
  return { failures, compared, written };
}
