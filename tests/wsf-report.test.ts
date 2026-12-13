// WS-F item 61: PPTX export, branding and contrast, scheduled delivery, golden files for the report model.
import test from 'node:test';
import assert from 'node:assert/strict';
import { crc32 as zcrc32 } from 'node:zlib';
import { readFileSync, readdirSync, existsSync, statSync, mkdirSync, writeFileSync } from 'node:fs';
import { join } from 'node:path';
import { buildReport, reportMarkdown, reportCsv, reportHtml, resolveBranding, contrastRatio, readableOn, textAccent, incidentStats, toBase64, DEFAULT_ACCENT, type ReportInput } from '../src/renderer/ui/report.ts';
import { reportPptx, zipStore } from '../src/renderer/ui/report-pptx.ts';
import { scorePosture } from '../src/renderer/ui/posture.ts';
import { lastSlot, dueSchedules } from '../src/core/report-schedule.ts';
import { configSchema, weakenings, defaultConfig } from '../src/core/config.ts';
import { withEngine, tempDir } from './helpers.ts';

// A 1x1 PNG, the smallest real logo.
const PNG = Buffer.from('iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAYAAAAfFcSJAAAADUlEQVR42mNkYPhfDwAChwGA60e6kgAAAABJRU5ErkJggg==', 'base64');
const logoUrl = `data:image/png;base64,${PNG.toString('base64')}`;

// ---- a reader for the zips we write (stored entries only), independent of the writer
function unzip(buf: Uint8Array): Map<string, Uint8Array> {
  const dv = new DataView(buf.buffer, buf.byteOffset, buf.byteLength);
  let e = buf.length - 22;
  while (dv.getUint32(e, true) !== 0x06054b50) e--;
  const n = dv.getUint16(e + 10, true);
  let p = dv.getUint32(e + 16, true);
  const out = new Map<string, Uint8Array>();
  for (let i = 0; i < n; i++) {
    assert.equal(dv.getUint32(p, true), 0x02014b50, 'central directory signature');
    const method = dv.getUint16(p + 10, true), crc = dv.getUint32(p + 16, true), size = dv.getUint32(p + 24, true), nl = dv.getUint16(p + 28, true), el = dv.getUint16(p + 30, true), cl = dv.getUint16(p + 32, true), off = dv.getUint32(p + 42, true);
    const name = Buffer.from(buf.subarray(p + 46, p + 46 + nl)).toString('utf8');
    assert.equal(method, 0);
    assert.equal(dv.getUint32(off, true), 0x04034b50, `local header of ${name}`);
    const data = buf.subarray(off + 30 + dv.getUint16(off + 26, true) + dv.getUint16(off + 28, true), off + 30 + dv.getUint16(off + 26, true) + dv.getUint16(off + 28, true) + size);
    assert.equal(zcrc32(data), crc, `crc of ${name}`);
    out.set(name, data);
    p += 46 + nl + el + cl;
  }
  return out;
}
const str = (b: Uint8Array) => Buffer.from(b).toString('utf8');
/** Tag balance check: every opening tag has its close and nothing is left open (the XML we generate has no CDATA or comments). */
function wellFormed(xml: string) {
  const stack: string[] = [];
  for (const m of xml.replace(/<\?[^>]*\?>/g, '').matchAll(/<(\/?)([A-Za-z0-9:_-]+)[^>]*?(\/?)>/g)) {
    if (m[3]) continue;
    if (m[1]) assert.equal(stack.pop(), m[2], `unexpected </${m[2]}>`); else stack.push(m[2]!);
  }
  assert.deepEqual(stack, []);
}

const posture = scorePosture([{ id: 'mcp', label: '12 MCP servers waiting for review', count: 12, weight: 2, fix: { label: 'Review now', target: 'mcp' } }, { id: 'gate.observe', label: 'The gate only observes', count: 1, weight: 10, fix: { label: 'Turn on', target: 'settings' } }], 5);
const input: ReportInput = { type: 'weekly', period: { from: Date.UTC(2026, 10, 24), to: Date.UTC(2026, 11, 1) }, generated_at: Date.UTC(2026, 11, 1), posture, posture_trend: [{ at: Date.UTC(2026, 10, 24), score: 60 }], incidents: { total: 3, by_severity: { HIGH: 2, LOW: 1 }, median_response_minutes: 14 }, adoption: { agents: 4, sessions: 52, users: null }, shadow_ai: 2, blocked: 5, scope: 'This device' };

test('pptx: valid package with every required part, relationships and content types resolving', () => {
  const r = buildReport(input);
  const files = unzip(reportPptx(r));
  for (const part of ['[Content_Types].xml', '_rels/.rels', 'ppt/presentation.xml', 'ppt/_rels/presentation.xml.rels', 'ppt/slideMasters/slideMaster1.xml', 'ppt/slideLayouts/slideLayout1.xml', 'ppt/theme/theme1.xml', 'docProps/core.xml', 'docProps/app.xml']) assert.ok(files.has(part), `missing ${part}`);
  assert.equal([...files.keys()].filter((k) => /^ppt\/slides\/slide\d+\.xml$/.test(k)).length, r.sections.length + 1, 'title slide plus one per section');
  for (const [name, data] of files) if (/\.(xml|rels)$/.test(name)) wellFormed(str(data));
  const types = str(files.get('[Content_Types].xml')!);
  for (const m of types.matchAll(/PartName="\/([^"]+)"/g)) assert.ok(files.has(m[1]!), `content type for missing part ${m[1]}`);
  // every relationship target exists
  for (const [name, data] of files) {
    if (!name.endsWith('.rels')) continue;
    const base = name.replace(/_rels\/[^/]+$/, '');
    for (const m of str(data).matchAll(/Target="([^"]+)"/g)) {
      const parts = (base + m[1]!).split('/'); const out: string[] = [];
      for (const s of parts) s === '..' ? out.pop() : out.push(s);
      assert.ok(files.has(out.join('/')), `${name} points at missing ${out.join('/')}`);
    }
  }
  const s1 = str(files.get('ppt/slides/slide1.xml')!), s2 = str(files.get('ppt/slides/slide2.xml')!);
  assert.match(s1, /Weekly security summary/);
  assert.match(s2, /Posture score 66 of 100/);
  assert.ok(!/<p:pic>/.test(s1), 'no picture without a logo');
});

test('pptx: escapes text and embeds a logo', () => {
  const r = buildReport({ ...input, scope: '<b>A & B</b>' });
  const files = unzip(reportPptx(r, resolveBranding({ accent: '#aa2200', logo_data_url: logoUrl })));
  assert.ok(files.has('ppt/media/logo.png'));
  assert.deepEqual([...files.get('ppt/media/logo.png')!], [...PNG]);
  const s1 = str(files.get('ppt/slides/slide1.xml')!);
  assert.match(s1, /&lt;b&gt;A &amp; B&lt;\/b&gt;/);
  assert.match(s1, /<p:pic>/);
  assert.match(str(files.get('[Content_Types].xml')!), /Extension="png"/);
  wellFormed(s1);
});

test('zip writer: round-trips arbitrary bytes', () => {
  const data = new Uint8Array(70_000).map((_, i) => (i * 31) & 255);
  const m = unzip(zipStore([{ name: 'a/b.bin', data }, { name: 'empty', data: new Uint8Array(0) }]));
  assert.deepEqual([...m.get('a/b.bin')!], [...data]);
  assert.equal(m.get('empty')!.length, 0);
});

test('branding: text stays at 4.5:1 for any accent', () => {
  for (const h of [0, 10, 30, 55, 80, 120, 160, 200, 240, 280, 320]) for (const [s, l] of [[100, 50], [100, 70], [60, 30], [40, 90], [100, 15], [0, 50]] as const) {
    const a = hsl(h, s, l);
    assert.ok(contrastRatio(readableOn(a), a) >= 4.5, `title on ${a}`);
    assert.ok(contrastRatio(textAccent(a), '#ffffff') >= 4.5, `heading ${a}`);
    assert.ok(contrastRatio(textAccent(a, '#101010'), '#101010') >= 4.5, `heading on dark ${a}`);
  }
  assert.ok(contrastRatio('#000000', '#ffffff') > 20.9);
});
function hsl(h: number, s: number, l: number) {
  const k = (n: number) => (n + h / 30) % 12, a = (s / 100) * Math.min(l / 100, 1 - l / 100);
  const f = (n: number) => Math.round(255 * (l / 100 - a * Math.max(-1, Math.min(k(n) - 3, Math.min(9 - k(n), 1)))));
  return `#${[f(0), f(8), f(4)].map((v) => v.toString(16).padStart(2, '0')).join('')}`;
}

test('branding: only real PNG or JPEG logos and valid accents are accepted', () => {
  assert.equal(resolveBranding(null).accent, DEFAULT_ACCENT);
  assert.equal(resolveBranding({ accent: 'red' }).accent, DEFAULT_ACCENT);
  assert.equal(resolveBranding({ accent: '#ABCDEF' }).accent, '#abcdef');
  assert.ok(resolveBranding({ logo_data_url: logoUrl }).logo);
  assert.equal(resolveBranding({ logo_data_url: 'data:image/svg+xml;base64,PHN2Zz48L3N2Zz4=' }).logo, null, 'svg can carry script');
  assert.equal(resolveBranding({ logo_data_url: `data:image/jpeg;base64,${PNG.toString('base64')}` }).logo, null, 'declared type must match the bytes');
  assert.equal(resolveBranding({ logo_data_url: 'data:image/png;base64,!!!' }).logo, null);
  assert.throws(() => configSchema.parse({ reports: { branding: { logo_data_url: 'javascript:alert(1)' } } }));
  assert.throws(() => configSchema.parse({ reports: { branding: { accent: 'url(x)' } } }));
});

test('branding: applied to the HTML export, with readable text and no remote assets', () => {
  const html = reportHtml(buildReport(input), resolveBranding({ accent: '#ffee00', logo_data_url: logoUrl }));
  assert.match(html, /background:#ffee00;color:#000000/, 'dark text on a light accent');
  assert.match(html, /<img src="data:image\/png;base64,/);
  assert.ok(!/https?:\/\//.test(html));
  assert.match(reportHtml(buildReport(input), resolveBranding({ accent: '#102a6b' })), /background:#102a6b;color:#ffffff/);
});

test('incidentStats: top severity per incident and median response', () => {
  const s = incidentStats([
    { incident_id: 'a', severity: 'LOW', first_ts: 0, acked_at: 10 * 60_000 }, { incident_id: 'a', severity: 'HIGH', first_ts: 0 },
    { incident_id: 'b', severity: 'LOW', first_ts: 0, acked_at: 30 * 60_000 }, { incident_id: 'c', severity: 'MEDIUM', first_ts: 0 },
  ]);
  assert.deepEqual(s, { total: 3, by_severity: { HIGH: 1, LOW: 1, MEDIUM: 1 }, median_response_minutes: 20 });
  assert.deepEqual(incidentStats([]), { total: 0, by_severity: {}, median_response_minutes: null });
});

// ---- scheduling
const sched = (o: object = {}) => configSchema.parse({ reports: { schedules: [{ id: 's1', type: 'weekly', cadence: 'weekly', hour: 7, formats: ['md'], folder: process.platform === 'win32' ? 'C:\\reports' : '/tmp/reports', ...o }] } }).reports.schedules[0]!;
test('schedule: slots are the latest daily, Monday or first-of-month time', () => {
  const wed = new Date(2026, 11, 2, 10, 0).getTime(); // Wed 2 Dec 2026 10:00 local
  assert.equal(lastSlot(sched({ cadence: 'daily' }), wed), new Date(2026, 11, 2, 7).getTime());
  assert.equal(lastSlot(sched({ cadence: 'daily', hour: 12 }), wed), new Date(2026, 11, 1, 12).getTime());
  assert.equal(lastSlot(sched(), wed), new Date(2026, 11, 2 - 2, 7).getTime(), 'Monday 30 Nov');
  assert.equal(lastSlot(sched({ cadence: 'monthly' }), wed), new Date(2026, 11, 1, 7).getTime());
  assert.equal(lastSlot(sched({ cadence: 'monthly' }), new Date(2026, 11, 1, 6).getTime()), new Date(2026, 10, 1, 7).getTime());
});
test('schedule: slots follow the local time zone, across daylight saving changes', () => {
  const before = process.env.TZ;
  const slot = (tz: string, o: object, now: string) => { process.env.TZ = tz; return new Date(lastSlot(sched(o), Date.parse(now))).toISOString(); };
  try {
    // the same instant is a different day, so a different slot, per zone (Sun 22:00 in New York, Mon 07:30 in Kolkata, Mon 15:00 in Auckland in NZDT)
    const at = '2026-12-07T02:00:00Z';
    assert.equal(slot('America/New_York', {}, at), '2026-11-30T12:00:00.000Z', 'still Sunday: last Monday 07:00 EST');
    assert.equal(slot('Asia/Kolkata', {}, at), '2026-12-07T01:30:00.000Z', 'Monday 07:00 IST just passed');
    assert.equal(slot('Pacific/Auckland', {}, at), '2026-12-06T18:00:00.000Z', 'Monday 07:00 NZDT');
    // 07:00 stays 07:00 on the wall clock when the offset changes (US clocks go forward on 8 March and back on 1 November 2026)
    assert.equal(slot('America/New_York', { cadence: 'daily' }, '2026-03-07T20:00:00Z'), '2026-03-07T12:00:00.000Z');
    assert.equal(slot('America/New_York', { cadence: 'daily' }, '2026-03-08T20:00:00Z'), '2026-03-08T11:00:00.000Z');
    assert.equal(slot('America/New_York', { cadence: 'monthly' }, '2026-11-15T20:00:00Z'), '2026-11-01T12:00:00.000Z');
    // 02:00 does not exist on 8 March: the report still runs once that day, at 03:00 EDT
    assert.equal(slot('America/New_York', { cadence: 'daily', hour: 2 }, '2026-03-08T20:00:00Z'), '2026-03-08T07:00:00.000Z');
    // 01:00 happens twice on 1 November: one slot, not two
    const twice = ['2026-11-01T05:30:00Z', '2026-11-01T06:30:00Z'].map((n) => slot('America/New_York', { cadence: 'daily', hour: 1 }, n));
    assert.equal(twice[0], twice[1]);
  } finally { if (before === undefined) delete process.env.TZ; else process.env.TZ = before; }
});
test('schedule: first sight only marks, later slots run once, disabled never', () => {
  const s = sched({ cadence: 'daily' });
  const t0 = new Date(2026, 11, 2, 10).getTime();
  assert.deepEqual(dueSchedules([s], {}, t0), { due: [], seen: ['s1'] });
  assert.equal(dueSchedules([s], { s1: t0 }, t0 + 3600_000).due.length, 0, 'same day, already seen');
  const next = new Date(2026, 11, 3, 7, 1).getTime();
  assert.equal(dueSchedules([s], { s1: t0 }, next).due.length, 1);
  assert.equal(dueSchedules([s], { s1: lastSlot(s, next) }, next).due.length, 0, 'delivered');
  assert.equal(dueSchedules([sched({ enabled: false, cadence: 'daily' })], { s1: 0 }, next).due.length, 0);
});

test('config: schedules need an absolute folder; a new delivery folder is a weakening needing a reason', () => {
  assert.throws(() => sched({ folder: 'relative/dir' }));
  assert.throws(() => sched({ formats: [] }));
  const a = defaultConfig(), b = configSchema.parse({ reports: { schedules: [sched()] } });
  assert.deepEqual(weakenings(a, b), ['deliver reports to a new folder']);
  assert.deepEqual(weakenings(b, a), [], 'removing a schedule is not weakening');
  assert.deepEqual(weakenings(a, configSchema.parse({ reports: { branding: { accent: '#112233' } } })), []);
});

test('engine: a due schedule writes user-only files to its folder and is audited; a failing folder is audited and does not stop others', async () => {
  const out = tempDir('ct-rep-');
  try {
    await withEngine(async (e) => {
      const good = { id: 'good', type: 'weekly', cadence: 'daily', hour: 7, formats: ['pptx', 'html', 'md', 'csv'], folder: join(out.dir, 'nested', 'reports') };
      const blocker = join(out.dir, 'file-not-folder');
      (await import('node:fs')).writeFileSync(blocker, 'x');
      const bad = { id: 'bad', type: 'monthly', cadence: 'daily', hour: 7, formats: ['md'], folder: join(blocker, 'sub') };
      e.config.update({ reports: { schedules: [good, bad], branding: { accent: '#aa2200', logo_data_url: logoUrl } } });
      const day1 = new Date(2026, 11, 2, 10).getTime();
      assert.deepEqual(e.runReportSchedules(day1), [], 'first sight: nothing delivered');
      const day2 = new Date(2026, 11, 3, 8).getTime();
      assert.deepEqual(e.runReportSchedules(day2).sort(), ['bad', 'good']);
      assert.deepEqual(e.runReportSchedules(day2 + 60_000), [], 'not twice for the same slot');
      const files = readdirSync(good.folder);
      assert.deepEqual(files.map((f) => f.split('.').pop()).sort(), ['csv', 'html', 'md', 'pptx']);
      const pptx = readFileSync(join(good.folder, files.find((f) => f.endsWith('.pptx'))!));
      assert.ok(unzip(pptx).has('ppt/media/logo.png'), 'branding applied to the scheduled PPTX');
      assert.match(readFileSync(join(good.folder, files.find((f) => f.endsWith('.html'))!), 'utf8'), /#aa2200/);
      const md = readFileSync(join(good.folder, files.find((f) => f.endsWith('.md'))!), 'utf8');
      assert.match(md, /points since 2026-12-0[12]\./, 'compared with the score of the day before');
      assert.equal(e.postureHistory().length, 2, 'one score a day');
      if (process.platform !== 'win32') assert.equal(statSync(join(good.folder, files[0]!)).mode & 0o077, 0, 'user-only');
      const actions = e.audit.list({ limit: 50 } as any).entries.map((a) => a.action);
      assert.ok(actions.includes('report.scheduled'));
      assert.ok(actions.includes('report.schedule_failed'));
      assert.ok(existsSync(join(e.dataDir, 'report-schedules.json')));
    });
  } finally { out.cleanup(); }
});

// ---- golden files: the report model for fixed inputs. Review the diff of tests/golden before accepting any change.
const GOLD = join(import.meta.dirname, 'golden');
// Golden files are written only on request: WRITE_GOLDEN_IF_MISSING=1 creates missing ones, WRITE_GOLDEN=1 rewrites all. Review `git diff tests/golden` before committing either.
const gold = (name: string, actual?: string) => {
  const f = join(GOLD, name);
  if (actual !== undefined && ((!existsSync(f) && process.env.WRITE_GOLDEN_IF_MISSING === '1') || process.env.WRITE_GOLDEN === '1')) { mkdirSync(GOLD, { recursive: true }); writeFileSync(f, actual); }
  return readFileSync(f, 'utf8');
};
const brand = resolveBranding({ accent: '#1f4fd8', logo_data_url: logoUrl });
const cases: [string, ReportInput][] = [
  ['weekly', input],
  ['empty', { ...input, type: 'monthly', incidents: { total: 0, by_severity: {}, median_response_minutes: null }, adoption: { agents: 0, sessions: 0, users: null }, blocked: 0, shadow_ai: 0, posture: scorePosture([], 5), posture_trend: [] }],
  ['board', { ...input, type: 'quarterly', adoption: { agents: 9, sessions: 800, users: 14 }, posture_trend: [{ at: Date.UTC(2026, 8, 1), score: 80 }, { at: Date.UTC(2026, 9, 1), score: 70 }] }],
];
for (const [name, inp] of cases) {
  test(`golden: report model "${name}"`, () => {
    const r = buildReport(inp);
    const model = `${JSON.stringify(r, null, 2)}\n`;
    assert.equal(model, gold(`report-${name}.model.json`, model));
    assert.equal(reportMarkdown(r), gold(`report-${name}.md`, reportMarkdown(r)));
    assert.equal(reportCsv(r), gold(`report-${name}.csv`, reportCsv(r)));
    assert.equal(reportHtml(r, brand), gold(`report-${name}.html`, reportHtml(r, brand)));
    // the slide text, in order, is the report: titles, then every line of every section
    const files = unzip(reportPptx(r, brand));
    const texts = [...files.keys()].filter((k) => /^ppt\/slides\/slide\d+\.xml$/.test(k)).sort((a, b) => Number(/\d+/.exec(a)![0]) - Number(/\d+/.exec(b)![0])).map((k) => [...str(files.get(k)!).matchAll(/<a:t>([^<]*)<\/a:t>/g)].map((m) => m[1]!.replace(/&amp;/g, '&')));
    const slides = `${JSON.stringify(texts, null, 2)}\n`;
    assert.equal(slides, gold(`report-${name}.slides.json`, slides));
  });
}
void toBase64;
