import { test } from 'node:test';
import assert from 'node:assert/strict';
import { createServer as httpsServer, type Server } from 'node:https';
import { createServer as httpServer } from 'node:http';
import { readFileSync } from 'node:fs';
import { X509Certificate } from 'node:crypto';
import { join } from 'node:path';
import { withEngine, tempDir } from './helpers.ts';
import { Store } from '../src/storage/db.ts';
import { configSchema, defaultConfig, weakenings } from '../src/core/config.ts';
import { PackageChecker } from '../src/supply/packages.ts';
import { pinnedFetch, spkiPin, DEFAULT_PINS, PinError } from '../src/supply/pinning.ts';

const FIX = join(import.meta.dirname, 'fixtures', 'pin');
const cert = readFileSync(join(FIX, 'cert.pem'), 'utf8');
const key = readFileSync(join(FIX, 'key.pem'), 'utf8');
const GOOD = spkiPin(new X509Certificate(cert).raw);
const WRONG = ['sha256/' + 'A'.repeat(43) + '=', 'sha256/' + 'B'.repeat(43) + '='];
const admin = { actor: { type: 'user' as const, id: 'owner', role: 'admin', via: 'desktop' }, reason: 'rotating pins' };

async function serve(handler: (url: string, port: number) => { status: number; headers?: Record<string, string>; body?: string }): Promise<{ port: number; hits: string[]; close: () => Promise<void> }> {
  const hits: string[] = [];
  const s: Server = httpsServer({ key, cert }, (req, res) => {
    hits.push(req.url ?? '');
    const r = handler(req.url ?? '', (s.address() as any).port);
    res.writeHead(r.status, r.headers); res.end(r.body ?? '');
  });
  await new Promise<void>((r) => s.listen(0, '127.0.0.1', r));
  return { port: (s.address() as any).port, hits, close: () => new Promise((r) => { s.closeAllConnections(); s.close(() => r()); }) };
}

test('item 12 pinning: the built-in pins are well formed with a backup per host, and the default config carries them', () => {
  for (const [host, pins] of Object.entries(DEFAULT_PINS)) assert.ok(new Set(pins).size >= 2, `${host} needs a primary and a backup pin`);
  assert.deepEqual(defaultConfig().packages.registry_pins, DEFAULT_PINS);
  assert.throws(() => configSchema.parse({ packages: { registry_pins: { 'pypi.org': ['sha256/' + 'A'.repeat(43) + '='] } } }), /./, 'one pin is refused (no backup)');
  assert.throws(() => configSchema.parse({ packages: { registry_pins: { 'pypi.org': ['abc', 'def'] } } }), /./, 'malformed pins are refused');
});

test('item 12 pinning: a matching pin passes (primary or backup), certificate validation stays on', async () => {
  const srv = await serve(() => ({ status: 200, body: '{"ok":true}' }));
  try {
    const base = { ca: cert };
    const viaPrimary = pinnedFetch({ ...base, pins: () => ({ localhost: [GOOD, WRONG[0]!] }) });
    assert.deepEqual(await (await viaPrimary(`https://localhost:${srv.port}/x`)).json(), { ok: true });
    const viaBackup = pinnedFetch({ ...base, pins: () => ({ localhost: [WRONG[0]!, GOOD] }) });
    assert.equal((await viaBackup(`https://localhost:${srv.port}/x`)).status, 200);
    // without trusting the self-signed cert the CA check fails even though the pin would match
    const noCa = pinnedFetch({ pins: () => ({ localhost: [GOOD, WRONG[0]!] }) });
    await assert.rejects(noCa(`https://localhost:${srv.port}/x`));
  } finally { await srv.close(); }
});

test('item 12 pinning: a wrong pin fails closed before any request is sent, and reports the mismatch', async () => {
  const srv = await serve(() => ({ status: 200, body: 'secret' }));
  try {
    const seen: string[] = [];
    const f = pinnedFetch({ ca: cert, pins: () => ({ localhost: WRONG }), onMismatch: (h, got) => seen.push(h, ...got) });
    await assert.rejects(f(`https://localhost:${srv.port}/x`), (e: any) => e instanceof PinError && e.kind === 'mismatch');
    assert.deepEqual(seen, ['localhost', GOOD]);
    assert.equal(srv.hits.length, 0, 'the request must not reach the server');
  } finally { await srv.close(); }
});

test('item 12 pinning: plain http, unpinned hosts and redirects to unpinned hosts are refused', async () => {
  let plainHit = false;
  const plain = httpServer((_q, r) => { plainHit = true; r.end('x'); });
  await new Promise<void>((r) => plain.listen(0, '127.0.0.1', r));
  const pinnedPlain = pinnedFetch({ ca: cert, pins: () => ({ '127.0.0.1': [GOOD, WRONG[0]!] }) });
  await assert.rejects(pinnedPlain(`http://127.0.0.1:${(plain.address() as any).port}/`), (e: any) => e.kind === 'insecure');
  assert.equal(plainHit, false);
  plain.close();

  const dest = await serve(() => ({ status: 200, body: 'landed' }));
  const origin = await serve(() => ({ status: 302, headers: { location: `https://127.0.0.1:${dest.port}/evil` } }));
  try {
    const onlyLocalhost = pinnedFetch({ ca: cert, pins: () => ({ localhost: [GOOD, WRONG[0]!] }) });
    await assert.rejects(onlyLocalhost(`https://localhost:${origin.port}/`), (e: any) => e.kind === 'redirect');
    assert.equal(dest.hits.length, 0, 'the unpinned redirect target is never contacted');
    await assert.rejects(onlyLocalhost(`https://127.0.0.1:${origin.port}/`), (e: any) => e.kind === 'unpinned');
    // a redirect to another pinned host is followed
    const both = pinnedFetch({ ca: cert, pins: () => ({ localhost: [GOOD, WRONG[0]!], '127.0.0.1': [GOOD, WRONG[0]!] }) });
    assert.equal(await (await both(`https://localhost:${origin.port}/`)).text(), 'landed');
  } finally { await origin.close(); await dest.close(); }
});

test('item 12 pinning: a pin mismatch makes the lookup unavailable, so the verdict follows the unknown rule and is never ok', async () => {
  const srv = await serve(() => ({ status: 404, body: '{}' })); // a "registry" that says the package does not exist
  const t = tempDir();
  const store = new Store(join(t.dir, 'x.db'));
  try {
    const f = pinnedFetch({ ca: cert, pins: () => ({ localhost: WRONG }) });
    const c = new PackageChecker({ store, cfg: () => defaultConfig(), intel: () => null, fetch: (u, i) => f(u.replace(/^https:\/\/[^/]+/, `https://localhost:${srv.port}`), i) });
    const v = await c.check({ ecosystem: 'npm', name: 'some-unseen-package-xyz', version: null });
    assert.notEqual(v.verdict, 'ok');
    assert.ok(v.signals.includes('no_registry_data') && v.stale);
    assert.equal(srv.hits.length, 0);
  } finally { store.close(); await srv.close(); t.cleanup(); }
});

test('item 12 pinning: the engine raises a HIGH alert and audits a mismatch on a pinned feed host; unpinned feed hosts keep CA validation', async () => {
  const srv = await serve(() => ({ status: 200, body: '' }));
  try {
    await withEngine(async (e) => {
      e.config.update({ intel: { feeds: [{ id: 'bad', type: 'urlhaus', url: `https://localhost:${srv.port}/feed` }] }, packages: { registry_pins: { ...defaultConfig().packages.registry_pins, localhost: WRONG } } }, admin);
      const r = await e.supply.intel.syncAll();
      assert.equal(r[0]!.added, 0);
      assert.ok(r[0]!.error);
      const alert = e.store.listAlerts({}).find((a: any) => a.rule_id === 'supply.pin_mismatch') as any;
      assert.ok(alert, 'alert raised');
      assert.equal(alert.severity, 'HIGH');
      assert.ok(e.audit.list({ action: 'supply.pin_mismatch' }).entries.length >= 1);
      assert.equal(srv.hits.length, 0);
      // repeated failures within ten minutes do not re-alert
      await e.supply.intel.syncAll();
      assert.equal(e.store.listAlerts({}).filter((a: any) => a.rule_id === 'supply.pin_mismatch').length, 1);
      // a feed on a host that is not pinned is not pin-checked, but the self-signed test cert is still rejected by normal validation
      e.config.update({ intel: { feeds: [{ id: 'other', type: 'urlhaus', url: `https://127.0.0.1:${srv.port}/feed` }] } }, admin);
      const o = await e.supply.intel.syncAll();
      assert.ok(o[0]!.error, 'normal CA validation fails the self-signed cert');
    }, { supplyFetch: undefined, supplyPinCa: cert });
  } finally { await srv.close(); }
});

test('item 12 pinning: changing or removing pins is a weakening (admin + reason); adding a host is not; the change is audited', async () => {
  const a = defaultConfig();
  const changed = configSchema.parse({ ...a, packages: { ...a.packages, registry_pins: { ...a.packages.registry_pins, 'pypi.org': WRONG } } });
  assert.ok(weakenings(a, changed).some((w) => /pypi\.org/.test(w)));
  const { 'api.osv.dev': _gone, ...rest } = a.packages.registry_pins;
  const removed = configSchema.parse({ ...a, packages: { ...a.packages, registry_pins: rest } });
  assert.ok(weakenings(a, removed).some((w) => /api\.osv\.dev/.test(w)));
  const added = configSchema.parse({ ...a, packages: { ...a.packages, registry_pins: { ...a.packages.registry_pins, 'crates.io': WRONG } } });
  assert.equal(weakenings(a, added).length, 0);
  await withEngine(async (e) => {
    assert.throws(() => e.config.update({ packages: { registry_pins: { ...a.packages.registry_pins, 'pypi.org': WRONG } } }, { actor: { type: 'user', id: 'dev', role: 'developer', via: 'desktop' }, reason: 'x' }));
    e.config.update({ packages: { registry_pins: { ...a.packages.registry_pins, 'pypi.org': WRONG } } }, admin);
    const row = e.audit.list({ action: 'config.weakened' }).entries.find((r: any) => JSON.stringify(r).includes('registry_pins'));
    assert.ok(row, 'pin change audited as a weakening with before and after');
  });
});

test('item 12 pinning: a warm-cache check stays under 300 ms and makes no network call', async () => {
  const t = tempDir();
  const store = new Store(join(t.dir, 'x.db'));
  try {
    let calls = 0;
    const c = new PackageChecker({ store, cfg: () => defaultConfig(), intel: () => null, fetch: async () => { calls++; throw new Error('offline'); } });
    c.putMeta({ ecosystem: 'npm', name: 'left-pad-ish-thing' }, { exists: true, created_at: Date.now() - 900 * 86400_000, weekly_downloads: 5000, maintainers: 2, maintainer_changed_at: null, install_scripts: false, advisories: [] });
    await c.check({ ecosystem: 'npm', name: 'left-pad-ish-thing', version: null });
    const t0 = performance.now();
    for (let i = 0; i < 20; i++) await c.check({ ecosystem: 'npm', name: 'left-pad-ish-thing', version: null });
    const per = (performance.now() - t0) / 20;
    assert.equal(calls, 0);
    assert.ok(per < 300, `warm check took ${per.toFixed(1)} ms`);
  } finally { store.close(); t.cleanup(); }
});
