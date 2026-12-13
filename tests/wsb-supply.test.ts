import { test } from 'node:test';
import assert from 'node:assert/strict';
import { execFileSync } from 'node:child_process';
import { mkdirSync, writeFileSync } from 'node:fs';
import { join } from 'node:path';
import { Store } from '../src/storage/db.ts';
import { defaultConfig, configSchema } from '../src/core/config.ts';
import { PackageChecker, parseInstall, parseLockfile, osaDistance } from '../src/supply/packages.ts';
import { gitFindings, gitInvocations } from '../src/supply/git.ts';
import { Classifier } from '../src/supply/classify.ts';
import { tempDir } from './helpers.ts';

const cfgWith = (patch: Record<string, unknown> = {}) => configSchema.parse(patch);
const mkStore = (dir: string, name = 'x.db') => new Store(join(dir, name));
const json = (body: unknown, status = 200) => new Response(JSON.stringify(body), { status, headers: { 'content-type': 'application/json' } });

function checker(dir: string, fetcher: (u: string, i?: RequestInit) => Promise<Response>, cfg = defaultConfig(), intel: any = () => null, db = 'x.db') {
  const store = mkStore(dir, db);
  return { store, c: new PackageChecker({ store, cfg: () => cfg, intel, fetch: fetcher }) };
}
const registry = (over: Record<string, any> = {}) => async (u: string) => {
  if (u.includes('api.osv.dev')) return json({ vulns: over.vulns ?? [] });
  if (u.includes('api.npmjs.org/downloads')) return json({ downloads: over.downloads ?? 100000 });
  if (u.includes('registry.npmjs.org')) {
    if (over.missing) return json({}, 404);
    return json({ time: { created: new Date(Date.now() - (over.ageDays ?? 900) * 86400_000).toISOString() }, maintainers: [{ name: 'a' }, { name: 'b' }], 'dist-tags': { latest: '1.0.0' }, versions: { '1.0.0': { scripts: {} } } });
  }
  throw new Error(`unexpected fetch ${u}`);
};

test('item 12: reqeusts is held with the suggestion requests (pypi)', async () => {
  const t = tempDir();
  try {
    const { c, store } = checker(t.dir, async () => { throw new Error('offline'); });
    const v = await c.check({ ecosystem: 'pypi', name: 'reqeusts', version: null });
    assert.equal(v.verdict, 'hold');
    assert.equal(v.suggestion, 'requests');
    assert.ok(v.signals.includes('typosquat'));
    store.close();
  } finally { t.cleanup(); }
});

test('item 12: malicious OSV entry is blocked; hallucinated name is blocked with an explanation; brand-new package blocked', async () => {
  const t = tempDir();
  try {
    const mal = checker(t.dir, registry({ vulns: [{ id: 'MAL-2025-1', summary: 'malware' }] }), defaultConfig(), () => null, 'a.db');
    assert.equal((await mal.c.check({ ecosystem: 'npm', name: 'totally-fine-lib', version: null })).verdict, 'block');
    mal.store.close();
    const h = checker(t.dir, registry({ missing: true }), defaultConfig(), () => null, 'b.db');
    const g = await h.c.check({ ecosystem: 'npm', name: 'ai-invented-helper-zz', version: null });
    assert.equal(g.verdict, 'block');
    assert.ok(g.signals.includes('not_in_registry') && /slopsquatting|invented/.test(g.reasons.join(' ')));
    h.store.close();
    const n = checker(t.dir, registry({ ageDays: 2 }), defaultConfig(), () => null, 'c.db');
    assert.equal((await n.c.check({ ecosystem: 'npm', name: 'shiny-new-thing', version: null })).verdict, 'block');
    n.store.close();
  } finally { t.cleanup(); }
});

test('item 12: a hijacked release of a well-known package is blocked, its other releases are not, and each version is asked once', async () => {
  const t = tempDir();
  try {
    const asked: string[] = [];
    const { c, store } = checker(t.dir, async (u, i) => {
      if (u === 'https://registry.npmjs.org/lodash/latest') return json({ version: '4.18.0' });
      if (!u.includes('api.osv.dev')) throw new Error(`unexpected fetch ${u}`);
      const v = JSON.parse(String(i!.body)).version; asked.push(v);
      return json({ vulns: v === '4.18.1' ? [{ id: 'MAL-2026-9', summary: 'malware' }] : v === '4.17.15' ? [{ id: 'GHSA-1', summary: 'old' }] : [] });
    });
    const is = async (version: string | null, offline = false) => (await c.check({ ecosystem: 'npm', name: 'lodash', version }, { offline })).verdict;
    assert.deepEqual([await is('4.18.1'), await is('4.17.15'), await is('4.17.21'), await is(null), await is('^4.17.0')], ['block', 'warn', 'ok', 'ok', 'ok']);
    assert.deepEqual([await is('4.18.1'), await is('4.17.15', true), await is(null)], ['block', 'warn', 'ok']);
    assert.deepEqual(asked, ['4.18.1', '4.17.15', '4.17.21', '4.18.0'], 'cached per version');
    store.close();
    const off = checker(t.dir, async () => { throw new Error('offline'); }, defaultConfig(), () => null, 'off.db');
    const v = await off.c.check({ ecosystem: 'npm', name: 'lodash', version: '4.18.1' });
    assert.deepEqual([v.verdict, v.stale], ['ok', false], 'offline a well-known package is not held up');
    off.store.close();
  } finally { t.cleanup(); }
});

test('item 12: warm-cache check under 300 ms; private registries skip public checks; intel match blocks', async () => {
  const t = tempDir();
  try {
    const { c, store } = checker(t.dir, registry(), cfgWith({ packages: { private_registries: ['@acme/*'] } }), (p: any) => (p.name === 'evil-pkg' ? { source: 'feed', confidence: 90, description: 'known bad' } : null));
    await c.check({ ecosystem: 'npm', name: 'some-lib', version: null });
    const t0 = performance.now();
    const v = await c.check({ ecosystem: 'npm', name: 'some-lib', version: null });
    assert.ok(performance.now() - t0 < 300 && v.verdict === 'ok');
    assert.equal((await c.check({ ecosystem: 'npm', name: '@acme/reqeusts', version: null })).verdict, 'ok');
    assert.equal((await c.check({ ecosystem: 'npm', name: 'evil-pkg', version: null })).verdict, 'block');
    store.close();
  } finally { t.cleanup(); }
});

test('item 12: offline marks verdicts stale; command and lockfile parsing', async () => {
  const t = tempDir();
  try {
    const { c, store } = checker(t.dir, async () => { throw new Error('offline'); });
    const v = await c.check({ ecosystem: 'npm', name: 'never-seen-before', version: null });
    assert.ok(v.stale && v.verdict === 'warn');
    store.close();
    assert.deepEqual(parseInstall('npm install -D left-pad@1.3.0 && pip install reqeusts==2.0').map((p) => `${p.ecosystem}:${p.name}@${p.version}`), ['npm:left-pad@1.3.0', 'pypi:reqeusts@2.0']);
    assert.deepEqual(parseInstall('npx -y @scope/server@2').map((p) => p.name), ['@scope/server']);
    assert.equal(parseLockfile('package-lock.json', JSON.stringify({ packages: { '': {}, 'node_modules/a': { version: '1.0.0' }, 'node_modules/a/node_modules/b': { version: '2.0.0' } } })).length, 2);
    assert.equal(osaDistance('reqeusts', 'requests'), 1);
  } finally { t.cleanup(); }
});

// ---------- item 40 ----------
function repo(dir: string, remote: string) {
  const r = join(dir, 'repo');
  mkdirSync(r);
  const g = (...a: string[]) => execFileSync('git', ['-C', r, ...a], { stdio: 'ignore' });
  g('init', '-q', '-b', 'main'); g('config', 'user.email', 't@t'); g('config', 'user.name', 't'); g('remote', 'add', 'origin', remote);
  return { r, g };
}

test('item 40: force-push to main is denied; push to allowed remote passes; new remote asks; history rewrite asks', () => {
  const t = tempDir();
  try {
    const { r } = repo(t.dir, 'https://github.com/acme/app.git');
    const cfg = cfgWith({ git: { allowed_remotes: ['github.com/acme/*'] } });
    const deps = { cfg: () => cfg, knownRemote: () => true };
    assert.ok(gitFindings('git push --force origin main', r, r, deps).some((x) => x.rule_id === 'git.force_push_protected' && x.decision === 'deny'));
    assert.equal(gitFindings('git push origin feature', r, r, deps).length, 0);
    assert.ok(gitFindings('git push https://github.com/evil/app main', r, r, deps).some((x) => x.rule_id === 'git.remote_not_allowed'));
    const open = { cfg: () => defaultConfig(), knownRemote: () => false };
    assert.ok(gitFindings('git push origin feature', r, r, open).some((x) => x.rule_id === 'git.new_remote' && x.decision === 'ask'));
    assert.ok(gitFindings('git filter-repo --force', r, r, open).some((x) => x.rule_id === 'git.history_rewrite'));
    assert.ok(gitFindings('git reset --hard', t.dir, join(t.dir, 'ws'), open).some((x) => x.rule_id === 'git.destructive_outside_workspace'));
    assert.equal(gitInvocations('cd x && git -C y push -f').length, 1);
  } finally { t.cleanup(); }
});

test('item 40: commit containing a fake AWS key is blocked (fingerprint only, never the value)', () => {
  const t = tempDir();
  try {
    const { r, g } = repo(t.dir, 'https://github.com/acme/app.git');
    const key = 'AKIA' + 'IOSFODNN7EXAMPLE';
    writeFileSync(join(r, 'cfg.txt'), `aws_access_key_id = ${key}\n`);
    g('add', 'cfg.txt');
    const f = gitFindings('git commit -m "add config"', r, r, { cfg: () => defaultConfig(), knownRemote: () => true });
    const hit = f.find((x) => x.rule_id === 'git.commit_secret');
    assert.ok(hit && hit.decision === 'deny');
    assert.ok(!hit.reason.includes(key));
  } finally { t.cleanup(); }
});

// ---------- item 16 ----------
test('item 16: highest label wins; repo matched by remote not folder; marker file cannot downgrade', () => {
  const t = tempDir();
  try {
    const store = mkStore(t.dir);
    const cl = new Classifier(store, () => 'internal');
    const { r } = repo(t.dir, 'git@github.com:acme/payments.git');
    cl.save({ pattern_type: 'repo', pattern: 'github.com/acme/payments', label: 'restricted' }, 'admin');
    cl.save({ pattern_type: 'file_glob', pattern: '*.pem', label: 'confidential' }, 'admin');
    cl.save({ pattern_type: 'path', pattern: '/srv/public-docs', label: 'public' }, 'admin');
    assert.equal(cl.classify(join(r, 'src', 'a.ts')).label, 'restricted');
    assert.equal(cl.classify(join(r, 'key.pem')).label, 'restricted');
    assert.equal(cl.classify('/somewhere/else/key.pem').label, 'confidential');
    assert.equal(cl.classify('/srv/public-docs/readme.md').label, 'public');
    assert.equal(cl.classify('/nowhere/x.txt').label, 'internal');
    mkdirSync(join(t.dir, 'm', '.cortextrace'), { recursive: true });
    writeFileSync(join(t.dir, 'm', '.cortextrace', 'classification.yaml'), 'label: public\n');
    const m = join(t.dir, 'm').replace(/\\/g, '/');
    assert.equal(cl.classify(join(t.dir, 'm', 'x.txt')).label, 'internal'); // a marker never lowers the default
    cl.save({ pattern_type: 'path', pattern: m, label: 'confidential' }, 'admin');
    assert.equal(cl.classify(join(t.dir, 'm', 'y.txt')).label, 'confidential'); // nor an admin rule
    writeFileSync(join(t.dir, 'm', '.cortextrace', 'classification.yaml'), 'label: restricted\n');
    cl.invalidate();
    assert.equal(cl.classify(join(t.dir, 'm', 'z.txt')).label, 'restricted'); // but it raises
    store.close();
  } finally { t.cleanup(); }
});
