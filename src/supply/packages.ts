// Item 12: package and dependency risk checks. Every signal works offline from the local cache; registry and OSV
// lookups (free public APIs, no paid service) refresh the cache when online and verdicts from old data are marked stale.
import type { Config } from '../core/config.ts';
import { globMatch } from '../detection/policy.ts';
import type { Store } from '../storage/db.ts';
import { TOP_PACKAGES } from './data/top-packages.ts';
import { splitCommand } from './git.ts';

export const ECOSYSTEMS = ['npm', 'pypi', 'cargo', 'go', 'rubygems', 'brew', 'other'] as const;
export type Ecosystem = (typeof ECOSYSTEMS)[number];
export type Verdict = 'ok' | 'warn' | 'hold' | 'block';
export interface PackageRef { ecosystem: Ecosystem; name: string; version: string | null }

export interface PackageMeta {
  exists: boolean;
  created_at: number | null;
  weekly_downloads: number | null;
  maintainers: number | null;
  maintainer_changed_at: number | null;
  install_scripts: boolean;
  /** advisories of the package as a whole, when no version is known */
  advisories: Advisory[];
  /** the version an install without a version gets; undefined: not asked yet */
  latest?: string | null;
  /** advisories per version: a hijacked release of a good package is listed for that release only */
  by_version?: Record<string, { at: number; advisories: Advisory[] }>;
}
export interface Advisory { id: string; summary: string; malicious: boolean }
/** "4.17.21", not "^4", "latest" or "2" */
const exactVersion = (v: string | null | undefined) => (v && /^v?\d+\.\d+[\w.+-]*$/.test(v) ? v : null);
const VERSIONS_KEPT = 20;

export interface PackageVerdict extends PackageRef {
  verdict: Verdict;
  risk_score: number;
  signals: string[];
  reasons: string[];
  suggestion: string | null;
  stale: boolean;
}

const OSV_ECO: Partial<Record<Ecosystem, string>> = { npm: 'npm', pypi: 'PyPI', cargo: 'crates.io', go: 'Go', rubygems: 'RubyGems' };
const DAY = 86400_000;
const CACHE_FRESH_MS = DAY;

// ---------- command parsing ----------
const PY_SPEC = /^([A-Za-z0-9][A-Za-z0-9._-]*)(?:\[[^\]]*\])?\s*(?:(==|>=|<=|~=|!=|>|<)\s*([^,;\s]+))?/;
function npmSpec(s: string): { name: string; version: string | null } | null {
  if (/^(?:[./~]|https?:|git\+|git:|file:|link:|workspace:|npm:)/.test(s)) return null;
  const at = s.startsWith('@') ? s.indexOf('@', 1) : s.indexOf('@');
  const name = at > 0 ? s.slice(0, at) : s;
  if (!/^(?:@[a-z0-9._~-]+\/)?[a-z0-9._~-]+$/i.test(name)) return null;
  return { name: name.toLowerCase(), version: at > 0 ? s.slice(at + 1) || null : null };
}

/** Packages a command line installs (npm/pnpm/yarn/bun add|install, npx -y, pip/uv/poetry, cargo add, go get, gem, brew, docker pull). */
export function parseInstall(cmd: string): PackageRef[] {
  const t = splitCommand(cmd);
  const out: PackageRef[] = [];
  const rest = (i: number) => { const r: string[] = []; for (let k = i; k < t.length && !/^[;|&]$/.test(t[k]!); k++) r.push(t[k]!); return r; };
  const args = (xs: string[], valued: string[] = []) => xs.filter((x, i) => !x.startsWith('-') && !(i > 0 && valued.includes(xs[i - 1]!)));
  for (let i = 0; i < t.length; i++) {
    const w = t[i]!.replace(/\.(?:cmd|exe)$/i, '').split(/[\\/]/).pop()!;
    const nxt = t[i + 1];
    if (i > 0 && !/^[;|&]$/.test(t[i - 1]!) && !/^(?:sudo|env|exec|time|python3?|py)$/.test(t[i - 1]!) && t[i - 1] !== '-m') continue;
    if (/^(?:npm|pnpm|yarn|bun)$/.test(w) && nxt && /^(?:add|install|i|in|ins|isntall)$/.test(nxt)) {
      for (const a of args(rest(i + 2), ['--registry', '--prefix', '-C', '--tag'])) { const s = npmSpec(a); if (s) out.push({ ecosystem: 'npm', ...s }); }
    } else if (/^(?:npx|bunx)$/.test(w) || (w === 'pnpm' && nxt === 'dlx')) {
      const a = args(rest(w === 'pnpm' ? i + 2 : i + 1), ['-p', '--package'])[0];
      const s = a ? npmSpec(a) : null;
      if (s) out.push({ ecosystem: 'npm', ...s });
    } else if ((/^pip3?$/.test(w) && nxt === 'install') || (w === 'uv' && (nxt === 'add' || (nxt === 'pip' && t[i + 2] === 'install'))) || (w === 'poetry' && nxt === 'add') || (w === 'pipx' && nxt === 'install')) {
      const start = w === 'uv' && nxt === 'pip' ? i + 3 : i + 2;
      const xs = rest(start);
      if (xs.some((x) => x === '-r' || x === '--requirement' || x === '-e' || x === '--editable')) continue;
      for (const a of args(xs, ['-i', '--index-url', '--extra-index-url', '-c', '--constraint', '--target', '-t'])) {
        const m = PY_SPEC.exec(a);
        if (m && !/[/\\]/.test(a)) out.push({ ecosystem: 'pypi', name: m[1]!.toLowerCase().replace(/[._]+/g, '-'), version: m[2] === '==' ? m[3]! : null });
      }
    } else if (w === 'cargo' && (nxt === 'add' || nxt === 'install')) {
      for (const a of args(rest(i + 2), ['--git', '--path', '--branch', '--tag', '--rev', '--version', '--vers'])) { const [n, v] = a.split('@'); if (n && /^[a-zA-Z0-9_-]+$/.test(n)) out.push({ ecosystem: 'cargo', name: n.toLowerCase(), version: v ?? null }); }
    } else if (w === 'go' && (nxt === 'get' || nxt === 'install')) {
      for (const a of args(rest(i + 2))) { const [n, v] = a.split('@'); if (n && /^[a-z0-9.-]+\.[a-z]+\//i.test(n)) out.push({ ecosystem: 'go', name: n, version: v ?? null }); }
    } else if (w === 'gem' && nxt === 'install') {
      const xs = rest(i + 2);
      for (const a of args(xs, ['-v', '--version', '--source'])) out.push({ ecosystem: 'rubygems', name: a.toLowerCase(), version: null });
    } else if (w === 'brew' && nxt === 'install') {
      for (const a of args(rest(i + 2))) out.push({ ecosystem: 'brew', name: a.toLowerCase(), version: null });
    } else if ((w === 'docker' || w === 'podman') && nxt === 'pull') {
      const a = args(rest(i + 2))[0];
      if (a) { const [n, v] = a.split(/[@:](?=[^/]*$)/); out.push({ ecosystem: 'other', name: `docker:${n}`, version: v ?? null }); }
    }
  }
  return out;
}

/** Package names a lockfile or manifest pins (package-lock.json, requirements*.txt, Pipfile.lock, Cargo.lock). */
export function parseLockfile(path: string, text: string): PackageRef[] {
  const base = path.replace(/\\/g, '/').split('/').pop()!.toLowerCase();
  const out: PackageRef[] = [];
  try {
    if (base === 'package-lock.json' || base === 'npm-shrinkwrap.json') {
      const doc = JSON.parse(text);
      for (const [k, v] of Object.entries<any>(doc.packages ?? {})) { if (!k) continue; const name = k.split('node_modules/').pop()!; out.push({ ecosystem: 'npm', name, version: v?.version ?? null }); }
      for (const [k, v] of Object.entries<any>(doc.dependencies ?? {})) out.push({ ecosystem: 'npm', name: k, version: v?.version ?? null });
    } else if (/^requirements.*\.txt$/.test(base)) {
      for (const line of text.split('\n')) { const m = PY_SPEC.exec(line.trim()); if (m && !line.trim().startsWith('#') && !line.trim().startsWith('-')) out.push({ ecosystem: 'pypi', name: m[1]!.toLowerCase(), version: m[2] === '==' ? m[3]! : null }); }
    } else if (base === 'pipfile.lock') {
      const doc = JSON.parse(text);
      for (const sec of ['default', 'develop']) for (const [k, v] of Object.entries<any>(doc[sec] ?? {})) out.push({ ecosystem: 'pypi', name: k.toLowerCase(), version: String(v?.version ?? '').replace(/^==/, '') || null });
    } else if (base === 'cargo.lock') {
      for (const m of text.matchAll(/\[\[package\]\]\s*name\s*=\s*"([^"]+)"\s*version\s*=\s*"([^"]+)"/g)) out.push({ ecosystem: 'cargo', name: m[1]!, version: m[2]! });
    }
  } catch { /* malformed lockfile: nothing to check */ }
  const seen = new Set<string>();
  return out.filter((p) => { const k = `${p.ecosystem}:${p.name}@${p.version}`; if (seen.has(k)) return false; seen.add(k); return true; });
}
export const LOCKFILE = /(?:^|[\\/])(?:package-lock\.json|npm-shrinkwrap\.json|requirements[^\\/]*\.txt|Pipfile\.lock|Cargo\.lock)$/i;

// ---------- typosquats ----------
/** Optimal string alignment distance (Damerau-Levenshtein with adjacent transpositions), bounded: returns max+1 when over. */
export function osaDistance(a: string, b: string, max = 2): number {
  if (Math.abs(a.length - b.length) > max) return max + 1;
  const d: number[][] = Array.from({ length: a.length + 1 }, (_, i) => [i, ...Array(b.length).fill(0)]);
  for (let j = 0; j <= b.length; j++) d[0]![j] = j;
  for (let i = 1; i <= a.length; i++) {
    let rowMin = Infinity;
    for (let j = 1; j <= b.length; j++) {
      const cost = a[i - 1] === b[j - 1] ? 0 : 1;
      let v = Math.min(d[i - 1]![j]! + 1, d[i]![j - 1]! + 1, d[i - 1]![j - 1]! + cost);
      if (i > 1 && j > 1 && a[i - 1] === b[j - 2] && a[i - 2] === b[j - 1]) v = Math.min(v, d[i - 2]![j - 2]! + 1);
      d[i]![j] = v;
      rowMin = Math.min(rowMin, v);
    }
    if (rowMin > max) return max + 1;
  }
  return d[a.length]![b.length]!;
}

const separatorsNormalised = (s: string) => s.replace(/[-_.]/g, '');

/** The popular package this name most likely imitates, or null. Names on the list are never typosquats. */
export function typosquatOf(name: string, top: string[], topSet = new Set(top)): { target: string; distance: number } | null {
  if (topSet.has(name)) return null;
  const n = name.toLowerCase();
  let best: { target: string; distance: number } | null = null;
  for (const t of top) {
    if (separatorsNormalised(t) === separatorsNormalised(n) && t !== n) return { target: t, distance: 1 };
    const max = Math.min(t.length, n.length) <= 4 ? 1 : 2; // short names: one edit only, otherwise everything collides
    const dist = osaDistance(n, t, max);
    if (dist >= 1 && dist <= max && (!best || dist < best.distance)) best = { target: t, distance: dist };
  }
  return best;
}

// ---------- checker ----------
export type Fetcher = (url: string, init?: RequestInit) => Promise<Response>;

export interface PackageDeps {
  store: Store;
  cfg: () => Config;
  /** threat-intel lookup (item 45): returns the indicator when this package is flagged */
  intel: (p: PackageRef) => { source: string; confidence: number; description: string } | null;
  fetch?: Fetcher;
}

export class PackageChecker {
  private d: PackageDeps;
  fetcher: Fetcher;
  private top = new Map<string, { list: string[]; set: Set<string> }>();

  constructor(d: PackageDeps) { this.d = d; this.fetcher = d.fetch ?? ((u, i) => fetch(u, i)); }

  topList(eco: Ecosystem) {
    let t = this.top.get(eco);
    if (!t) {
      const row = this.d.store.db.prepare('SELECT value FROM kv WHERE key = ?').get(`packages.top.${eco}`) as { value: string } | undefined;
      const list = [...new Set([...(TOP_PACKAGES[eco] ?? []), ...(row ? (JSON.parse(row.value) as string[]) : [])])];
      t = { list, set: new Set(list) };
      this.top.set(eco, t);
    }
    return t;
  }

  /** Offline import of a larger popular-package list (one name per line), e.g. the top 10,000 per ecosystem. */
  importTop(eco: Ecosystem, names: string[]) {
    const clean = [...new Set(names.map((n) => n.trim().toLowerCase()).filter((n) => /^[@a-z0-9][\w@./~-]{0,213}$/.test(n)))].slice(0, 20_000);
    this.d.store.db.prepare('INSERT INTO kv (key, value) VALUES (?, ?) ON CONFLICT(key) DO UPDATE SET value = excluded.value').run(`packages.top.${eco}`, JSON.stringify(clean));
    this.top.delete(eco);
    return clean.length;
  }

  cachedMeta(p: PackageRef): { meta: PackageMeta; fetched_at: number } | null {
    const r = this.d.store.db.prepare('SELECT meta, fetched_at FROM wsb_package_meta WHERE ecosystem = ? AND name = ?').get(p.ecosystem, p.name) as { meta: string; fetched_at: number } | undefined;
    return r ? { meta: JSON.parse(r.meta), fetched_at: r.fetched_at } : null;
  }

  putMeta(p: Pick<PackageRef, 'ecosystem' | 'name'>, meta: PackageMeta, at = Date.now()) {
    this.d.store.db.prepare('INSERT INTO wsb_package_meta (ecosystem, name, meta, fetched_at) VALUES (?,?,?,?) ON CONFLICT(ecosystem, name) DO UPDATE SET meta = excluded.meta, fetched_at = excluded.fetched_at')
      .run(p.ecosystem, p.name, JSON.stringify(meta), at);
  }

  /** Registry + OSV metadata from the public APIs; throws when offline. */
  async fetchMeta(p: PackageRef, prev?: PackageMeta): Promise<PackageMeta> {
    const top = this.topList(p.ecosystem).set.has(p.name);
    const get = async (url: string, init?: RequestInit) => this.fetcher(url, { ...init, signal: AbortSignal.timeout(2500) });
    const meta: PackageMeta = { exists: true, created_at: null, weekly_downloads: null, maintainers: null, maintainer_changed_at: null, install_scripts: false, advisories: [] };
    if (top) { // well known: only its advisories matter, and for those the version an install would get
      if (exactVersion(p.version)) meta.latest = prev?.latest;
      else if (p.ecosystem === 'npm') { const r = await get(`https://registry.npmjs.org/${p.name.replace('/', '%2f')}/latest`); if (r.ok) meta.latest = ((await r.json()) as any).version ?? null; }
      else if (p.ecosystem === 'pypi') { const r = await get(`https://pypi.org/pypi/${encodeURIComponent(p.name)}/json`); if (r.ok) meta.latest = ((await r.json()) as any).info?.version ?? null; }
    } else if (p.ecosystem === 'npm') {
      const r = await get(`https://registry.npmjs.org/${p.name.replace('/', '%2f')}`);
      if (r.status === 404) return { ...meta, exists: false };
      if (!r.ok) throw new Error(`registry ${r.status}`);
      const doc = await r.json() as any;
      meta.created_at = Date.parse(doc.time?.created ?? '') || null;
      meta.maintainers = Array.isArray(doc.maintainers) ? doc.maintainers.length : null;
      meta.latest = doc['dist-tags']?.latest ?? null;
      const latest = doc.versions?.[meta.latest ?? ''];
      meta.install_scripts = !!(latest?.scripts && (latest.scripts.preinstall || latest.scripts.install || latest.scripts.postinstall));
      try { const dl = await get(`https://api.npmjs.org/downloads/point/last-week/${p.name}`); if (dl.ok) meta.weekly_downloads = ((await dl.json()) as any).downloads ?? null; } catch { /* optional */ }
    } else if (p.ecosystem === 'pypi') {
      const r = await get(`https://pypi.org/pypi/${encodeURIComponent(p.name)}/json`);
      if (r.status === 404) return { ...meta, exists: false };
      if (!r.ok) throw new Error(`registry ${r.status}`);
      const doc = await r.json() as any;
      const uploads = Object.values<any[]>(doc.releases ?? {}).flat().map((f) => Date.parse(f?.upload_time_iso_8601 ?? f?.upload_time ?? '')).filter(Number.isFinite);
      meta.created_at = uploads.length ? Math.min(...uploads) : null;
      meta.latest = doc.info?.version ?? null;
    } else if (!OSV_ECO[p.ecosystem]) return meta;
    const eco = OSV_ECO[p.ecosystem];
    const version = exactVersion(p.version) ?? exactVersion(meta.latest);
    if (eco && (version || !top)) { // without a version OSV answers with every advisory the package ever had: wrong for a well-known one
      const r = await get('https://api.osv.dev/v1/query', { method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify({ package: { name: p.name, ecosystem: eco }, ...(version ? { version } : {}) }) });
      if (!r.ok) throw new Error(`osv ${r.status}`);
      const found: Advisory[] = (((await r.json()) as any).vulns ?? []).slice(0, 50).map((v: any) => ({ id: String(v.id), summary: String(v.summary ?? '').slice(0, 300), malicious: String(v.id).startsWith('MAL-') }));
      if (version) meta.by_version = Object.fromEntries([[version, { at: Date.now(), advisories: found }], ...Object.entries(prev?.by_version ?? {}).filter(([v]) => v !== version)].slice(0, VERSIONS_KEPT));
      else meta.advisories = found;
    }
    return meta;
  }

  private privateName(p: PackageRef) { return this.d.cfg().packages.private_registries.some((g) => globMatch(p.name, g)); }

  /** One verdict. `offline` uses only the cache (lockfile batches, retro-hunts). */
  async check(p: PackageRef, opts: { offline?: boolean } = {}): Promise<PackageVerdict> {
    const cfg = this.d.cfg().packages;
    const signals: string[] = [], reasons: string[] = [];
    let score = 0, verdict: Verdict = 'ok', suggestion: string | null = null, stale = false;
    const raise = (v: Verdict) => { const order: Verdict[] = ['ok', 'warn', 'hold', 'block']; if (order.indexOf(v) > order.indexOf(verdict)) verdict = v; };

    const intel = this.d.intel(p);
    if (intel) { signals.push('threat_intel'); reasons.push(`listed by ${intel.source} (confidence ${intel.confidence}): ${intel.description}`); score += 80; raise('block'); }

    if (this.privateName(p)) {
      signals.push('private_registry');
      return this.finish(p, { verdict, score, signals, reasons, suggestion, stale });
    }

    const top = this.topList(p.ecosystem);
    const squat = p.ecosystem === 'other' || p.ecosystem === 'brew' ? null : typosquatOf(p.name, top.list, top.set);
    if (squat) { signals.push('typosquat'); suggestion = squat.target; reasons.push(`"${p.name}" is ${squat.distance} edit${squat.distance > 1 ? 's' : ''} away from the popular package "${squat.target}"; did you mean "${squat.target}"?`); score += 60; raise('hold'); }

    let cached = this.cachedMeta(p);
    const wanted = () => exactVersion(p.version) ?? exactVersion(cached?.meta.latest);
    const known = () => { const v = wanted(); return v ? cached?.meta.by_version?.[v] : undefined; };
    const fresh = cached && Date.now() - cached.fetched_at < CACHE_FRESH_MS && (!wanted() ? !top.set.has(p.name) || cached.meta.latest !== undefined : Date.now() - (known()?.at ?? 0) < CACHE_FRESH_MS);
    if (!fresh && !opts.offline && cfg.registry_lookups && (!top.set.has(p.name) || OSV_ECO[p.ecosystem])) {
      try { const meta = await this.fetchMeta(p, cached?.meta); this.putMeta(p, meta); cached = { meta, fetched_at: Date.now() }; } catch { /* offline: fall back to the cache */ }
    }
    if (cached && Date.now() - cached.fetched_at >= CACHE_FRESH_MS && !top.set.has(p.name)) stale = true;
    const m = cached?.meta;
    if (!m) {
      if (!top.set.has(p.name)) { stale = true; signals.push('no_registry_data'); reasons.push('no registry data available offline'); score += 10; raise('warn'); }
    } else {
      if (!m.exists) {
        signals.push('not_in_registry');
        reasons.push(`"${p.name}" does not exist in the ${p.ecosystem} registry: likely a name the AI invented (slopsquatting). Installing it would let anyone who registers that name run code here.`);
        score += 90; raise('block');
      }
      const listed = known()?.advisories ?? m.advisories;
      const malicious = listed.filter((a) => a.malicious);
      if (malicious.length) { signals.push('malicious_advisory'); reasons.push(`known malicious package (${malicious.map((a) => a.id).join(', ')})`); score += 95; raise('block'); }
      const vulns = listed.filter((a) => !a.malicious);
      if (vulns.length) { signals.push('advisories'); reasons.push(`${vulns.length} known advisor${vulns.length > 1 ? 'ies' : 'y'} (${vulns.slice(0, 3).map((a) => a.id).join(', ')})`); score += 25; raise('warn'); }
      if (m.created_at) {
        const days = (Date.now() - m.created_at) / DAY;
        if (days < cfg.block_new_under_days) { signals.push('brand_new'); reasons.push(`first published ${days.toFixed(1)} days ago (packages.block_new_under_days = ${cfg.block_new_under_days})`); score += 50; raise('block'); }
        else if (days < 30) { signals.push('new_package'); reasons.push(`first published ${Math.round(days)} days ago`); score += 25; raise('warn'); }
      }
      if (m.install_scripts) { signals.push('install_scripts'); reasons.push('runs install scripts'); score += 10; }
      if (m.weekly_downloads != null && m.weekly_downloads < 50 && !top.set.has(p.name)) { signals.push('low_downloads'); reasons.push(`${m.weekly_downloads} downloads last week`); score += 15; raise('warn'); }
      if (m.maintainer_changed_at && Date.now() - m.maintainer_changed_at < 30 * DAY) { signals.push('maintainer_change'); reasons.push('maintainers changed in the last 30 days'); score += 20; raise('warn'); }
    }
    return this.finish(p, { verdict, score, signals, reasons, suggestion, stale });
  }

  private finish(p: PackageRef, r: { verdict: Verdict; score: number; signals: string[]; reasons: string[]; suggestion: string | null; stale: boolean }): PackageVerdict {
    const v: PackageVerdict = { ...p, verdict: r.verdict, risk_score: Math.min(100, r.score), signals: r.signals, reasons: r.reasons, suggestion: r.suggestion, stale: r.stale };
    if (r.stale) v.signals.push('stale');
    return v;
  }

  record(v: PackageVerdict, sessionId: string | null) {
    const now = Date.now();
    this.d.store.db.prepare(`INSERT INTO packages (ecosystem,name,version,first_seen,checked_at,verdict,risk_score,signals_json,suggestion,stale,installed_by_session) VALUES (?,?,?,?,?,?,?,?,?,?,?)
      ON CONFLICT(ecosystem,name,version) DO UPDATE SET checked_at=excluded.checked_at, verdict=excluded.verdict, risk_score=excluded.risk_score, signals_json=excluded.signals_json, suggestion=excluded.suggestion, stale=excluded.stale, installed_by_session=COALESCE(excluded.installed_by_session, installed_by_session)`)
      .run(v.ecosystem, v.name, v.version ?? '', now, now, v.verdict, v.risk_score, JSON.stringify({ signals: v.signals, reasons: v.reasons }), v.suggestion, v.stale ? 1 : 0, sessionId);
  }

  list(q: { risk?: 'high' | 'medium' | 'all'; limit?: number } = {}) {
    const min = q.risk === 'high' ? 60 : q.risk === 'medium' ? 30 : 0;
    return (this.d.store.db.prepare('SELECT * FROM packages WHERE risk_score >= ? ORDER BY checked_at DESC LIMIT ?').all(min, Math.min(q.limit ?? 500, 5000)) as Record<string, any>[])
      .map((r) => ({ ...r, ...JSON.parse(r.signals_json), stale: !!r.stale }));
  }

  /** Daily OSV refresh of cached packages (packages.osv_sync). */
  async syncOsv(limit = 300) {
    const rows = this.d.store.db.prepare('SELECT ecosystem, name FROM wsb_package_meta ORDER BY fetched_at LIMIT ?').all(limit) as { ecosystem: Ecosystem; name: string }[];
    let n = 0;
    for (const r of rows) { try { this.putMeta(r, await this.fetchMeta({ ...r, version: null }, this.cachedMeta({ ...r, version: null })?.meta)); n++; } catch { break; } }
    return n;
  }
}
