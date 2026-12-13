// Daily sync of the CISA Known Exploited Vulnerabilities catalogue (item 72). Off by default: an air-gapped install imports
// advisories and the KEV list as an offline bundle (POST /v2/vulnerabilities/advisories) instead. The fetch is injected so a
// test (and an install behind a proxy) controls the network; only the catalogue's CVE ids are read from the response.
import type { Q } from './db.ts';
import { rescanDevice, recomputeHealth } from './routes/sensor.ts';

export const KEV_URL = 'https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json';
const DAY = 86_400_000;

/** Marks the advisories whose CVE is in the catalogue as exploited and matches every device again. Returns the number marked, or null when it is not yet due. */
export async function syncKev(q: Q, o: { fetch: typeof fetch; url: string; now: number; force?: boolean }): Promise<number | null> {
  const last = Number((await q<{ value: string }>(`SELECT value FROM kv WHERE key = 'feeds.kev_last'`))[0]?.value ?? 0);
  if (!o.force && o.now - last < DAY) return null;
  const res = await o.fetch(o.url, { headers: { accept: 'application/json' }, signal: AbortSignal.timeout(30_000) });
  if (!res.ok) throw new Error(`KEV feed answered ${res.status}`);
  const body = (await res.json()) as { vulnerabilities?: { cveID?: unknown }[] };
  const ids = (body.vulnerabilities ?? []).map((v) => v.cveID).filter((x): x is string => typeof x === 'string' && /^[A-Za-z0-9-]{3,40}$/.test(x));
  if (!ids.length) throw new Error('the KEV feed held no CVE ids');
  const marked = (await q(`UPDATE sensor_advisories SET data = jsonb_set(data, '{kev}', 'true') WHERE cve_id = ANY($1) AND (data->>'kev')::boolean IS NOT TRUE RETURNING 1`, [ids])).length;
  if (marked) for (const d of await q<{ device_id: string }>('SELECT device_id FROM sensor_state WHERE inventory IS NOT NULL')) { await rescanDevice(q, d.device_id, o.now); await recomputeHealth(q, d.device_id); }
  await q(`INSERT INTO kv (key, value) VALUES ('feeds.kev_last', $1) ON CONFLICT (tenant_id, key) DO UPDATE SET value = EXCLUDED.value`, [String(o.now)]);
  await recordStatus(q, [{ source: 'kev', at: o.now, advisories: marked, errors: [] }]);
  return marked;
}

// ======================= NVD, OSV and EPSS (item 72, decision WSH-29) =======================
// Pulled by the server, never by devices; each source is off by default. Advisories are keyed to the name the device
// reported, so the matcher in src/sensor/posture.ts needs no second mapping. Every source can fail on its own: the others
// still run and the failure is recorded (GET /v2/vulnerabilities/feeds), never hidden.
import type { Advisory, Software } from '../src/sensor/posture.ts';

export interface FeedDeps {
  fetch: typeof fetch; now: number;
  /** waits between requests and for backoff; injected so tests do not sleep */
  sleep?: (ms: number) => Promise<void>;
  nvd?: { url: string; api_key: string | null; min_interval_ms?: number };
  osv?: { url: string };
  epss?: { url: string };
}
export interface FeedResult { source: 'nvd' | 'osv' | 'epss'; advisories: number; errors: string[] }

const wait = (ms: number) => new Promise<void>((r) => setTimeout(r, ms));

/** GET or POST JSON with retries: 403, 429 and 5xx back off exponentially (or as long as Retry-After says), up to 4 tries. */
export async function fetchJson(d: Pick<FeedDeps, 'fetch' | 'sleep'>, url: string, init: RequestInit = {}, tries = 4): Promise<unknown> {
  const sleep = d.sleep ?? wait;
  let last = '';
  for (let i = 0; i < tries; i++) {
    let res: Response;
    try { res = await d.fetch(url, { ...init, signal: AbortSignal.timeout(30_000) }); } catch (e) { last = (e as Error).message; if (i < tries - 1) await sleep(1000 * 2 ** i); continue; }
    if (res.ok) return res.json();
    last = `HTTP ${res.status}`;
    if (![403, 429, 500, 502, 503, 504].includes(res.status) || i === tries - 1) break;
    const ra = Number(res.headers.get('retry-after'));
    await sleep(Number.isFinite(ra) && ra > 0 ? Math.min(ra, 120) * 1000 : 1000 * 2 ** i);
  }
  throw new Error(`${new URL(url).host}${new URL(url).pathname}: ${last}`);
}

/** CVSS v3.x base score from a vector string; null for anything else (v4 and v2 vectors are not scored here). */
export function cvss3Score(vector: string): number | null {
  const m = Object.fromEntries(vector.split('/').slice(1).map((x) => x.split(':') as [string, string]));
  if (!/^CVSS:3\.[01]\//.test(vector)) return null;
  const AV: Record<string, number> = { N: 0.85, A: 0.62, L: 0.55, P: 0.2 }, AC: Record<string, number> = { L: 0.77, H: 0.44 }, UI: Record<string, number> = { N: 0.85, R: 0.62 }, CIA: Record<string, number> = { H: 0.56, L: 0.22, N: 0 };
  const changed = m.S === 'C';
  const PR: Record<string, number> = { N: 0.85, L: changed ? 0.68 : 0.62, H: changed ? 0.5 : 0.27 };
  if (!(m.AV! in AV) || !(m.AC! in AC) || !(m.PR! in PR) || !(m.UI! in UI) || !(m.C! in CIA) || !(m.I! in CIA) || !(m.A! in CIA) || !['U', 'C'].includes(m.S!)) return null;
  const iss = 1 - (1 - CIA[m.C!]!) * (1 - CIA[m.I!]!) * (1 - CIA[m.A!]!);
  const impact = changed ? 7.52 * (iss - 0.029) - 3.25 * (iss - 0.02) ** 15 : 6.42 * iss;
  const expl = 8.22 * AV[m.AV!]! * AC[m.AC!]! * PR[m.PR!]! * UI[m.UI!]!;
  if (impact <= 0) return 0;
  const up = (x: number) => { const n = Math.round(x * 100000); return n % 10000 === 0 ? n / 100000 : (Math.floor(n / 10000) + 1) / 10; };
  return up(Math.min(changed ? 1.08 * (impact + expl) : impact + expl, 10));
}
const SEVERITY_WORD: Record<string, number> = { LOW: 3, MODERATE: 5, MEDIUM: 5, HIGH: 8, CRITICAL: 9.5 };

// ---------- CPE mapping from the inventory (vendor and product normalisation) ----------
const VENDOR_NOISE = /\b(incorporated|inc|llc|ltd|limited|corp|corporation|gmbh|co|company|foundation|software|technologies|project|the)\b/g;
const slug = (s: string) => s.toLowerCase().replace(/&/g, ' and ').replace(/[^a-z0-9._ -]+/g, ' ').trim().replace(/[\s-]+/g, '_').replace(/_+/g, '_').replace(/^_|_$/g, '');
/** Vendor and product names as CPE 2.3 writes them (lower case, underscores, no company suffixes). */
export function cpeCandidates(s: Pick<Software, 'name'> & { vendor?: string | null }): { vendor: string; product: string; inferred: boolean }[] {
  const product = slug(s.name.replace(/^(py|npm):/, '').replace(/\s+v?\d[\w.]*$/, ''));
  if (!product) return [];
  const vendor = s.vendor ? slug(s.vendor.toLowerCase().replace(VENDOR_NOISE, ' ').replace(/[.,]/g, ' ')) : '';
  const out = new Map<string, { vendor: string; product: string; inferred: boolean }>();
  const add = (v: string, p: string, inferred: boolean) => { if (v && p) out.set(`${v}|${p}`, { vendor: v, product: p, inferred }); };
  if (vendor) {
    add(vendor, product, false);
    // "google chrome" under vendor "google": CPE writes product "chrome"
    if (product.startsWith(`${vendor}_`)) add(vendor, product.slice(vendor.length + 1), false);
  } else add(product, product, true); // vendor unknown: many CPEs repeat the product as vendor; the match is only ever `possible`
  return [...out.values()];
}

interface NvdMatch { vulnerable?: boolean; criteria?: string; versionStartIncluding?: string; versionStartExcluding?: string; versionEndIncluding?: string; versionEndExcluding?: string }
interface NvdCve { id: string; cisaExploitAdd?: string; metrics?: Record<string, { cvssData?: { baseScore?: number } }[]>; configurations?: { nodes?: { cpeMatch?: NvdMatch[] }[] }[] }
/** NVD CVE records for one vendor and product as advisories named `name`. */
export function nvdToAdvisories(cves: NvdCve[], c: { vendor: string; product: string; inferred: boolean }, name: string): Advisory[] {
  const out: Advisory[] = [];
  for (const cve of cves) {
    const ranges: Advisory['ranges'] = [];
    for (const conf of cve.configurations ?? []) for (const node of conf.nodes ?? []) for (const m of node.cpeMatch ?? []) {
      if (m.vulnerable === false || !m.criteria) continue;
      const p = m.criteria.split(':'); // cpe:2.3:a:vendor:product:version:...
      if (p[2] !== 'a' || p[3] !== c.vendor || p[4] !== c.product) continue;
      const lo = m.versionStartIncluding ?? m.versionStartExcluding ?? '0';
      const ex = m.versionStartIncluding === undefined && m.versionStartExcluding !== undefined ? { introduced_exclusive: true } : {};
      if (m.versionEndExcluding) ranges.push({ introduced: lo, ...ex, fixed: m.versionEndExcluding });
      else if (m.versionEndIncluding) ranges.push({ introduced: lo, ...ex, fixed: null, last_affected: m.versionEndIncluding });
      else if (p[5] && p[5] !== '*' && p[5] !== '-') ranges.push({ introduced: p[5], fixed: null, last_affected: p[5] });
      else ranges.push({ introduced: lo, ...ex, fixed: null });
    }
    if (!ranges.length) continue;
    const metric = (cve.metrics?.cvssMetricV31 ?? cve.metrics?.cvssMetricV30 ?? cve.metrics?.cvssMetricV40 ?? cve.metrics?.cvssMetricV2 ?? [])[0];
    out.push({ cve_id: cve.id, name, ranges: ranges.slice(0, 20), cvss: metric?.cvssData?.baseScore ?? 0, epss: 0, kev: !!cve.cisaExploitAdd, ...(c.inferred ? { inferred: true } : {}) });
  }
  return out;
}

interface OsvVuln { id: string; aliases?: string[]; severity?: { type?: string; score?: string }[]; database_specific?: { severity?: string }; affected?: { package?: { name?: string; ecosystem?: string }; ranges?: { type?: string; events?: Record<string, string>[] }[]; versions?: string[] }[] }
/** One OSV record as an advisory for the package the device reported. Ranges are read from ECOSYSTEM and SEMVER events; listed versions become exact ranges. */
export function osvToAdvisory(v: OsvVuln, pkg: { name: string; ecosystem: string }, reportedName: string): Advisory | null {
  const ranges: Advisory['ranges'] = [];
  for (const a of v.affected ?? []) {
    if (a.package?.ecosystem !== pkg.ecosystem || a.package?.name?.toLowerCase() !== pkg.name.toLowerCase()) continue;
    for (const r of a.ranges ?? []) {
      if (r.type !== 'ECOSYSTEM' && r.type !== 'SEMVER') continue;
      let intro: string | null = null;
      for (const e of r.events ?? []) {
        if ('introduced' in e) intro = e.introduced!;
        else if ('fixed' in e && intro !== null) { ranges.push({ introduced: intro, fixed: e.fixed! }); intro = null; }
        else if ('last_affected' in e && intro !== null) { ranges.push({ introduced: intro, fixed: null, last_affected: e.last_affected! }); intro = null; }
      }
      if (intro !== null) ranges.push({ introduced: intro, fixed: null });
    }
    for (const ver of a.versions ?? []) if (ranges.length < 20) ranges.push({ introduced: ver, fixed: null, last_affected: ver });
  }
  if (!ranges.length) return null;
  const cve = (v.aliases ?? []).find((x) => /^CVE-/.test(x)) ?? v.id;
  const vec = (v.severity ?? []).map((s) => (s.score ? cvss3Score(s.score) : null)).find((x) => x != null);
  const cvss = vec ?? SEVERITY_WORD[(v.database_specific?.severity ?? '').toUpperCase()] ?? 0;
  return { cve_id: cve.slice(0, 40), name: reportedName, ecosystem: pkg.ecosystem, ranges: ranges.slice(0, 20), cvss, epss: 0, kev: false };
}

const upsertAdvisories = async (q: Q, adv: Advisory[]) => {
  for (let i = 0; i < adv.length; i += 200) {
    const chunk = adv.slice(i, i + 200), p: unknown[] = [];
    const values = chunk.map((a) => { p.push(a.cve_id, a.name, JSON.stringify(a)); return `($${p.length - 2},$${p.length - 1},$${p.length}::jsonb)`; });
    // a CVE already marked exploited stays marked; a later pull cannot clear it
    await q(`INSERT INTO sensor_advisories (cve_id, name, data) VALUES ${values.join(',')} ON CONFLICT (tenant_id, cve_id, name) DO UPDATE SET data = EXCLUDED.data || jsonb_build_object('kev', COALESCE((sensor_advisories.data->>'kev')::boolean, false) OR COALESCE((EXCLUDED.data->>'kev')::boolean, false), 'epss', GREATEST(COALESCE((sensor_advisories.data->>'epss')::float, 0), COALESCE((EXCLUDED.data->>'epss')::float, 0)))`, p);
  }
};

/** Distinct software across the tenant's devices (name, vendor, version, ecosystem). */
export async function tenantSoftware(q: Q): Promise<(Software & { vendor?: string | null })[]> {
  const rows = await q<{ software: (Software & { vendor?: string | null })[] | null }>(`SELECT inventory->'software' AS software FROM sensor_state WHERE inventory IS NOT NULL`);
  const seen = new Map<string, Software & { vendor?: string | null }>();
  for (const r of rows) for (const s of r.software ?? []) seen.set(`${s.name}|${s.version ?? ''}`, s);
  return [...seen.values()];
}

/** OSV: packages with a known ecosystem, in batches of 500 queries; every hit is read in full and converted. */
export async function syncOsv(q: Q, d: FeedDeps & { osv: { url: string } }, software: Software[]): Promise<FeedResult> {
  const errors: string[] = [];
  const pk = software.filter((s) => s.ecosystem && s.version).map((s) => ({ s, pkg: { name: s.name.replace(/^(py|npm):/, ''), ecosystem: s.ecosystem! } }));
  const adv: Advisory[] = [], cache = new Map<string, OsvVuln | null>();
  for (let i = 0; i < pk.length; i += 500) {
    const batch = pk.slice(i, i + 500);
    let results: { vulns?: { id: string }[]; next_page_token?: string }[];
    try { results = ((await fetchJson(d, `${d.osv.url}/v1/querybatch`, { method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify({ queries: batch.map((b) => ({ package: b.pkg, version: b.s.version })) }) })) as { results: typeof results }).results ?? []; }
    catch (e) { errors.push((e as Error).message); continue; }
    for (const [k, r] of results.entries()) {
      const b = batch[k]; if (!b) continue;
      const ids = (r.vulns ?? []).map((v) => v.id);
      let token = r.next_page_token;
      // a query with more hits than one page comes back with a token: ask again with it
      for (let page = 0; token && page < 20; page++) {
        try {
          const more = (await fetchJson(d, `${d.osv.url}/v1/query`, { method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify({ package: b.pkg, version: b.s.version, page_token: token }) })) as { vulns?: { id: string }[]; next_page_token?: string };
          ids.push(...(more.vulns ?? []).map((v) => v.id)); token = more.next_page_token;
        } catch (e) { errors.push((e as Error).message); break; }
      }
      for (const id of ids) {
        let v = cache.get(id);
        if (v === undefined) { try { v = (await fetchJson(d, `${d.osv.url}/v1/vulns/${encodeURIComponent(id)}`)) as OsvVuln; } catch (e) { errors.push((e as Error).message); v = null; } cache.set(id, v); }
        const a = v ? osvToAdvisory(v, b.pkg, b.s.name) : null;
        if (a) adv.push(a);
      }
    }
  }
  await upsertAdvisories(q, adv);
  return { source: 'osv', advisories: adv.length, errors: errors.slice(0, 20) };
}

/** NVD 2.0: one query per distinct vendor and product mapped from the inventory, paged by startIndex, spaced by the rate limit (6.5 s without a key, 0.6 s with). */
export async function syncNvd(q: Q, d: FeedDeps & { nvd: { url: string; api_key: string | null; min_interval_ms?: number } }, software: (Software & { vendor?: string | null })[]): Promise<FeedResult> {
  const errors: string[] = [], adv: Advisory[] = [];
  const sleep = d.sleep ?? wait;
  const gap = d.nvd.min_interval_ms ?? (d.nvd.api_key ? 600 : 6500);
  const headers: Record<string, string> = d.nvd.api_key ? { apiKey: d.nvd.api_key } : {};
  const todo = new Map<string, { c: ReturnType<typeof cpeCandidates>[number]; names: Set<string> }>();
  for (const s of software.filter((x) => !x.ecosystem)) for (const c of cpeCandidates(s)) { const k = `${c.vendor}|${c.product}`; const e = todo.get(k) ?? { c, names: new Set() }; e.names.add(s.name); todo.set(k, e); }
  let first = true;
  for (const { c, names } of todo.values()) {
    const cves: NvdCve[] = [];
    let start = 0, total = 1;
    try {
      while (start < total && start < 20_000) {
        if (!first) await sleep(gap);
        first = false;
        const u = `${d.nvd.url}/rest/json/cves/2.0?virtualMatchString=${encodeURIComponent(`cpe:2.3:a:${c.vendor}:${c.product}`)}&resultsPerPage=2000&startIndex=${start}`;
        const page = (await fetchJson(d, u, { headers })) as { totalResults?: number; resultsPerPage?: number; vulnerabilities?: { cve: NvdCve }[] };
        total = page.totalResults ?? 0;
        const got = page.vulnerabilities ?? [];
        cves.push(...got.map((v) => v.cve));
        if (!got.length) break;
        start += page.resultsPerPage || got.length;
      }
    } catch (e) { errors.push(`${c.vendor}:${c.product}: ${(e as Error).message}`); }
    for (const n of names) adv.push(...nvdToAdvisories(cves, c, n));
  }
  await upsertAdvisories(q, adv);
  return { source: 'nvd', advisories: adv.length, errors: errors.slice(0, 20) };
}

/** EPSS (FIRST) for every CVE we hold, 100 ids a request. */
export async function syncEpss(q: Q, d: FeedDeps & { epss: { url: string } }): Promise<FeedResult> {
  const errors: string[] = [];
  const ids = [...new Set((await q<{ cve_id: string }>('SELECT cve_id FROM sensor_advisories')).map((r) => r.cve_id))].filter((x) => /^CVE-/.test(x));
  let n = 0;
  for (let i = 0; i < ids.length; i += 100) {
    const chunk = ids.slice(i, i + 100);
    try {
      const r = (await fetchJson(d, `${d.epss.url}?cve=${chunk.join(',')}`)) as { data?: { cve?: string; epss?: string }[] };
      for (const row of r.data ?? []) {
        const e = Number(row.epss);
        if (row.cve && Number.isFinite(e) && e >= 0 && e <= 1) { await q(`UPDATE sensor_advisories SET data = jsonb_set(data, '{epss}', to_jsonb($2::float)) WHERE cve_id = $1`, [row.cve, e]); n++; }
      }
    } catch (e) { errors.push((e as Error).message); }
  }
  return { source: 'epss', advisories: n, errors: errors.slice(0, 20) };
}

const STATUS_KEY = 'feeds.status';
export interface FeedStatus { source: string; at: number; advisories: number; errors: string[] }
export const readFeedStatus = async (q: Q): Promise<FeedStatus[]> => { try { return JSON.parse((await q<{ value: string }>('SELECT value FROM kv WHERE key = $1', [STATUS_KEY]))[0]?.value ?? '[]') as FeedStatus[]; } catch { return []; } };

/** Keeps the latest result of each source (the console shows them; a failed pull is visible, never silent). */
export async function recordStatus(q: Q, entries: FeedStatus[]) {
  const prev = (await readFeedStatus(q)).filter((x) => !entries.some((e) => e.source === x.source));
  await q(`INSERT INTO kv (key, value) VALUES ($1,$2) ON CONFLICT (tenant_id, key) DO UPDATE SET value = EXCLUDED.value`, [STATUS_KEY, JSON.stringify([...prev, ...entries])]);
}

/** Runs the enabled sources (at most once a day unless forced), records each source's result, then matches every device again. A source that throws is recorded as failed and the others still run. */
export async function syncAdvisoryFeeds(q: Q, d: FeedDeps, o: { force?: boolean } = {}): Promise<FeedStatus[] | null> {
  const last = Number((await q<{ value: string }>(`SELECT value FROM kv WHERE key = 'feeds.sync_last'`))[0]?.value ?? 0);
  if (!o.force && d.now - last < DAY) return null;
  const software = await tenantSoftware(q);
  const out: FeedStatus[] = [];
  const run = async (source: string, fn: () => Promise<FeedResult>) => {
    try { const r = await fn(); out.push({ source, at: d.now, advisories: r.advisories, errors: r.errors }); }
    catch (e) { out.push({ source, at: d.now, advisories: 0, errors: [String((e as Error).message).slice(0, 300)] }); }
  };
  if (d.osv) await run('osv', () => syncOsv(q, d as FeedDeps & { osv: { url: string } }, software));
  if (d.nvd) await run('nvd', () => syncNvd(q, d as FeedDeps & { nvd: NonNullable<FeedDeps['nvd']> }, software));
  if (d.epss) await run('epss', () => syncEpss(q, d as FeedDeps & { epss: { url: string } }));
  for (const dev of await q<{ device_id: string }>('SELECT device_id FROM sensor_state WHERE inventory IS NOT NULL')) { await rescanDevice(q, dev.device_id, d.now); await recomputeHealth(q, dev.device_id); }
  await recordStatus(q, out);
  await q(`INSERT INTO kv (key, value) VALUES ('feeds.sync_last', $1) ON CONFLICT (tenant_id, key) DO UPDATE SET value = EXCLUDED.value`, [String(d.now)]);
  return out;
}
