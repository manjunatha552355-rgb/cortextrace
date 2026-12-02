// Item 45: threat-intelligence feeds. Indicators are data and are never executed. Feeds are accepted over HTTPS only;
// signed feeds (community feed, offline bundles) must verify with a trusted Ed25519 key. Matching happens at ingest and
// as a retro-hunt over the last 30 days.
import { createHash, randomUUID } from 'node:crypto';
import { readFileSync } from 'node:fs';
import type { Config } from '../core/config.ts';
import type { Store } from '../storage/db.ts';
import { verifySignedTable } from './identity.ts';
import { parseInstall, type PackageRef } from './packages.ts';

export const INDICATOR_TYPES = ['mcp_server', 'package', 'domain', 'ip', 'file_hash', 'agent_version'] as const;
export type IndicatorType = (typeof INDICATOR_TYPES)[number];
export interface Indicator { indicator_id: string; type: IndicatorType; value: string; source: string; confidence: number; description: string; first_seen: number; expires_at: number | null; suppressed: boolean; suppress_reason: string | null }
export type NewIndicator = { type: IndicatorType; value: string; confidence?: number; description?: string; expires_at?: number | null };

export const normValue = (type: IndicatorType, v: string) => {
  const s = v.trim();
  if (type === 'domain') return s.toLowerCase().replace(/^\*\./, '').replace(/\.$/, '');
  if (type === 'file_hash') return s.toLowerCase();
  if (type === 'package' || type === 'mcp_server') return s.toLowerCase();
  return s;
};

// ---------- STIX 2.1 ----------
const PAT = /(domain-name|ipv4-addr|ipv6-addr|url|file|software|x-cortextrace-package|x-cortextrace-mcp-server):(?:value|name|hashes\.'?(?:SHA-256|SHA256|MD5|SHA-1)'?|ecosystem)\s*=\s*'([^']+)'/gi;

/** Indicators from a STIX 2.1 bundle (the patterns a defender feed actually uses: domains, IPs, URLs, file hashes, software). */
export function parseStix(bundle: unknown, defaultConfidence = 50): NewIndicator[] {
  const objs: any[] = Array.isArray((bundle as any)?.objects) ? (bundle as any).objects : Array.isArray(bundle) ? (bundle as any[]) : [];
  const out: NewIndicator[] = [];
  for (const o of objs) {
    if (o?.type !== 'indicator' || typeof o.pattern !== 'string') continue;
    const until = o.valid_until ? Date.parse(o.valid_until) : NaN;
    const conf = typeof o.confidence === 'number' ? Math.max(0, Math.min(100, o.confidence)) : defaultConfidence;
    const desc = String(o.name ?? o.description ?? '').slice(0, 300);
    let eco: string | null = null;
    const matches = [...o.pattern.matchAll(PAT)];
    for (const m of matches) {
      const kind = m[1]!.toLowerCase(), val = m[2]!;
      const base = { confidence: conf, description: desc, expires_at: Number.isFinite(until) ? until : null };
      if (kind === 'domain-name') out.push({ type: 'domain', value: val, ...base });
      else if (kind === 'ipv4-addr' || kind === 'ipv6-addr') out.push({ type: 'ip', value: val.replace(/\/\d+$/, ''), ...base });
      else if (kind === 'url') { try { out.push({ type: 'domain', value: new URL(val).hostname, ...base }); } catch { /* not a URL */ } }
      else if (kind === 'file') out.push({ type: 'file_hash', value: val, ...base });
      else if (kind === 'x-cortextrace-mcp-server') out.push({ type: 'mcp_server', value: val, ...base });
      else if (kind === 'x-cortextrace-package' || kind === 'software') {
        if (/ecosystem/i.test(m[0])) { eco = val; continue; }
        out.push({ type: 'package', value: `${eco ?? 'npm'}:${val}`, ...base });
      }
    }
  }
  return out;
}

const urlhaus = (text: string): NewIndicator[] => {
  const out: NewIndicator[] = [];
  for (const line of text.split('\n')) {
    if (!line || line.startsWith('#')) continue;
    const m = /"(https?:\/\/[^"]+)"/.exec(line);
    if (m) { try { out.push({ type: 'domain', value: new URL(m[1]!).hostname, confidence: 70, description: 'URLhaus malware distribution host' }); } catch { /* skip */ } }
  }
  return out;
};

export type Fetcher = (url: string, init?: RequestInit) => Promise<Response>;
export interface FeedStatus { id: string; type: string; url: string; enabled: boolean; last_sync: number | null; count: number; error: string | null; stale: boolean }

export class IntelStore {
  private store: Store;
  private cfg: () => Config['intel'];
  private fetcher: Fetcher;
  /** raised for every new indicator match (alert + audit are done by the caller) */
  onMatch: (m: { indicator: Indicator; kind: string; detail: string; event_id: string | null; event_ts: number | null }) => void = () => {};
  constructor(store: Store, cfg: () => Config['intel'], fetcher?: Fetcher) { this.store = store; this.cfg = cfg; this.fetcher = fetcher ?? ((u, i) => fetch(u, i)); }
  private get db() { return this.store.db; }

  // ---------- storage ----------
  upsert(source: string, items: NewIndicator[], now = Date.now()): { added: number; updated: Indicator[] } {
    let added = 0;
    const fresh: Indicator[] = [];
    this.store.tx(() => {
      for (const it of items) {
        if (!(INDICATOR_TYPES as readonly string[]).includes(it.type) || !it.value || it.value.length > 500) continue;
        const value = normValue(it.type, it.value);
        const ex = this.db.prepare('SELECT indicator_id FROM indicators WHERE type = ? AND value = ? AND source = ?').get(it.type, value, source) as { indicator_id: string } | undefined;
        if (ex) { this.db.prepare('UPDATE indicators SET confidence = ?, description = ?, expires_at = ? WHERE indicator_id = ?').run(it.confidence ?? 50, (it.description ?? '').slice(0, 500), it.expires_at ?? null, ex.indicator_id); continue; }
        const id = randomUUID();
        this.db.prepare('INSERT INTO indicators (indicator_id,type,value,source,confidence,description,first_seen,expires_at) VALUES (?,?,?,?,?,?,?,?)').run(id, it.type, value, source, it.confidence ?? 50, (it.description ?? '').slice(0, 500), now, it.expires_at ?? null);
        added++;
        fresh.push(this.get(id)!);
      }
    });
    return { added, updated: fresh };
  }

  private rowOf(r: any): Indicator { return { ...r, suppressed: !!r.suppressed }; }
  get(id: string): Indicator | null { const r = this.db.prepare('SELECT * FROM indicators WHERE indicator_id = ?').get(id); return r ? this.rowOf(r) : null; }
  list(q: { type?: string; limit?: number } = {}): Indicator[] {
    return (this.db.prepare(`SELECT * FROM indicators ${q.type ? 'WHERE type = ?' : ''} ORDER BY first_seen DESC LIMIT ?`).all(...(q.type ? [q.type] : []), Math.min(q.limit ?? 500, 5000)) as any[]).map((r) => this.rowOf(r));
  }
  counts() { return this.db.prepare('SELECT type, COUNT(*) AS n FROM indicators WHERE suppressed = 0 GROUP BY type').all() as { type: string; n: number }[]; }
  suppress(id: string, reason: string) {
    if (!reason.trim()) throw new Error('a reason is required');
    this.db.prepare('UPDATE indicators SET suppressed = 1, suppress_reason = ? WHERE indicator_id = ?').run(reason.slice(0, 500), id);
  }
  unsuppress(id: string) { this.db.prepare('UPDATE indicators SET suppressed = 0, suppress_reason = NULL WHERE indicator_id = ?').run(id); }
  matches(limit = 200) { return this.db.prepare('SELECT m.*, i.type AS itype, i.value, i.source, i.confidence FROM indicator_matches m JOIN indicators i USING (indicator_id) ORDER BY m.matched_at DESC LIMIT ?').all(limit) as Record<string, any>[]; }

  // ---------- lookups (hot path: indexed, active, above the confidence threshold) ----------
  private find(type: IndicatorType, value: string, now = Date.now()): Indicator | null {
    const r = this.db.prepare('SELECT * FROM indicators WHERE type = ? AND value = ? AND suppressed = 0 AND confidence >= ? AND (expires_at IS NULL OR expires_at > ?) ORDER BY confidence DESC LIMIT 1').get(type, normValue(type, value), this.cfg().min_confidence, now);
    return r ? this.rowOf(r) : null;
  }
  domain(host: string): Indicator | null {
    let h = normValue('domain', host.replace(/:\d+$/, ''));
    while (h.includes('.')) { const hit = this.find('domain', h); if (hit) return hit; h = h.slice(h.indexOf('.') + 1); }
    return null;
  }
  ip(ip: string) { return this.find('ip', ip); }
  hash(sha: string) { return this.find('file_hash', sha); }
  package(p: Pick<PackageRef, 'ecosystem' | 'name' | 'version'>): Indicator | null {
    return (p.version ? this.find('package', `${p.ecosystem}:${p.name}@${p.version}`) : null) ?? this.find('package', `${p.ecosystem}:${p.name}`);
  }
  mcp(id: { package: string | null; source_digest: string | null; url: string | null }): Indicator | null {
    if (id.package) { const hit = this.find('mcp_server', id.package) ?? (id.package.includes(':') ? this.find('package', id.package) : null); if (hit) return hit; }
    if (id.source_digest) { const hit = this.find('mcp_server', id.source_digest); if (hit) return hit; }
    if (id.url) { try { return this.domain(new URL(id.url).hostname); } catch { return null; } }
    return null;
  }
  agentVersion(agentType: string, version: string): Indicator | null {
    const rows = this.db.prepare("SELECT * FROM indicators WHERE type = 'agent_version' AND suppressed = 0 AND value LIKE ? AND confidence >= ?").all(`${agentType}@%`, this.cfg().min_confidence) as any[];
    for (const r of rows) { const range = String(r.value).slice(agentType.length + 1); if (versionIn(version, range)) return this.rowOf(r); }
    return null;
  }

  // ---------- feeds ----------
  status(now = Date.now()): FeedStatus[] {
    const kv = (k: string) => this.db.prepare('SELECT value FROM kv WHERE key = ?').get(k) as { value: string } | undefined;
    return this.cfg().feeds.map((f) => {
      const s = kv(`intel.sync.${f.id}`);
      const j = s ? JSON.parse(s.value) as { at: number; count: number; error: string | null } : null;
      return { id: f.id, type: f.type, url: f.url, enabled: f.enabled, last_sync: j?.at ?? null, count: j?.count ?? 0, error: j?.error ?? null, stale: !j || now - j.at > 24 * 3600_000 };
    });
  }
  /** Feeds stale for over 24 hours count against posture. */
  staleFeeds(now = Date.now()) { return this.status(now).filter((f) => f.enabled && f.stale); }

  private mark(id: string, count: number, error: string | null, now: number) {
    this.db.prepare('INSERT INTO kv (key, value) VALUES (?, ?) ON CONFLICT(key) DO UPDATE SET value = excluded.value').run(`intel.sync.${id}`, JSON.stringify({ at: error ? (this.lastOk(id) ?? 0) : now, count, error, tried: now }));
  }
  private lastOk(id: string): number | null { const r = this.db.prepare('SELECT value FROM kv WHERE key = ?').get(`intel.sync.${id}`) as { value: string } | undefined; return r ? JSON.parse(r.value).at : null; }

  /** Verifies a signed bundle `{ key_id, signed: { indicators }, signature }` against the trusted keys. */
  importSigned(source: string, doc: any, now = Date.now()) {
    const keys = this.cfg().trusted_keys.filter((k) => !doc?.key_id || k.key_id === doc.key_id).map((k) => k.public_key);
    if (!doc?.signed || typeof doc.signature !== 'string' || !keys.length || !verifySignedTable(doc.signed, doc.signature, keys)) throw new Error('signature does not verify with a trusted intel key');
    const items: NewIndicator[] = Array.isArray(doc.signed.indicators) ? doc.signed.indicators : [];
    return this.upsert(source, items, now);
  }

  /** Imports a STIX bundle supplied by hand (file import or offline bundle). */
  importStix(source: string, bundle: unknown, now = Date.now()) { return this.upsert(source, parseStix(bundle, 60), now); }

  async syncFeed(f: Config['intel']['feeds'][number], now = Date.now()): Promise<{ added: number; fresh: Indicator[] }> {
    if (!f.url.startsWith('https://')) throw new Error('feeds must use https');
    const headers: Record<string, string> = { 'user-agent': 'cortextrace-intel' };
    if (f.token_file) headers.authorization = readFileSync(f.token_file, 'utf8').trim();
    const get = async (url: string, accept: string) => {
      const r = await this.fetcher(url, { headers: { ...headers, accept }, signal: AbortSignal.timeout(30_000) });
      if (!r.ok) throw new Error(`HTTP ${r.status}`);
      return r;
    };
    let res: { added: number; updated: Indicator[] };
    if (f.type === 'cortextrace') res = this.importSigned(f.id, await (await get(f.url, 'application/json')).json(), now);
    else if (f.type === 'urlhaus') res = this.upsert(f.id, urlhaus(await (await get(f.url, 'text/plain')).text()), now);
    else {
      // stix: a bundle at the URL; taxii: collection objects endpoint with paging
      let bundles: unknown[] = [];
      if (f.type === 'stix') bundles = [await (await get(f.url, 'application/stix+json;version=2.1, application/json')).json()];
      else {
        let url: string | null = `${f.url.replace(/\/$/, '')}/collections/${encodeURIComponent(f.collection ?? '')}/objects/`;
        for (let page = 0; url && page < 50; page++) {
          const j: any = await (await get(url, 'application/taxii+json;version=2.1')).json();
          bundles.push(j);
          url = j.more && j.next ? `${url.split('?')[0]}?next=${encodeURIComponent(j.next)}` : null;
        }
      }
      res = { added: 0, updated: [] };
      for (const b of bundles) { const r = this.upsert(f.id, parseStix(b, 50), now); res.added += r.added; res.updated.push(...r.updated); }
    }
    this.mark(f.id, (this.db.prepare('SELECT COUNT(*) AS n FROM indicators WHERE source = ?').get(f.id) as { n: number }).n, null, now);
    return { added: res.added, fresh: res.updated };
  }

  /** Syncs every enabled feed; a failing feed keeps its last good data and is marked (stale after 24 h). */
  async syncAll(now = Date.now()): Promise<{ id: string; added: number; error: string | null }[]> {
    const out: { id: string; added: number; error: string | null }[] = [];
    for (const f of this.cfg().feeds.filter((x) => x.enabled)) {
      try { const r = await this.syncFeed(f, now); out.push({ id: f.id, added: r.added, error: null }); if (r.fresh.length) this.retrohuntIndicators(r.fresh, now); }
      catch (e) { this.mark(f.id, 0, (e as Error).message.slice(0, 200), now); out.push({ id: f.id, added: 0, error: (e as Error).message.slice(0, 200) }); }
    }
    return out;
  }

  // ---------- matching ----------
  private recordMatch(i: Indicator, kind: string, detail: string, eventId: string | null, eventTs: number | null, now: number): boolean {
    const r = this.db.prepare('INSERT OR IGNORE INTO indicator_matches (match_id,indicator_id,event_id,event_ts,matched_at,kind,detail) VALUES (?,?,?,?,?,?,?)').run(randomUUID(), i.indicator_id, eventId, eventTs, now, kind, detail.slice(0, 500));
    if (Number(r.changes) > 0) { this.onMatch({ indicator: i, kind, detail, event_id: eventId, event_ts: eventTs }); return true; }
    return false;
  }

  /** The indicators an event payload matches (domain, IP, hash, package installs, MCP server). Used at ingest and in the retro-hunt. */
  matchEvent(e: { event_type: string; payload: Record<string, any> }, now = Date.now()): { indicator: Indicator; kind: string; detail: string }[] {
    const out: { indicator: Indicator; kind: string; detail: string }[] = [];
    const p = e.payload ?? {};
    const host = typeof p.host === 'string' ? p.host : typeof p.url === 'string' ? (() => { try { return new URL(p.url).hostname; } catch { return null; } })() : null;
    if (host) { const h = this.domain(host); if (h) out.push({ indicator: h, kind: 'domain', detail: `connection to ${host}` }); }
    if (typeof p.remote_ip === 'string') { const h = this.ip(p.remote_ip); if (h) out.push({ indicator: h, kind: 'ip', detail: `connection to ${p.remote_ip}` }); }
    for (const k of ['sha256', 'file_sha256', 'content_sha256']) if (typeof p[k] === 'string') { const h = this.hash(p[k]); if (h) out.push({ indicator: h, kind: 'file_hash', detail: `${k} ${String(p[k]).slice(0, 16)}…` }); }
    if (e.event_type === 'command_execution' && typeof p.command === 'string') {
      for (const pk of parseInstall(p.command)) { const h = this.package(pk); if (h) out.push({ indicator: h, kind: 'package', detail: `installed ${pk.ecosystem}:${pk.name}${pk.version ? `@${pk.version}` : ''}` }); }
      for (const m of p.command.matchAll(/https?:\/\/([^\s/'"]+)/g)) { const h = this.domain(m[1]!); if (h) out.push({ indicator: h, kind: 'domain', detail: `command references ${m[1]}` }); }
    }
    if (e.event_type === 'mcp_call' && typeof p.mcp_server === 'string') { const h = this.find('mcp_server', p.mcp_server); if (h) out.push({ indicator: h, kind: 'mcp_server', detail: `called MCP server ${p.mcp_server}` }); }
    void now;
    return out;
  }

  /** Ingest-time check: records and reports matches for a stored event. */
  matchIngested(e: { event_id: string; timestamp: number; event_type: string; payload: Record<string, any> }, now = Date.now()) {
    for (const m of this.matchEvent(e, now)) this.recordMatch(m.indicator, m.kind, m.detail, e.event_id, e.timestamp, now);
  }

  /** Searches the last `days` of events for the given indicators (all active ones when omitted). */
  retrohunt(days = 30, only?: Indicator[], now = Date.now()): { events_scanned: number; matches: number } {
    const since = now - days * 86400_000;
    const rows = this.db.prepare("SELECT event_id, ts, event_type, payload FROM events WHERE ts >= ? AND event_type IN ('network_connection_metadata','command_execution','mcp_call','file_created','file_modified','agent_started','tool_result') ORDER BY ts DESC LIMIT 200000").all(since) as { event_id: string; ts: number; event_type: string; payload: string }[];
    let matches = 0;
    const want = only ? new Set(only.map((i) => i.indicator_id)) : null;
    for (const r of rows) {
      let payload: Record<string, any>;
      try { payload = JSON.parse(r.payload); } catch { continue; }
      for (const m of this.matchEvent({ event_type: r.event_type, payload }, now)) {
        if (want && !want.has(m.indicator.indicator_id)) continue;
        if (this.recordMatch(m.indicator, m.kind, `${m.detail} (retro-hunt)`, r.event_id, r.ts, now)) matches++;
      }
    }
    return { events_scanned: rows.length, matches };
  }
  retrohuntIndicators(items: Indicator[], now = Date.now()) { return this.retrohunt(30, items, now); }
}

/** `<2.0.0`, `>=1.0.0 <1.4.2`, `1.2.3`, `*` */
export function versionIn(v: string, range: string): boolean {
  const cmp = (a: string, b: string) => { const x = a.split('.').map((n) => parseInt(n, 10) || 0), y = b.split('.').map((n) => parseInt(n, 10) || 0); for (let i = 0; i < Math.max(x.length, y.length); i++) { const d = (x[i] ?? 0) - (y[i] ?? 0); if (d) return d; } return 0; };
  if (range === '*' || !range) return true;
  return range.split(/\s+/).filter(Boolean).every((c) => {
    const m = /^(<=|>=|<|>|=)?(.+)$/.exec(c)!;
    const d = cmp(v, m[2]!);
    return m[1] === '<' ? d < 0 : m[1] === '<=' ? d <= 0 : m[1] === '>' ? d > 0 : m[1] === '>=' ? d >= 0 : d === 0;
  });
}
export const sha256Hex = (s: string) => createHash('sha256').update(s).digest('hex');
