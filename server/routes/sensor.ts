// Fleet side of the endpoint sensor (items 62 to 75, decision WSH-24): what devices report (inventory, sensor status,
// quarantine, ransomware incidents, mail verdicts, browser extensions, plus the sensor events projected at ingest),
// what the console reads (health, checks, hunt, vulnerabilities, DLP, extensions, mail) and what it changes (rules,
// extension decisions, privileged mode, restore and process kill commands). Every write is role-checked by the route
// table, tenant-scoped by row-level security, audited with its reason, and delivered to devices in the signed bundle or
// as a signed command; nothing here reaches a device any other way.
import { ApiError, notFound, deviceVisibility, reply, type Ctx, type Handler } from '../app.ts';
import { randomId, sha256 } from '../crypto.ts';
import type { Q } from '../db.ts';
import { loadDevice } from './devices.ts';
import { readFeedStatus } from '../feeds.ts';
import { createCommand } from './commands.ts';
import { CHECKS, healthScore, isStale, matchVulns, scoreExtension, type Advisory, type Extension, type Software } from '../../src/sensor/posture.ts';
import { ALLOW_ONLY_MIN_AUDIT_MS } from '../../src/sensor/controls.ts';
import { CAPABILITY_IMPACT, planPrivilegedMode } from '../../src/sensor/privileged.ts';
import { HUNT_FIELDS, buildProcessTree, matchesIndicator, type Indicator } from '../../src/sensor/investigate.ts';
import { RULE_KINDS } from '../../src/contracts/fleet-sensor.ts';
import { PRIVILEGED_CAPABILITIES, type PolicyBundle } from '../../src/contracts/policy.ts';
import { SENSOR_SUBTYPES, type AgentEvent } from '../../src/core/schema.ts';

const DAY = 86_400_000;
const HOUR = 3_600_000;
const json = (v: unknown) => JSON.stringify(v);
type Row = Record<string, any>;
type RuleKind = (typeof RULE_KINDS)[number];

// ---------- cursors: keyset on (ts, device, key) for event-like lists, offset for the ranked ones ----------
const enc = (v: unknown) => Buffer.from(json(v)).toString('base64url');
function dec<T>(c: string | undefined): T | null {
  if (!c) return null;
  try { return JSON.parse(Buffer.from(c, 'base64url').toString('utf8')) as T; } catch { throw new ApiError(400, 'bad_request', 'invalid cursor'); }
}

const upsertItem = (q: Q, device: string, kind: string, key: string, ts: number, data: Row, merge = true) =>
  q(`INSERT INTO sensor_items (device_id, kind, key, ts, data) VALUES ($1,$2,$3,$4,$5::jsonb)
     ON CONFLICT (tenant_id, device_id, kind, key) DO UPDATE SET ts = EXCLUDED.ts, data = ${merge ? 'sensor_items.data || EXCLUDED.data' : 'EXCLUDED.data'}`, [device, kind, key, ts, json(data)]);

/** One ransomware incident per process: signals and reports within 10 minutes of its first signal belong to it. */
async function upsertIncident(q: Q, device: string, i: { pid: number; ts: number; signal?: string; files_affected: number; cached_files: number; process_chain?: string[]; status?: string }) {
  const ex = (await q(`SELECT key, ts, data FROM sensor_items WHERE device_id = $1 AND kind = 'incident' AND (data->>'pid')::bigint = $2 AND ts BETWEEN $3 AND $4 ORDER BY ts LIMIT 1`, [device, i.pid, i.ts - 10 * 60_000, i.ts + 10 * 60_000]))[0];
  const old: Row = ex?.data ?? {};
  const first = Math.min(Number(ex?.ts ?? i.ts), i.ts);
  const key = ex?.key ?? `${i.pid}-${i.ts}`;
  const data = {
    pid: i.pid, first_ts: first, last_ts: Math.max(Number(old.last_ts ?? 0), i.ts),
    signals: [...new Set([...(old.signals ?? []), ...(i.signal ? [i.signal] : [])])],
    files_affected: Math.max(Number(old.files_affected ?? 0), i.files_affected), cached_files: Math.max(Number(old.cached_files ?? 0), i.cached_files),
    process_chain: i.process_chain ?? old.process_chain ?? [], status: i.status ?? old.status ?? 'open',
  };
  await q(`INSERT INTO sensor_items (device_id, kind, key, ts, data) VALUES ($1,'incident',$2,$3,$4::jsonb)
    ON CONFLICT (tenant_id, device_id, kind, key) DO UPDATE SET ts = EXCLUDED.ts, data = EXCLUDED.data`, [device, key, first, json(data)]);
}

/** Recomputes a device's vulnerabilities from its software and the tenant's advisories. ponytail: loads every advisory; index by package name when a tenant imports hundreds of thousands. */
export async function rescanDevice(q: Q, deviceId: string, now: number) {
  const st = (await q<{ inventory: { software?: Software[] } | null }>('SELECT inventory FROM sensor_state WHERE device_id = $1', [deviceId]))[0];
  const software = st?.inventory?.software ?? [];
  const adv = (await q<{ data: Advisory }>('SELECT data FROM sensor_advisories')).map((r) => r.data);
  const found = software.length && adv.length ? matchVulns(software, adv) : [];
  await q(`DELETE FROM sensor_items WHERE device_id = $1 AND kind = 'vuln'`, [deviceId]);
  for (let i = 0; i < found.length; i += 200) {
    const chunk = found.slice(i, i + 200);
    const p: unknown[] = [deviceId, now];
    const values = chunk.map((f) => { p.push(`${f.cve_id}|${f.software}`, json(f)); return `($1,'vuln',$${p.length - 1},$2,$${p.length}::jsonb)`; });
    await q(`INSERT INTO sensor_items (device_id, kind, key, ts, data) VALUES ${values.join(',')} ON CONFLICT (tenant_id, device_id, kind, key) DO UPDATE SET ts = EXCLUDED.ts, data = EXCLUDED.data`, p);
  }
}

const extOf = (key: string, d: Row): Extension => ({
  browser: key.split(':')[0] as Extension['browser'], ext_id: key.slice(key.indexOf(':') + 1), name: d.name ?? key, version: d.version ?? '', permissions: d.permissions ?? [],
  install_source: d.install_source ?? 'unknown', publisher_verified: d.publisher_verified ?? true, recent_owner_change: d.recent_owner_change ?? false, threat_intel_hit: d.threat_intel_hit ?? false, sends_page_content_to_ai: d.sends_page_content_to_ai ?? false,
});

/** Health score of one device from its checks, vulnerabilities, extensions and protection status (items 63, 64, 72, 73, 31); written to devices.health_score. */
export async function recomputeHealth(q: Q, deviceId: string) {
  const dev = (await q<{ protection: string }>('SELECT protection FROM devices WHERE device_id = $1', [deviceId]))[0];
  if (!dev) return;
  const items = await q<{ kind: string; key: string; data: Row }>(`SELECT kind, key, data FROM sensor_items WHERE device_id = $1 AND kind IN ('check','vuln','extension')`, [deviceId]);
  const st = (await q<{ sensor: Row | null }>('SELECT sensor FROM sensor_state WHERE device_id = $1', [deviceId]))[0];
  if (!items.length && !st) return;
  const h = healthScore({
    checks: items.filter((i) => i.kind === 'check').map((i) => ({ check_id: i.key, status: i.data.status, evidence: '' })),
    vulns: items.filter((i) => i.kind === 'vuln').map((i) => i.data as { kev: boolean; cvss: number; confidence: 'confirmed' | 'possible' }),
    extensions: items.filter((i) => i.kind === 'extension' && !i.data.removed).map((i) => ({ level: scoreExtension(extOf(i.key, i.data)).level })),
    protection_ok: dev.protection === 'protected', sensor_degraded: st?.sensor?.status === 'degraded',
  });
  await q('UPDATE devices SET health_score = $2 WHERE device_id = $1', [deviceId, h.score]);
  await q(`INSERT INTO sensor_state (device_id, health, reported_at) VALUES ($1,$2::jsonb,0) ON CONFLICT (tenant_id, device_id) DO UPDATE SET health = EXCLUDED.health`, [deviceId, json({ score: h.score, label: h.label, factors: h.factors })]);
}

/**
 * Sensor events shipped through ingest become findings: DLP events, the latest result of each compliance check, ransomware
 * incidents, extension changes and application-control decisions. Idempotent: a re-sent batch changes nothing. DLP and application
 * rows older than the event retention are dropped here, so they never outlive the events they came from.
 */
export async function projectSensorEvents(q: Q, deviceId: string, events: { event_id: string; event_type: string; timestamp: number; payload: any }[], oldest: number) {
  let health = false;
  for (const e of events) {
    if (e.event_type !== 'sensor_event' || !e.payload || !(SENSOR_SUBTYPES as readonly string[]).includes(e.payload.subtype)) continue;
    const p = e.payload;
    if (p.subtype === 'dlp') await upsertItem(q, deviceId, 'dlp', e.event_id, e.timestamp, { channel: p.channel, rule_id: p.rule_id, action: p.action, file_sha256: p.file_sha256, classification: p.classification, destination: p.destination, justification_given: p.justification_given }, false);
    else if (p.subtype === 'app_control') await upsertItem(q, deviceId, 'appctl', e.event_id, e.timestamp, { action: p.action, mode: p.mode, rule_id: p.rule_id }, false);
    else if (p.subtype === 'posture_check') {
      await q(`INSERT INTO sensor_items (device_id, kind, key, ts, data) VALUES ($1,'check',$2,$3,$4::jsonb)
        ON CONFLICT (tenant_id, device_id, kind, key) DO UPDATE SET ts = EXCLUDED.ts, data = EXCLUDED.data WHERE sensor_items.ts <= EXCLUDED.ts`, [deviceId, p.check_id, e.timestamp, json({ status: p.status, evidence: p.evidence, checked_at: e.timestamp })]);
      health = true;
    } else if (p.subtype === 'ransomware_signal') await upsertIncident(q, deviceId, { pid: p.pid, ts: e.timestamp, signal: p.signal, files_affected: p.files_affected, cached_files: p.cached_files });
    else if (p.subtype === 'extension_change') {
      await upsertItem(q, deviceId, 'extension', `${p.browser}:${p.ext_id}`, e.timestamp, { version: p.version, permissions: p.permissions, removed: p.change === 'removed', last_change: p.change });
      health = true;
    }
  }
  await q(`DELETE FROM sensor_items WHERE kind IN ('dlp','appctl') AND ts < $1`, [oldest]);
  if (health) await recomputeHealth(q, deviceId);
}

// ---------- listing helpers ----------
/** Items of one kind on devices the principal may see, newest first, with the device hostname. */
async function listItems(ctx: Ctx, kind: string, o: { where?: string[]; params?: unknown[]; order?: string; keyset?: boolean }, limit: number, cursor: string | undefined) {
  const params: unknown[] = [kind, ...(o.params ?? [])];
  const vis = deviceVisibility(ctx.principal, params, 'd');
  const w = ['i.kind = $1', vis, ...(o.where ?? [])];
  const keyset = o.keyset !== false;
  let order = o.order ?? 'i.ts DESC, i.device_id DESC, i.key DESC';
  let offset = 0;
  if (keyset) {
    const c = dec<[number, string, string]>(cursor);
    if (c) { params.push(c[0], c[1], c[2]); w.push(`(i.ts, i.device_id, i.key) < ($${params.length - 2}, $${params.length - 1}, $${params.length})`); }
  } else offset = dec<{ o: number }>(cursor)?.o ?? 0;
  params.push(limit + 1);
  const rows = await ctx.q<Row>(`SELECT i.device_id, i.key, i.ts, i.data, d.hostname FROM sensor_items i JOIN devices d ON d.device_id = i.device_id WHERE ${w.join(' AND ')} ORDER BY ${order} LIMIT $${params.length}${offset ? ` OFFSET ${offset}` : ''}`, params);
  const items = rows.slice(0, limit);
  const last = items.at(-1);
  const next = rows.length > limit && last ? enc(keyset ? [Number(last.ts), last.device_id, last.key] : { o: offset + limit }) : null;
  return { items, next_cursor: next };
}

// ---------- rules ----------
const RULE: Record<RuleKind, { prefix: string; label: string; noun: string }> = {
  app: { prefix: 'ar_', label: 'application', noun: 'app_rule' },
  device_control: { prefix: 'dc_', label: 'device control', noun: 'device_control_rule' },
  dlp: { prefix: 'dl_', label: 'DLP', noun: 'dlp_rule' },
};
const OP_NAME: Record<RuleKind, string> = { app: 'AppRule', device_control: 'DeviceControlRule', dlp: 'DlpRule' };
const ruleView = (r: Row) => ({ rule_id: r.rule_id, ...r.body, created_by: r.created_by, created_at: Number(r.created_at), updated_at: Number(r.updated_at) });

/** The earliest application-control audit record: allow-only mode needs at least 7 days of it (item 65). */
async function auditStart(q: Q): Promise<number | null> {
  const r = (await q<{ t: number | null }>(`SELECT min(ts) AS t FROM sensor_items WHERE kind = 'appctl' AND data->>'mode' = 'audit'`))[0]?.t;
  return r == null ? null : Number(r);
}

async function validateRule(ctx: Ctx, kind: RuleKind, b: Row) {
  if (b.expires_at != null && b.expires_at <= ctx.app.now()) throw new ApiError(422, 'validation_failed', 'expires_at must be in the future');
  if (kind === 'app' && b.mode === 'allow_only') {
    const since = await auditStart(ctx.q);
    if (since == null || ctx.app.now() - since < ALLOW_ONLY_MIN_AUDIT_MS) throw new ApiError(422, 'validation_failed', 'allow-only mode needs at least 7 days of audit data first; keep the mode on audit until then');
  }
  if (kind === 'dlp' && b.needs_content && (await ctx.store.getSettings()).sensor.dlp.content_inspection !== 'on') {
    throw new ApiError(422, 'validation_failed', 'this rule reads file content; turn on DLP content inspection (with a notice that says so) first');
  }
}

function ruleHandlers(kind: RuleKind): Record<string, Handler> {
  const { prefix, label, noun } = RULE[kind], N = OP_NAME[kind];
  const load = async (ctx: Ctx) => {
    const r = (await ctx.q('SELECT * FROM sensor_rules WHERE rule_id = $1 AND kind = $2 AND deleted_at IS NULL', [ctx.params.id, kind]))[0];
    if (!r) throw notFound(`${label} rule not found`);
    return r;
  };
  const body = (b: Row) => { const { reason: _r, ...rest } = b; return rest; };
  return {
    async [`list${N}s`](ctx) {
      const limit = ctx.query.limit ?? 100;
      const rows = await ctx.q('SELECT * FROM sensor_rules WHERE kind = $1 AND deleted_at IS NULL AND rule_id > $2 ORDER BY rule_id LIMIT $3', [kind, ctx.query.cursor ?? '', limit + 1]);
      return { items: rows.slice(0, limit).map(ruleView), next_cursor: rows.length > limit ? rows[limit - 1]!.rule_id : null };
    },
    async [`create${N}`](ctx) {
      await validateRule(ctx, kind, ctx.body);
      const now = ctx.app.now(), id = randomId(prefix), b = body(ctx.body);
      await ctx.q('INSERT INTO sensor_rules (rule_id, kind, body, created_by, created_at, updated_at) VALUES ($1,$2,$3::jsonb,$4,$5,$5)', [id, kind, json(b), ctx.principal.id, now]);
      await ctx.audit({ action: `${noun}.created`, category: 'policy', target: id, subject: kind, reason: ctx.body.reason, after: b });
      return reply(201, ruleView({ rule_id: id, body: b, created_by: ctx.principal.id, created_at: now, updated_at: now }));
    },
    async [`update${N}`](ctx) {
      const old = await load(ctx);
      await validateRule(ctx, kind, ctx.body);
      const now = ctx.app.now(), b = body(ctx.body);
      await ctx.q('UPDATE sensor_rules SET body = $2::jsonb, updated_at = $3 WHERE rule_id = $1', [old.rule_id, json(b), now]);
      await ctx.audit({ action: `${noun}.changed`, category: 'policy', target: old.rule_id, subject: kind, reason: ctx.body.reason, before: old.body, after: b });
      return ruleView({ ...old, body: b, updated_at: now });
    },
    async [`delete${N}`](ctx) {
      const old = await load(ctx);
      await ctx.q('UPDATE sensor_rules SET deleted_at = $2 WHERE rule_id = $1', [old.rule_id, ctx.app.now()]);
      await ctx.audit({ action: `${noun}.deleted`, category: 'policy', target: old.rule_id, subject: kind, reason: ctx.query.reason, before: old.body });
      return null;
    },
  };
}

// ---------- bundle parts (signed rules, privileged mode, extension decisions) ----------
const MODE_RANK: Record<string, number> = { audit: 0, block: 1, allow_only: 2 };
/** What the signed bundle for `scope` carries from this module: the rule sections, the group's privileged mode and the managed sensor settings. */
export async function sensorBundleParts(q: Q, scope: PolicyBundle['scope'], now: number): Promise<Pick<PolicyBundle, 'sections' | 'privileged_mode'> & { settings: Record<string, unknown>; locked: string[] }> {
  const rules = await q<Row>('SELECT rule_id, kind, body FROM sensor_rules WHERE deleted_at IS NULL ORDER BY rule_id');
  const applies = (s: { groups?: string[]; tags?: string[] }) => (!s.groups?.length && !s.tags?.length) || (scope.type === 'group' && !!s.groups?.includes(scope.id)) || (scope.type === 'device_tag' && !!s.tags?.includes(scope.id));
  const live = rules.filter((r) => applies(r.body.scope ?? {}) && (r.body.expires_at == null || Number(r.body.expires_at) > now));
  const strip = (r: Row, keys: string[]): Row => ({ rule_id: r.rule_id, ...Object.fromEntries(keys.map((k) => [k, r.body[k] ?? null])) });
  const of = (k: RuleKind, keys: string[]) => live.filter((r) => r.kind === k).map((r) => strip(r, keys));
  const sections: PolicyBundle['sections'] = {};
  const app = of('app', ['match_type', 'value', 'action', 'mode', 'expires_at']);
  const dev = of('device_control', ['device_class', 'mode', 'vendor_id', 'product_id', 'serial', 'expires_at']);
  const dlp = of('dlp', ['channels', 'classifications', 'destinations', 'action', 'needs_content']);
  if (app.length) sections.app_rules = { schema_version: 1, items: app };
  if (dev.length) sections.device_control_rules = { schema_version: 1, items: dev };
  if (dlp.length) sections.dlp_rules = { schema_version: 1, items: dlp };
  const settings: Record<string, any> = {};
  const locked: string[] = [];
  if (app.length) { settings.apps = { mode: app.map((a) => String(a.mode)).sort((a, b) => (MODE_RANK[b] ?? 0) - (MODE_RANK[a] ?? 0))[0] }; locked.push('sensor.apps.mode'); }
  const ext = await q<{ extension_id: string; status: string }>(`SELECT extension_id, status FROM sensor_extension_status WHERE status IN ('blocked','allowed')`);
  if (ext.length) {
    const ids = (s: string) => ext.filter((e) => e.status === s).map((e) => e.extension_id.slice(e.extension_id.indexOf(':') + 1));
    settings.extensions = { blocked: ids('blocked'), allowed: ids('allowed') };
    settings.extension_mode = ids('blocked').length ? 'block' : 'audit';
    locked.push('sensor.extensions.blocked', 'sensor.extensions.allowed');
    if (ids('blocked').length) locked.push('sensor.extension_mode');
  }
  const pm = scope.type === 'group' ? (await q<Row>('SELECT * FROM sensor_privileged_mode WHERE group_id = $1', [scope.id]))[0] : undefined;
  return {
    sections, settings: Object.keys(settings).length ? { sensor: settings } : {}, locked,
    privileged_mode: pm ? { enabled: !!pm.enabled, capabilities: pm.capabilities, notice_version: pm.notice_version } : null,
  };
}

// ---------- extensions ----------
async function extensionViews(ctx: Ctx, only?: string) {
  const params: unknown[] = [];
  const vis = deviceVisibility(ctx.principal, params, 'd');
  const rows = await ctx.q<Row>(`SELECT i.key, i.data, d.owner_user_id, d.device_id FROM sensor_items i JOIN devices d ON d.device_id = i.device_id WHERE i.kind = 'extension' AND ${vis} LIMIT 20000`, params);
  const status = new Map((await ctx.q<Row>('SELECT extension_id, status, reason FROM sensor_extension_status')).map((r) => [r.extension_id as string, r]));
  const groups = new Map<string, Row[]>();
  for (const r of rows) if (!r.data.removed && (!only || r.key === only)) groups.set(r.key, [...(groups.get(r.key) ?? []), r]);
  return [...groups].map(([key, rs]) => {
    const best = rs.map((r) => ({ r, s: scoreExtension(extOf(key, r.data)) })).sort((a, b) => b.s.score - a.s.score)[0]!;
    const st = status.get(key);
    return {
      extension_id: key, browser: key.split(':')[0] as Extension['browser'], ext_id: key.slice(key.indexOf(':') + 1), name: String(best.r.data.name ?? key.slice(key.indexOf(':') + 1)),
      versions: [...new Set(rs.map((r) => String(r.data.version ?? '')).filter(Boolean))].sort(), permissions: [...new Set(rs.flatMap((r) => r.data.permissions ?? []))].sort(),
      risk_score: best.s.score, risk_level: best.s.level, reasons: best.s.reasons, devices: new Set(rs.map((r) => r.device_id)).size, users: new Set(rs.map((r) => r.owner_user_id).filter(Boolean)).size,
      status: (st?.status ?? 'audit') as 'audit' | 'allowed' | 'blocked', status_reason: (st?.reason as string | undefined) ?? null,
    };
  }).sort((a, b) => b.risk_score - a.risk_score || a.extension_id.localeCompare(b.extension_id));
}

// ---------- hunt and process data ----------
interface EpRow { event_id: string; device_id: string | null; ts: number; payload: Record<string, any> }
/** Endpoint events (sensor events and removable media) in a window, oldest first, from Postgres or ClickHouse. */
async function endpointEvents(ctx: Ctx, o: { from: number; to: number; device_ids?: string[]; groups?: string[]; indicator?: Indicator; cap: number; order: 'asc' | 'desc' }): Promise<{ rows: EpRow[]; truncated: boolean }> {
  const ch = ctx.app.services.clickhouse?.(ctx.principal.tenant_id) ?? null;
  const vp: unknown[] = [];
  const vis = deviceVisibility(ctx.principal, vp, 'dv');
  const visible = async () => (vis === 'true' ? null : (await ctx.q<{ device_id: string }>(`SELECT dv.device_id FROM devices dv WHERE ${vis}`, vp)).map((r) => r.device_id));
  if (ch) {
    const ids = await visible();
    let want = o.device_ids?.length ? o.device_ids : undefined;
    if (o.groups?.length) { const g = (await ctx.q<{ device_id: string }>('SELECT device_id FROM devices WHERE groups ?| $1::text[]', [o.groups])).map((r) => r.device_id); want = want ? want.filter((d) => g.includes(d)) : g; }
    if (ids) want = want ? want.filter((d) => ids.includes(d)) : ids;
    if (want && !want.length) return { rows: [], truncated: false };
    const out: EpRow[] = [];
    let cursor: string | null = null;
    for (let page = 0; page < Math.ceil(o.cap / 500) + 1 && out.length <= o.cap; page++) {
      const r: { items: AgentEvent[]; next_cursor: string | null } = await ch.queryEvents({ from: o.from, to: o.to, types: ['sensor_event', 'removable_media'], device_ids: want, search: o.indicator?.value, cursor, limit: 500, order: o.order });
      for (const e of r.items) { const payload = { ...(e.payload as Row), subtype: (e.payload as Row).subtype ?? 'removable_media' }; if (!o.indicator || matchesIndicator(o.indicator, payload)) out.push({ event_id: e.event_id, device_id: e.device_id ?? null, ts: e.timestamp, payload }); }
      cursor = r.next_cursor;
      if (!cursor) break;
    }
    return { rows: out.slice(0, o.cap), truncated: out.length > o.cap || !!cursor };
  }
  const p: unknown[] = [o.from, o.to];
  const w = [`e.event_type IN ('sensor_event','removable_media')`, 'e.ts BETWEEN $1 AND $2'];
  const add = (sql: string, v: unknown) => { p.push(v); w.push(sql.replaceAll('?', `$${p.length}`)); };
  if (o.device_ids?.length) add('e.device_id = ANY(?)', o.device_ids);
  if (o.groups?.length) { p.push(o.groups); w.push(`d.groups ?| $${p.length}::text[]`); }
  const base = p.length;
  if (vis !== 'true') { p.push(...vp); w.push(vis.replace(/dv\./g, 'd.').replace(/\$(\d+)/g, (_, n) => `$${base + Number(n)}`)); }
  if (o.indicator) {
    const v = o.indicator.value.trim().toLowerCase();
    const f = HUNT_FIELDS[o.indicator.kind].map((k) => `lower(e.doc->'payload'->>'${k}')`);
    if (o.indicator.kind === 'command') add(`(${f.map((x) => `${x} LIKE ?`).join(' OR ')})`, `%${v.replace(/[\\%_]/g, (c) => `\\${c}`)}%`);
    else if (o.indicator.kind === 'domain') { p.push(v, `%.${v.replace(/[\\%_]/g, (c) => `\\${c}`)}`); w.push(`(${f.map((x) => `${x} = $${p.length - 1} OR ${x} LIKE $${p.length}`).join(' OR ')})`); }
    else add(`(${f.map((x) => `${x} = ?`).join(' OR ')})`, v);
  }
  p.push(o.cap + 1);
  const rows = await ctx.q<Row>(`SELECT e.event_id, e.device_id, e.ts, e.doc FROM events e LEFT JOIN devices d ON d.device_id = e.device_id WHERE ${w.join(' AND ')} ORDER BY e.ts ${o.order === 'asc' ? 'ASC' : 'DESC'}, e.event_id LIMIT $${p.length}`, p);
  return { rows: rows.slice(0, o.cap).map((r) => ({ event_id: r.event_id, device_id: r.device_id, ts: Number(r.ts), payload: { ...r.doc.payload, subtype: r.doc.payload?.subtype ?? 'removable_media' } })), truncated: rows.length > o.cap };
}

const summaryOf = (p: Row) => String(p.cmdline ?? p.name ?? p.host ?? p.path ?? p.remote_ip ?? p.sha256 ?? p.file_sha256 ?? p.content_sha256 ?? p.subtype).slice(0, 300);

// ---------- handlers ----------
export function sensorHandlers(): Record<string, Handler> {
  return {
    ...ruleHandlers('app'), ...ruleHandlers('device_control'), ...ruleHandlers('dlp'),

    async reportSensorState(ctx) {
      const p = ctx.principal as Extract<Ctx['principal'], { kind: 'device' }>;
      ctx.app.rateLimit(`sensor-state:${p.device_id}`, 30);
      const b = ctx.body, now = ctx.app.now(), dev = p.device_id;
      await ctx.q(`INSERT INTO sensor_state (device_id, inventory, sensor, reported_at) VALUES ($1,$2::jsonb,$3::jsonb,$4)
        ON CONFLICT (tenant_id, device_id) DO UPDATE SET inventory = COALESCE(EXCLUDED.inventory, sensor_state.inventory), sensor = COALESCE(EXCLUDED.sensor, sensor_state.sensor), reported_at = EXCLUDED.reported_at`,
        [dev, b.inventory ? json(b.inventory) : null, b.sensor ? json(b.sensor) : null, now]);
      if (b.sensor) await ctx.q('UPDATE devices SET sensor_version = COALESCE($2, sensor_version), sensor_capabilities = $3::jsonb, updated_at = $4 WHERE device_id = $1', [dev, b.sensor.version, json(b.sensor.status === 'active' || b.sensor.status === 'degraded' ? b.sensor.active : []), now]);
      if (b.inventory?.hardware.serial_sha256) await ctx.q('UPDATE devices SET hardware_serial_sha256 = $2 WHERE device_id = $1', [dev, b.inventory.hardware.serial_sha256]);
      for (const x of b.quarantine ?? []) await upsertItem(ctx.q, dev, 'quarantine', x.quarantine_id, x.quarantined_at, { ...x, restore_pending_at: x.restored_at != null ? null : undefined });
      for (const x of b.incidents ?? []) await upsertIncident(ctx.q, dev, { pid: x.pid, ts: x.ts, signal: x.signal, files_affected: x.files_affected, cached_files: x.cached_files, process_chain: x.process_chain, status: x.status });
      for (const x of b.mail_verdicts ?? []) await upsertItem(ctx.q, dev, 'mail', x.message_id_hash, x.ts, x, false);
      for (const x of b.extensions ?? []) await upsertItem(ctx.q, dev, 'extension', `${x.browser}:${x.ext_id}`, x.seen_at, { ...x, removed: false });
      if (b.inventory) await rescanDevice(ctx.q, dev, now);
      await recomputeHealth(ctx.q, dev);
      return null;
    },

    async getDeviceSensor(ctx) {
      const d = await loadDevice(ctx, ctx.params.id!);
      const st = (await ctx.q<Row>('SELECT * FROM sensor_state WHERE device_id = $1', [d.device_id]))[0];
      const n = async (kind: string, extra = '') => Number((await ctx.q<{ n: number }>(`SELECT count(*)::int AS n FROM sensor_items WHERE device_id = $1 AND kind = $2 ${extra}`, [d.device_id, kind]))[0]!.n);
      const cfg = await ctx.store.getSettings();
      return {
        device_id: d.device_id, reported_at: st && Number(st.reported_at) > 0 ? Number(st.reported_at) : null, inventory: st?.inventory ?? null, health: st?.health ?? null, sensor: st?.sensor ?? null,
        stale: d.last_seen == null ? true : isStale(Number(d.last_seen), ctx.app.now(), cfg.sensor.devices.stale_after_days),
        vulnerable: await n('vuln', `AND data->>'confidence' = 'confirmed'`), checks_failed: await n('check', `AND data->>'status' = 'fail'`),
      };
    },

    async listDeviceChecks(ctx) {
      const d = await loadDevice(ctx, ctx.params.id!);
      const rows = await ctx.q<Row>(`SELECT key, ts, data FROM sensor_items WHERE device_id = $1 AND kind = 'check'`, [d.device_id]);
      const order = { fail: 0, unknown: 1, pass: 2 } as Record<string, number>;
      return { items: rows.map((r) => { const c = CHECKS.find((x) => x.id === r.key); return { check_id: r.key, title: c?.title ?? r.key, status: r.data.status, evidence: r.data.evidence ?? '', fix: c?.fix ?? '', checked_at: Number(r.data.checked_at ?? r.ts) }; }).sort((a, b) => order[a.status]! - order[b.status]! || a.title.localeCompare(b.title)) };
    },
    async getChecksSummary(ctx) {
      const params: unknown[] = [];
      const vis = deviceVisibility(ctx.principal, params, 'd');
      const rows = await ctx.q<Row>(`SELECT i.key, i.data->>'status' AS status, count(*)::int AS n, count(DISTINCT i.device_id)::int AS devs FROM sensor_items i JOIN devices d ON d.device_id = i.device_id WHERE i.kind = 'check' AND ${vis} GROUP BY 1, 2`, params);
      const devices = Number((await ctx.q<{ n: number }>(`SELECT count(DISTINCT i.device_id)::int AS n FROM sensor_items i JOIN devices d ON d.device_id = i.device_id WHERE i.kind = 'check' AND ${vis}`, params))[0]!.n);
      const ids = [...new Set(rows.map((r) => r.key as string))];
      return {
        devices_reporting: devices,
        checks: ids.map((id) => {
          const c = (s: string) => Number(rows.find((r) => r.key === id && r.status === s)?.n ?? 0);
          const total = c('pass') + c('fail') + c('unknown');
          return { check_id: id, title: CHECKS.find((x) => x.id === id)?.title ?? id, pass: c('pass'), fail: c('fail'), unknown: c('unknown'), percent_pass: total ? Math.round((c('pass') / total) * 1000) / 10 : null };
        }).sort((a, b) => (a.percent_pass ?? 101) - (b.percent_pass ?? 101) || a.title.localeCompare(b.title)),
      };
    },

    async getDeviceProcesses(ctx) {
      const d = await loadDevice(ctx, ctx.params.id!);
      const to = ctx.query.to ?? ctx.app.now(), from = ctx.query.from ?? to - HOUR;
      if (to < from || to - from > DAY) throw new ApiError(422, 'validation_failed', 'the window must be at most 24 hours');
      const { rows, truncated } = await endpointEvents(ctx, { from, to, device_ids: [d.device_id], cap: 20_000, order: 'asc' });
      return { roots: buildProcessTree(rows.map((r) => ({ ts: r.ts, payload: r.payload }))), truncated };
    },
    async killDeviceProcess(ctx) {
      await loadDevice(ctx, ctx.params.id!); // another tenant's device answers 404 before anything else
      const pid = Number(ctx.params.pid);
      if (!Number.isInteger(pid) || pid <= 0) throw new ApiError(422, 'validation_failed', 'pid must be a positive integer');
      return createCommand(ctx, { device_ids: [ctx.params.id!] }, { type: 'process_kill', reason: ctx.body.reason, params: { pid } });
    },

    async hunt(ctx) {
      const b = ctx.body, max = ctx.app.config.retention.events_days;
      if (b.to < b.from) throw new ApiError(422, 'validation_failed', '"to" must not be before "from"');
      if (b.to - b.from > max * DAY) throw new ApiError(422, 'query_too_large', `the time range may not exceed ${max} days`);
      if (b.indicator.kind === 'sha256' && !/^[0-9a-f]{64}$/i.test(b.indicator.value)) throw new ApiError(422, 'validation_failed', 'a sha256 indicator must be 64 hex characters');
      const { rows, truncated } = await endpointEvents(ctx, { from: b.from, to: b.to, device_ids: b.scope.device_ids, groups: b.scope.groups, indicator: b.indicator, cap: b.limit, order: 'desc' });
      const ids = [...new Set(rows.map((r) => r.device_id).filter((x): x is string => !!x))];
      const host = new Map((ids.length ? await ctx.q<Row>('SELECT device_id, hostname FROM devices WHERE device_id = ANY($1)', [ids]) : []).map((r) => [r.device_id as string, r.hostname as string]));
      await ctx.audit({ action: 'hunt.run', category: 'system', target: b.indicator.kind, subject: null, after: { kind: b.indicator.kind, value_sha256: sha256(b.indicator.value), from: b.from, to: b.to, hits: rows.length } });
      return { items: rows.map((r) => ({ event_id: r.event_id, device_id: r.device_id, hostname: r.device_id ? host.get(r.device_id) ?? null : null, ts: r.ts, subtype: String(r.payload.subtype), pid: typeof r.payload.pid === 'number' ? r.payload.pid : null, summary: summaryOf(r.payload) })), truncated, devices: ids.length };
    },

    async listQuarantine(ctx) {
      const limit = ctx.query.limit ?? 100;
      const r = await listItems(ctx, 'quarantine', {}, limit, ctx.query.cursor);
      return { items: r.items.map((x) => ({ quarantine_id: x.key, device_id: x.device_id, hostname: x.hostname, sha256: x.data.sha256, original_path: x.data.original_path, reason: x.data.reason, quarantined_at: Number(x.data.quarantined_at), restored_at: x.data.restored_at ?? null, restored_by: x.data.restored_by ?? null, restore_pending: x.data.restore_pending_at != null && x.data.restored_at == null })), next_cursor: r.next_cursor };
    },
    async restoreQuarantine(ctx) {
      const params: unknown[] = [ctx.params.id];
      const vis = deviceVisibility(ctx.principal, params, 'd');
      const row = (await ctx.q<Row>(`SELECT i.device_id, i.key, i.data FROM sensor_items i JOIN devices d ON d.device_id = i.device_id WHERE i.kind = 'quarantine' AND i.key = $1 AND ${vis}`, params))[0];
      if (!row) throw notFound('quarantine entry not found');
      if (row.data.restored_at != null) throw new ApiError(409, 'conflict', 'this file was already restored');
      const out = await createCommand(ctx, { device_ids: [row.device_id] }, { type: 'restore_files', reason: ctx.body.reason, params: { quarantine_id: row.key, path: row.data.original_path, sha256: row.data.sha256 } });
      await ctx.q(`UPDATE sensor_items SET data = data || $3::jsonb WHERE device_id = $1 AND kind = 'quarantine' AND key = $2`, [row.device_id, row.key, json({ restore_pending_at: ctx.app.now() })]);
      await ctx.audit({ action: 'quarantine.restore_requested', category: 'protection', target: row.key, subject: row.device_id, reason: ctx.body.reason, after: { sha256: row.data.sha256 } });
      return out;
    },

    async listRansomwareIncidents(ctx) {
      const limit = ctx.query.limit ?? 100;
      const r = await listItems(ctx, 'incident', {}, limit, ctx.query.cursor);
      return { items: r.items.map((x) => ({ incident_id: x.key, device_id: x.device_id, hostname: x.hostname, ts: Number(x.ts), last_ts: Number(x.data.last_ts), pid: x.data.pid, signal: x.data.signals?.[0] ?? '', signals: x.data.signals ?? [], files_affected: x.data.files_affected, cached_files: x.data.cached_files, process_chain: x.data.process_chain ?? [], status: x.data.status })), next_cursor: r.next_cursor };
    },
    async restoreDeviceFiles(ctx) {
      const d = await loadDevice(ctx, ctx.params.id!);
      const b = ctx.body, now = ctx.app.now();
      let from = b.from as number, to = b.to as number;
      if (b.scope === 'incident') {
        const inc = (await ctx.q<Row>(`SELECT ts, data FROM sensor_items WHERE device_id = $1 AND kind = 'incident' AND key = $2`, [d.device_id, b.incident_id]))[0];
        if (!inc) throw notFound('incident not found');
        from = Math.max(0, Number(inc.ts) - 60_000); to = Math.min(now, Number(inc.data.last_ts) + HOUR);
      }
      if (to - from > 7 * DAY) throw new ApiError(422, 'validation_failed', 'a restore covers at most 7 days');
      const out = await createCommand(ctx, { device_ids: [d.device_id] }, { type: 'restore_files', reason: b.reason, params: { from, to } });
      if (b.scope === 'incident') await ctx.q(`UPDATE sensor_items SET data = data || $3::jsonb WHERE device_id = $1 AND kind = 'incident' AND key = $2`, [d.device_id, b.incident_id, json({ status: 'restoring' })]);
      await ctx.audit({ action: 'ransomware.restore_requested', category: 'protection', target: d.device_id, subject: d.device_id, reason: b.reason, after: { scope: b.scope, incident_id: b.incident_id ?? null, from, to } });
      return out;
    },

    async getAppAudit(ctx) {
      const now = ctx.app.now(), since = now - 7 * DAY;
      const params: unknown[] = [since];
      const vis = deviceVisibility(ctx.principal, params, 'd');
      const rows = await ctx.q<Row>(`SELECT i.data->>'action' AS action, count(*)::int AS n FROM sensor_items i JOIN devices d ON d.device_id = i.device_id WHERE i.kind = 'appctl' AND i.ts >= $1 AND ${vis} GROUP BY 1`, params);
      const c = (a: string) => Number(rows.find((r) => r.action === a)?.n ?? 0);
      const started = await auditStart(ctx.q);
      // in audit mode an "audited" launch is one that block mode would have stopped
      return { since, allowed: c('allowed'), audited: c('audited'), would_block: c('audited'), blocked: c('blocked'), audit_started_at: started, allow_only_ready: started != null && now - started >= ALLOW_ONLY_MIN_AUDIT_MS };
    },

    async listDlpEvents(ctx) {
      const q = ctx.query, where: string[] = [], params: unknown[] = [];
      const add = (sql: string, v: unknown) => { params.push(v); where.push(sql.replaceAll('?', `$${params.length + 1}`)); };
      if (q.channel) add(`i.data->>'channel' = ?`, q.channel);
      if (q.action) add(`i.data->>'action' = ?`, q.action);
      if (q.device) add('i.device_id = ?', q.device);
      if (q.from) add('i.ts >= ?', q.from);
      const r = await listItems(ctx, 'dlp', { where, params }, q.limit ?? 100, q.cursor);
      return { items: r.items.map((x) => ({ event_id: x.key, device_id: x.device_id, hostname: x.hostname, ts: Number(x.ts), channel: x.data.channel, rule_id: x.data.rule_id, action: x.data.action, file_sha256: x.data.file_sha256 ?? null, classification: x.data.classification ?? null, destination: x.data.destination ?? null, justification_given: !!x.data.justification_given })), next_cursor: r.next_cursor };
    },

    async listVulnerabilities(ctx) {
      const q = ctx.query, where: string[] = [], params: unknown[] = [];
      const add = (sql: string, v: unknown) => { params.push(v); where.push(sql.replaceAll('?', `$${params.length + 1}`)); };
      if (q.kev) add(`(i.data->>'kev')::boolean = ?`, q.kev === 'true');
      if (q.device) add('i.device_id = ?', q.device);
      if (q.cve) add('upper(i.data->>\'cve_id\') = ?', q.cve.toUpperCase());
      const r = await listItems(ctx, 'vuln', { where, params, keyset: false, order: `(i.data->>'priority')::float DESC, i.device_id, i.key` }, q.limit ?? 100, q.cursor);
      return { items: r.items.map((x) => ({ device_id: x.device_id, hostname: x.hostname, software: x.data.software, version: x.data.version ?? null, cve_id: x.data.cve_id, cvss: x.data.cvss, epss: x.data.epss, kev: !!x.data.kev, confidence: x.data.confidence, priority: x.data.priority, badges: x.data.badges ?? [], fixed_version: x.data.fixed_version ?? null, remediation: x.data.remediation, status: x.data.status })), next_cursor: r.next_cursor };
    },
    async getFeedStatus(ctx) {
      const vf = ctx.app.config.vulnerability_feeds, st = await readFeedStatus(ctx.q);
      const on: Record<string, boolean> = { kev: vf.kev.enabled, nvd: vf.nvd.enabled, osv: vf.osv.enabled, epss: vf.epss.enabled };
      return {
        sources: (['kev', 'nvd', 'osv', 'epss'] as const).map((s) => { const x = st.find((y) => y.source === s); return { source: s, enabled: on[s]!, last_at: x?.at ?? null, advisories: x?.advisories ?? 0, errors: x?.errors ?? [] }; }),
        advisories_held: Number((await ctx.q<{ n: number }>('SELECT count(*)::int AS n FROM sensor_advisories'))[0]!.n),
      };
    },
    async importAdvisories(ctx) {
      const b = ctx.body, now = ctx.app.now();
      for (let i = 0; i < b.advisories.length; i += 200) {
        const chunk = b.advisories.slice(i, i + 200);
        const p: unknown[] = [];
        const values = chunk.map((a: Advisory) => { p.push(a.cve_id, a.name, json(a)); return `($${p.length - 2},$${p.length - 1},$${p.length}::jsonb)`; });
        await ctx.q(`INSERT INTO sensor_advisories (cve_id, name, data) VALUES ${values.join(',')} ON CONFLICT (tenant_id, cve_id, name) DO UPDATE SET data = EXCLUDED.data`, p);
      }
      const marked = b.kev_cves.length ? (await ctx.q(`UPDATE sensor_advisories SET data = jsonb_set(data, '{kev}', 'true') WHERE cve_id = ANY($1) RETURNING 1`, [b.kev_cves])).length : 0;
      const devices = await ctx.q<{ device_id: string }>('SELECT device_id FROM sensor_state WHERE inventory IS NOT NULL');
      for (const d of devices) { await rescanDevice(ctx.q, d.device_id, now); await recomputeHealth(ctx.q, d.device_id); }
      await ctx.audit({ action: 'vulnerability.advisories_imported', category: 'policy', target: 'advisories', reason: b.reason, after: { advisories: b.advisories.length, kev_marked: marked } });
      return { imported: b.advisories.length, kev_marked: marked, devices_rescanned: devices.length };
    },

    async listBrowserExtensions(ctx) {
      const all = await extensionViews(ctx);
      const limit = ctx.query.limit ?? 100, off = dec<{ o: number }>(ctx.query.cursor)?.o ?? 0;
      return { items: all.slice(off, off + limit), next_cursor: off + limit < all.length ? enc({ o: off + limit }) : null };
    },
    async setExtensionStatus(ctx) {
      const id = ctx.params.id!;
      const before = (await extensionViews(ctx, id))[0];
      if (!before) throw notFound('extension not found');
      const now = ctx.app.now();
      if (ctx.body.status === 'audit') await ctx.q('DELETE FROM sensor_extension_status WHERE extension_id = $1', [id]);
      else await ctx.q(`INSERT INTO sensor_extension_status (extension_id, status, reason, set_by, set_at) VALUES ($1,$2,$3,$4,$5)
        ON CONFLICT (tenant_id, extension_id) DO UPDATE SET status = EXCLUDED.status, reason = EXCLUDED.reason, set_by = EXCLUDED.set_by, set_at = EXCLUDED.set_at`, [id, ctx.body.status, ctx.body.reason, ctx.principal.id, now]);
      await ctx.audit({ action: 'browser_extension.status_changed', category: 'policy', target: id, subject: id, reason: ctx.body.reason, before: { status: before.status }, after: { status: ctx.body.status } });
      return (await extensionViews(ctx, id))[0]!;
    },

    async listMailVerdicts(ctx) {
      const where: string[] = [], params: unknown[] = [];
      if (ctx.query.verdict) { params.push(ctx.query.verdict); where.push(`i.data->>'verdict' = $${params.length + 1}`); }
      const r = await listItems(ctx, 'mail', { where, params }, ctx.query.limit ?? 100, ctx.query.cursor);
      return { items: r.items.map((x) => ({ message_id_hash: x.key, device_id: x.device_id, hostname: x.hostname, sender_domain: x.data.sender_domain, verdict: x.data.verdict, signals: x.data.signals ?? [], action: x.data.action, ts: Number(x.ts), target_user: x.data.target_user ?? null, banner: x.data.banner ?? null })), next_cursor: r.next_cursor };
    },
    async getMailSummary(ctx) {
      const params: unknown[] = [];
      const vis = deviceVisibility(ctx.principal, params, 'd');
      const from = `FROM sensor_items i JOIN devices d ON d.device_id = i.device_id WHERE i.kind = 'mail' AND ${vis}`;
      const counts = await ctx.q<Row>(`SELECT i.data->>'verdict' AS v, count(*)::int AS n ${from} GROUP BY 1`, params);
      const c = (v: string) => Number(counts.find((r) => r.v === v)?.n ?? 0);
      const top = (col: string, key: string) => ctx.q<Row>(`SELECT i.data->>'${col}' AS k, count(*)::int AS n ${from} AND i.data->>'verdict' <> 'clean' AND i.data->>'${col}' IS NOT NULL GROUP BY 1 ORDER BY n DESC, k LIMIT 10`, params).then((r) => r.map((x) => ({ [key]: x.k, count: Number(x.n) })));
      return { counts: { clean: c('clean'), suspicious: c('suspicious'), phishing: c('phishing') }, top_targets: await top('target_user', 'user'), top_domains: await top('sender_domain', 'domain') };
    },

    async listPrivilegedMode(ctx) {
      const params: unknown[] = [];
      const vis = deviceVisibility(ctx.principal, params, 'd');
      const rows = await ctx.q<Row>(`SELECT g AS group_id, count(*)::int AS devices,
          count(*) FILTER (WHERE s.sensor->>'status' = 'active')::int AS active, count(*) FILTER (WHERE s.sensor->>'status' = 'degraded')::int AS degraded
        FROM devices d CROSS JOIN LATERAL jsonb_array_elements_text(d.groups) g LEFT JOIN sensor_state s ON s.device_id = d.device_id AND s.tenant_id = d.tenant_id
        WHERE ${vis} AND d.status NOT IN ('revoked','retired') GROUP BY g`, params);
      const set = new Map((await ctx.q<Row>('SELECT * FROM sensor_privileged_mode')).map((r) => [r.group_id as string, r]));
      const ids = [...new Set([...rows.map((r) => r.group_id as string), ...set.keys()])].sort();
      return { items: ids.map((g) => pmView(g, set.get(g), rows.find((r) => r.group_id === g), false)) };
    },
    async setPrivilegedMode(ctx) {
      const p = ctx.principal as Extract<Ctx['principal'], { kind: 'user' }>;
      const b = ctx.body, group = ctx.params.id!;
      const devices = Number((await ctx.q<{ n: number }>(`SELECT count(*)::int AS n FROM devices WHERE jsonb_exists(groups, $1) AND status NOT IN ('revoked','retired')`, [group]))[0]!.n);
      const old = (await ctx.q<Row>('SELECT * FROM sensor_privileged_mode WHERE group_id = $1', [group]))[0];
      if (!devices && !old) throw notFound('no devices in this group');
      const role = p.roles.includes('owner') ? 'owner' : p.roles.includes('admin') ? 'admin' : null;
      const plan = planPrivilegedMode({ actor: { id: p.user_id, role, type: 'user' }, step_up: true, reason: b.reason, group_id: group, enabled: b.enabled, capabilities: b.capabilities, notice_version: b.notice_version, notice_covers_content_inspection: b.notice_covers_content_inspection, device_count: devices });
      if (!plan.ok) throw new ApiError(/only an owner/.test(plan.reason) ? 403 : 422, /only an owner/.test(plan.reason) ? 'forbidden' : 'validation_failed', plan.reason);
      if (plan.section.capabilities.includes('dlp_content_inspection') && (await ctx.store.getSettings()).sensor.dlp.content_inspection !== 'on') {
        throw new ApiError(422, 'validation_failed', 'DLP content inspection reads file content; turn on sensor.dlp.content_inspection with a notice that says so first');
      }
      const now = ctx.app.now();
      await ctx.q(`INSERT INTO sensor_privileged_mode (group_id, enabled, capabilities, notice_version, updated_by, updated_at) VALUES ($1,$2,$3::jsonb,$4,$5,$6)
        ON CONFLICT (tenant_id, group_id) DO UPDATE SET enabled = EXCLUDED.enabled, capabilities = EXCLUDED.capabilities, notice_version = EXCLUDED.notice_version, updated_by = EXCLUDED.updated_by, updated_at = EXCLUDED.updated_at`,
        [group, plan.section.enabled, json(plan.section.capabilities), plan.section.notice_version, p.user_id, now]);
      await ctx.audit({ ...plan.audit, before: old ? { enabled: old.enabled, capabilities: old.capabilities, notice_version: old.notice_version } : null });
      return pmView(group, { group_id: group, enabled: plan.section.enabled, capabilities: plan.section.capabilities, notice_version: plan.section.notice_version, updated_by: p.user_id, updated_at: now }, { devices }, true);
    },
  };
}

function pmView(group: string, r: Row | undefined, c: Row | undefined, bundleRequired: boolean) {
  const caps = (r?.capabilities ?? []) as (typeof PRIVILEGED_CAPABILITIES)[number][];
  return {
    group_id: group, enabled: !!r?.enabled, capabilities: caps, notice_version: String(r?.notice_version ?? ''), devices: Number(c?.devices ?? 0), active_devices: Number(c?.active ?? 0), degraded_devices: Number(c?.degraded ?? 0),
    updated_by: (r?.updated_by as string | undefined) ?? null, updated_at: r?.updated_at == null ? null : Number(r.updated_at),
    impact: r?.enabled ? caps.map((x) => `${CAPABILITY_IMPACT[x].label}: ${CAPABILITY_IMPACT[x].impact}`) : [], bundle_required: bundleRequired,
  };
}
