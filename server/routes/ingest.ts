// Event ingest, event list and the structured query API with a cost guard (items 17, 21).
import { ApiError, notFound, deviceVisibility, type Ctx, type Handler } from '../app.ts';
import { decodeCursor, encodeCursor, filterSql, pgEventStore } from '../storage/pg-event-store.ts';
import { touchDevice } from './devices.ts';
import { globRe, tokenExchange } from '../../src/integrations/ci.ts';
import { jwks } from './identity.ts';
import { SEVERITIES } from '../../src/core/schema.ts';
import { projectSensorEvents } from './sensor.ts';
import { groupAlerts } from './incidents.ts';
import { MAX_ID_PARAM, type ChFilter, type ClickHouseEvents } from '../storage/clickhouse-event-store.ts';

/** The tenant's ClickHouse event store when `storage.events: clickhouse`, else null (Postgres). */
const chOf = (ctx: Ctx): ClickHouseEvents | null => ctx.app.services.clickhouse?.(ctx.principal.tenant_id) ?? null;

/** Devices the principal may see, as ids, for ClickHouse (which cannot join Postgres): null when unrestricted. */
async function visibleDevices(ctx: Ctx): Promise<string[] | null> {
  const vp: unknown[] = [];
  const vis = deviceVisibility(ctx.principal, vp, 'dv');
  if (vis === 'true') return null;
  const ids = (await ctx.q<{ device_id: string }>(`SELECT dv.device_id FROM devices dv WHERE ${vis}`, vp)).map((r) => r.device_id);
  if (ids.length > MAX_ID_PARAM) throw new ApiError(422, 'query_too_large', `your device scope covers more than ${MAX_ID_PARAM} devices; ask an administrator for a narrower scope or use a device filter`);
  return ids;
}
/** ChFilter from the structured filters; a scoped principal is limited to the devices it may see. */
async function chFilter(ctx: Ctx, f: Record<string, any>, from: number, to: number): Promise<ChFilter> {
  const out: ChFilter = { from, to, min_severity: f.min_severity, search: f.search, agent_types: f.agent_types?.length ? f.agent_types : undefined, user_ids: f.user_ids?.length ? f.user_ids : undefined,
    session_ids: f.session_ids?.length ? f.session_ids : undefined, types: f.event_types?.length ? f.event_types : undefined, decision: f.decision, attack: f.attack?.length ? f.attack : undefined,
    device_ids: f.device_ids?.length ? f.device_ids : undefined };
  const vis = await visibleDevices(ctx);
  if (vis) out.device_ids = out.device_ids ? out.device_ids.filter((d: string) => vis.includes(d)) : vis;
  return out;
}

const DAY = 86_400_000;
const SKEW = 5 * 60_000;

/** WHERE for the structured filters (all values bound), plus the principal's device visibility. */
function where(ctx: Ctx, f: Record<string, any>, from: number, to: number, p: unknown[]): string[] {
  const w = filterSql({ from, to, min_severity: f.min_severity, search: f.search }, p);
  const add = (sql: string, v: unknown) => { p.push(v); w.push(sql.replaceAll('?', `$${p.length}`)); };
  if (f.agent_types?.length) add('agent_type = ANY(?)', f.agent_types);
  if (f.device_ids?.length) add('device_id = ANY(?)', f.device_ids);
  if (f.user_ids?.length) add('user_id = ANY(?)', f.user_ids);
  if (f.session_ids?.length) add('session_id = ANY(?)', f.session_ids);
  if (f.event_types?.length) add('event_type = ANY(?)', f.event_types);
  if (f.decision) add(`doc->>'decision' = ?`, f.decision);
  if (f.attack?.length) add(`(doc->'attack') ?| ?`, f.attack);
  const vp: unknown[] = [];
  const vis = deviceVisibility(ctx.principal, vp, 'dv');
  if (vis !== 'true') {
    const base = p.length;
    p.push(...vp);
    w.push(`device_id IN (SELECT dv.device_id FROM devices dv WHERE ${vis.replace(/\$(\d+)/g, (_, n) => `$${base + Number(n)}`)})`);
  }
  return w;
}

async function page(ctx: Ctx, w: string[], p: unknown[], cursor: string | undefined, limit: number) {
  const cur = (() => { try { return decodeCursor(cursor); } catch { throw new ApiError(400, 'bad_request', 'invalid cursor'); } })();
  if (cur) { p.push(cur[0], cur[1]); w.push(`(ts, event_id) < ($${p.length - 1}, $${p.length})`); }
  p.push(limit + 1);
  const rows = await ctx.q<{ doc: any }>(`SELECT doc FROM events ${w.length ? `WHERE ${w.join(' AND ')}` : ''} ORDER BY ts DESC, event_id DESC LIMIT $${p.length}`, p);
  const items = rows.slice(0, limit).map((r) => r.doc);
  const last = items.at(-1);
  return { items, next_cursor: rows.length > limit && last ? encodeCursor(last.timestamp, last.event_id) : null };
}

async function chPage(_ctx: Ctx, ch: ClickHouseEvents, f: ChFilter, cursor: string | undefined, limit: number) {
  try { return await ch.queryEvents({ ...f, cursor, limit }); }
  catch (e) { if ((e as { code?: string }).code === 'bad_request') throw new ApiError(400, 'bad_request', 'invalid cursor'); throw e; }
}

/** Newest events of some sessions, limited to what the principal may see (incident timelines). */
export async function relatedEvents(ctx: Ctx, f: { session_ids: string[]; device_ids: string[] }, from: number, to: number, limit: number): Promise<any[]> {
  const ch = chOf(ctx);
  if (ch) return (await chPage(ctx, ch, await chFilter(ctx, f, from, to), undefined, Math.min(limit, 500))).items;
  const p: unknown[] = [];
  return (await page(ctx, where(ctx, f, from, to, p), p, undefined, limit)).items;
}

/** Event counts by severity between `from` and `to` for what the principal may see (aggregate only; the dashboard summary uses it). */
export async function severityCounts(ctx: Ctx, from: number, to: number): Promise<Record<string, number>> {
  const out: Record<string, number> = {};
  const ch = chOf(ctx);
  if (ch) { for (const b of await ch.groupCount(await chFilter(ctx, {}, from, to), ['severity'])) out[String(b.key.severity)] = (out[String(b.key.severity)] ?? 0) + b.count; return out; }
  const p: unknown[] = [];
  const w = where(ctx, {}, from, to, p);
  for (const r of await ctx.q<{ s: number; n: number }>(`SELECT sev AS s, count(*)::int AS n FROM events ${w.length ? `WHERE ${w.join(' AND ')}` : ''} GROUP BY sev`, p)) out[SEVERITIES[r.s]!] = r.n;
  return out;
}

export const ingest: Record<string, Handler> = {
  async ciTokenExchange(ctx) {
    ctx.app.rateLimit(`ci:${ctx.req.remote}`, ctx.app.config.limits.enrol_per_minute);
    const cfg = ctx.app.config.ci;
    const audience = new URL(ctx.app.config.public_url).origin;
    const repos = cfg.repos.filter((r) => r.provider === ctx.body.provider);
    const r = await tokenExchange({ provider: ctx.body.provider, token: ctx.body.id_token }, {
      secret: ctx.app.services.ciSecret, audience, gitlab_issuers: cfg.gitlab_issuers, kubernetes_issuers: cfg.kubernetes_issuers,
      allowed_repos: repos.map((x) => x.match), jwks, now: () => ctx.app.now(), ttl_s: 900,
      tenant_of: async (repo) => {
        const named = repos.find((x) => globRe(x.match).test(repo))?.tenant_id;
        if (named) return (await ctx.q<{ ok: boolean }>('SELECT ct_tenant_exists($1) AS ok', [named]))[0]?.ok ? named : null;
        const all = await ctx.q<{ ct_active_tenants: string }>('SELECT ct_active_tenants()');
        return all.length === 1 ? all[0]!.ct_active_tenants : null;
      },
    });
    if ('error' in r) throw new ApiError(r.status, r.status === 403 ? 'forbidden' : r.status === 401 ? 'unauthenticated' : 'bad_request', r.error);
    const w = r.workload;
    const target = `${w.provider}:${w.repo}`;
    await ctx.tx(w.tenant_id!, async (_q, store) => { await store.appendAudit({ actor: { type: 'system', id: `ci:${target}`, role: null, via: 'oidc' }, action: 'ci.credential_issued', category: 'identity', target, subject: w.run_id, tenant_id: w.tenant_id!, request_id: ctx.request_id, after: { sub: w.sub, run_id: w.run_id, expires_in: r.expires_in } }); });
    return { access_token: r.ingest_token, token_type: 'Bearer' as const, expires_in: r.expires_in, workload_id: `${target}:${w.run_id ?? '0'}`.replace(/[^A-Za-z0-9._:-]/g, ':').slice(0, 128) };
  },

  async ingestEvents(ctx) {
    const p = ctx.principal;
    if (p.kind !== 'device' && p.kind !== 'api_key') throw new ApiError(403, 'forbidden', 'not allowed');
    ctx.app.rateLimit(`ingest:${p.id}`, ctx.app.config.limits.ingest_batches_per_minute);
    const b = ctx.body as { device_seq: number; events: any[] };
    const now = ctx.app.now();
    const oldest = now - ctx.app.config.retention.events_days * DAY;
    const tenant = (await ctx.q<{ quotas: Record<string, number> }>('SELECT quotas FROM tenants'))[0];
    const quota = tenant?.quotas?.events_per_day;
    const dayKey = `ingest:${new Date(now).toISOString().slice(0, 10)}`;
    let usedToday = quota != null ? Number(await ctx.store.kvGet(dayKey) ?? 0) : 0;
    const rejected: { index: number; code: 'too_old' | 'too_new' | 'quota_exceeded' }[] = [];
    const ok: any[] = [];
    b.events.forEach((e, index) => {
      if (e.timestamp < oldest) rejected.push({ index, code: 'too_old' });
      else if (e.timestamp > now + SKEW) rejected.push({ index, code: 'too_new' });
      else if (quota != null && usedToday >= quota) rejected.push({ index, code: 'quota_exceeded' });
      else {
        // identity fields come from the credential, never from the payload (contract: tenant_id and device_id overwritten)
        ok.push({ ...e, tenant_id: p.tenant_id, device_id: p.kind === 'device' ? p.device_id : null, ...(p.kind === 'api_key' && p.workload ? { user_id: p.workload } : {}) });
        usedToday++;
      }
    });
    const ch = chOf(ctx);
    const inserted = ch ? await ch.appendCounted(ok) : await pgEventStore(ctx.q).appendCounted(ok);
    if (quota != null) {
      await ctx.store.kvSet(dayKey, String(usedToday));
      if (rejected.some((r) => r.code === 'quota_exceeded') && (await ctx.store.kvGet(`${dayKey}:alerted`)) == null) {
        await ctx.store.kvSet(`${dayKey}:alerted`, '1');
        await ctx.audit({ action: 'ingest.quota_exceeded', category: 'system', target: p.tenant_id, subject: p.id, after: { events_per_day: quota } });
      }
    }
    let ack = b.device_seq;
    if (p.kind === 'device') {
      const cur = (await ctx.q<{ last_seq: number }>('SELECT last_seq FROM device_ingest WHERE device_id = $1', [p.device_id]))[0];
      const last = cur ? Number(cur.last_seq) : null;
      ack = Math.max(b.device_seq, last ?? 0);
      // a gap means a batch is missing (device lost before shipping, or a bug): flag it, keep going
      const gap = last != null && b.device_seq > last + 1;
      await ctx.q(`INSERT INTO device_ingest (device_id, last_seq, gaps) VALUES ($1,$2,$3) ON CONFLICT (tenant_id, device_id) DO UPDATE SET last_seq = GREATEST(device_ingest.last_seq, EXCLUDED.last_seq), gaps = device_ingest.gaps + $3`, [p.device_id, b.device_seq, gap ? 1 : 0]);
      if (gap) await ctx.audit({ action: 'ingest.sequence_gap', category: 'system', target: p.device_id, subject: p.device_id, after: { last, got: b.device_seq } });
      await touchDevice(ctx.q, p.device_id, now);
    }
    // item 62 to 75: sensor events also become findings (DLP, checks, incidents, extensions, application control); the device id comes from the certificate
    if (p.kind === 'device') await projectSensorEvents(ctx.q, p.device_id, ok, oldest);
    const incidents = await groupAlerts(ctx.q, ok, ctx.app.config.incidents.window_min * 60_000);
    ctx.app.metrics.ingested += inserted;
    // live feed (WSC-28): after commit; a redelivered event is published again and the console de-duplicates by event_id
    ctx.afterCommit(() => { for (const e of ok) { ctx.app.services.publish?.(p.tenant_id, 'events', e); if (SEVERITIES.indexOf(e.severity) >= SEVERITIES.indexOf('MEDIUM')) ctx.app.services.publish?.(p.tenant_id, 'alerts', e); } for (const id of incidents) ctx.app.services.publish?.(p.tenant_id, 'incidents', { incident_id: id, device_id: p.kind === 'device' ? p.device_id : null }); });
    return { accepted: inserted, duplicates: ok.length - inserted, rejected, acknowledged_seq: ack };
  },

  async listEvents(ctx) {
    const q = ctx.query;
    const now = ctx.app.now();
    const p: unknown[] = [];
    const f = { agent_types: q.agent ? [q.agent] : [], device_ids: q.device ? [q.device] : [], user_ids: q.user ? [q.user] : [], event_types: q.type ? [q.type] : [], min_severity: q.min_severity };
    const ch = chOf(ctx);
    if (ch) return chPage(ctx, ch, await chFilter(ctx, f, q.from ?? 0, q.to ?? now + SKEW), q.cursor, q.limit ?? 100);
    const w = where(ctx, f, q.from ?? 0, q.to ?? now + SKEW, p);
    return page(ctx, w, p, q.cursor, q.limit ?? 100);
  },
  async getEvent(ctx) {
    const ch = chOf(ctx);
    if (ch) {
      const ev = await ch.getEvent(ctx.params.id!, await visibleDevices(ctx));
      if (!ev) throw notFound('event not found');
      return ev;
    }
    const p: unknown[] = [];
    const w = where(ctx, {}, 0, Number.MAX_SAFE_INTEGER, p);
    p.push(ctx.params.id);
    const r = (await ctx.q<{ doc: any }>(`SELECT doc FROM events WHERE ${[...w, `event_id = $${p.length}`].join(' AND ')}`, p))[0];
    if (!r) throw notFound('event not found');
    return r.doc;
  },

  async query(ctx) {
    const b = ctx.body;
    if (b.to < b.from) throw new ApiError(422, 'validation_failed', '"to" must not be before "from"');
    const maxDays = ctx.app.config.retention.events_days;
    if (b.to - b.from > maxDays * DAY) throw new ApiError(422, 'query_too_large', `the time range may not exceed ${maxDays} days`);
    const ch = chOf(ctx);
    if (ch) {
      const f = await chFilter(ctx, b.filters, b.from, b.to);
      const max = ctx.app.config.limits.query_max_rows;
      const scanned = await ch.countEvents(f, max);
      if (scanned > max && !b.confirm_large) throw new ApiError(422, 'query_too_large', `this query scans more than ${max} rows; narrow it or confirm`);
      if (b.group_by?.length) return { items: [], buckets: await ch.groupCount(f, b.group_by), next_cursor: null, scanned_rows: scanned };
      return { ...(await chPage(ctx, ch, f, b.cursor, b.limit ?? 100)), scanned_rows: scanned };
    }
    const p: unknown[] = [];
    const w = where(ctx, b.filters, b.from, b.to, p);
    const cond = w.length ? `WHERE ${w.join(' AND ')}` : '';
    // cost guard: count at most max+1 rows; analysts confirm to run bigger scans
    const max = ctx.app.config.limits.query_max_rows;
    const scanned = Number((await ctx.q<{ n: number }>(`SELECT count(*)::int AS n FROM (SELECT 1 FROM events ${cond} LIMIT ${max + 1}) s`, p))[0]!.n);
    if (scanned > max && !b.confirm_large) throw new ApiError(422, 'query_too_large', `this query scans more than ${max} rows; narrow it or confirm`);
    if (b.group_by?.length) {
      const expr: Record<string, string> = {
        agent_type: 'agent_type', device_id: 'device_id', user_id: 'user_id', event_type: 'event_type',
        severity: `(ARRAY['INFO','LOW','MEDIUM','HIGH','CRITICAL'])[sev + 1]`, hour: `(ts / 3600000) * 3600000`, day: `(ts / 86400000) * 86400000`,
      };
      const cols = b.group_by.map((g: string) => expr[g]!);
      const rows = await ctx.q(`SELECT ${cols.map((c: string, i: number) => `${c} AS k${i}`).join(', ')}, count(*)::int AS n FROM events ${cond} GROUP BY ${cols.map((_: string, i: number) => `k${i}`).join(', ')} ORDER BY n DESC LIMIT 1000`, p);
      return { items: [], buckets: rows.map((r) => ({ key: Object.fromEntries(b.group_by.map((g: string, i: number) => [g, r[`k${i}`] ?? ''])) as Record<string, string | number>, count: r.n })), next_cursor: null, scanned_rows: scanned };
    }
    const out = await page(ctx, w, p, b.cursor, b.limit ?? 100);
    return { ...out, scanned_rows: scanned };
  },
};
