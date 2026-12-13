// Fleet incidents (item 57): alerts (events at MEDIUM and above) grouped by session, by person and time window, and by
// shared indicators; status with a note, owner, ticket link, notes, response actions, merge and split, report.
// The SLA rule and the Markdown report are the desktop's (src/renderer/ui/incident.ts).
import { SEVERITIES, type AgentEvent, type Severity } from '../../src/core/schema.ts';
import { hostOf } from '../../src/detection/browser.ts';
import { incidentMarkdown, slaStatus, type IncidentStatus } from '../../src/renderer/ui/incident.ts';
import { ApiError, deviceVisibility, notFound, reply, type Ctx, type Handler } from '../app.ts';
import { randomId } from '../crypto.ts';
import type { Q } from '../db.ts';
import { createCommand } from './commands.ts';
import { relatedEvents } from './ingest.ts';

type Row = Record<string, any>;
const rank = (s: string) => SEVERITIES.indexOf(s as Severity);
const str = (v: unknown) => (typeof v === 'string' && v ? v : null);
const CLOSED = ['resolved', 'false_positive'];
const TIMELINE_MAX = 1000, LEAD_MS = 15 * 60_000;
const WORST = `array_position(ARRAY['CRITICAL','HIGH','MEDIUM'], severity), ts`;

const titleOf = (e: AgentEvent) => (str(e.payload.rule_name) ?? str(e.payload.summary) ?? `${e.decision === 'deny' ? 'Blocked' : e.event_type.replace(/_/g, ' ')}: ${str(e.payload.command) ?? str(e.payload.target) ?? str(e.payload.path) ?? str(e.payload.host) ?? e.agent_type}`).slice(0, 300);
const whyOf = (e: AgentEvent) => (str(e.payload.reason) ?? str(e.payload.explanation) ?? `${e.severity} event from ${e.agent_type}`).slice(0, 1000);
/** Values that tie alerts on different devices together. Only HIGH and CRITICAL alerts are joined this way: a host two MEDIUM alerts have in common means little. */
const indicatorsOf = (e: AgentEvent) => {
  if (rank(e.severity) < rank('HIGH')) return [];
  const named = ['destination', 'domain', 'sha256', 'package', 'canary_id'].flatMap((k) => {
    const v = str(e.payload[k]) ?? str((e.payload.details as Row | undefined)?.[k]);
    return v ? [`${k}:${v}`] : [];
  });
  // an upload alert is a command: the host it talked to is only in the text
  const hosts = [...(str(e.payload.command) ?? '').matchAll(/https?:\/\/[^\s"'`<>|;)]+/gi)].map((m) => hostOf(m[0])).filter((h) => h && !/^(localhost|127\.)/.test(h));
  return [...new Set([...named, ...hosts.map((h) => `destination:${h}`)])].map((x) => x.slice(0, 300));
};
const keyOf = (e: AgentEvent) => (e.session_id ? `s:${e.device_id ?? ''}:${e.session_id}` : `u:${e.user_id ?? e.device_id ?? ''}:${e.agent_type}`);

/** Called with every accepted batch; returns the incidents it touched. A batch that arrives twice changes nothing (one row per event id). */
export async function groupAlerts(q: Q, events: AgentEvent[], windowMs: number): Promise<string[]> {
  const alerts = events.filter((e) => rank(e.severity) >= rank('MEDIUM')).sort((a, b) => a.timestamp - b.timestamp);
  if (!alerts.length) return [];
  const known = new Set((await q<{ event_id: string }>('SELECT event_id FROM incident_alerts WHERE event_id = ANY($1)', [alerts.map((e) => e.event_id)])).map((r) => r.event_id));
  const groups = new Map<string, AgentEvent[]>();
  for (const e of alerts) {
    if (known.has(e.event_id)) continue;
    known.add(e.event_id);
    const k = keyOf(e), g = groups.get(k);
    if (g) g.push(e); else groups.set(k, [e]);
  }
  const touched = new Set<string>();
  for (const [key, all] of groups) {
    // a quiet period longer than the window starts another incident
    const runs: AgentEvent[][] = [];
    for (const e of all) { const run = runs.at(-1); if (run && e.timestamp - run.at(-1)!.timestamp <= windowMs) run.push(e); else runs.push([e]); }
    for (const run of runs) {
      const from = run[0]!.timestamp, to = run.at(-1)!.timestamp, ind = [...new Set(run.flatMap(indicatorsOf))].slice(0, 50);
      const open = (await q(`SELECT incident_id FROM incidents WHERE status <> ALL($1) AND merged_into IS NULL AND last_ts >= $2 AND first_ts <= $3 AND (group_key = $4 OR indicators ?| $5::text[])
        ORDER BY (group_key = $4) DESC, last_ts DESC LIMIT 1`, [CLOSED, from - windowMs, to + windowMs, key, ind]))[0];
      const id: string = open?.incident_id ?? randomId('inc_');
      if (!open) {
        const top = run.reduce((m, e) => (rank(e.severity) > rank(m.severity) ? e : m));
        await q(`INSERT INTO incidents (incident_id, group_key, title, severity, status, first_ts, last_ts, indicators) VALUES ($1,$2,$3,$4,'new',$5,$6,$7)`, [id, key, titleOf(top), top.severity, from, to, JSON.stringify(ind)]);
      } else if (ind.length) await q(`UPDATE incidents SET indicators = (SELECT jsonb_agg(DISTINCT x) FROM jsonb_array_elements(indicators || $2::jsonb) x) WHERE incident_id = $1`, [id, JSON.stringify(ind)]);
      await q(`INSERT INTO incident_alerts (event_id, incident_id, device_id, ts, severity, title, doc) SELECT e->'doc'->>'event_id', $1, e->'doc'->>'device_id', (e->'doc'->>'timestamp')::bigint, e->'doc'->>'severity', e->>'title', e->'doc'
        FROM jsonb_array_elements($2::jsonb) e ON CONFLICT DO NOTHING`, [id, JSON.stringify(run.map((doc) => ({ title: titleOf(doc), doc })))]);
      await refresh(q, id);
      touched.add(id);
    }
  }
  return [...touched];
}

/** Severity, title, count and times follow the alerts in the incident: its worst alert names it. */
const refresh = (q: Q, id: string) => q(`UPDATE incidents i SET first_ts = a.first_ts, last_ts = a.last_ts, alert_count = a.n, severity = a.severity, title = a.title
  FROM (SELECT min(ts) AS first_ts, max(ts) AS last_ts, count(*)::int AS n, (array_agg(severity ORDER BY ${WORST}))[1] AS severity, (array_agg(title ORDER BY ${WORST}))[1] AS title FROM incident_alerts WHERE incident_id = $1) a
  WHERE i.incident_id = $1 AND a.n > 0`, [id]);

const log = (q: Q, id: string, kind: 'note' | 'action' | 'status', by: string, text: string, now: number, data: Row = {}) =>
  q('INSERT INTO incident_log (entry_id, incident_id, kind, at, by_user, text, data) VALUES ($1,$2,$3,$4,$5,$6,$7)', [randomId('il_'), id, kind, now, by, text, data]);
const who = (ctx: Ctx) => (ctx.principal.kind === 'user' ? ctx.principal.user_id : ctx.principal.id);

/** SQL condition: `col` is a device the principal may see. */
function deviceCond(ctx: Ctx, col: string, params: unknown[]): string {
  const vp: unknown[] = [];
  const vis = deviceVisibility(ctx.principal, vp, 'dv');
  if (vis === 'true') return 'true';
  const base = params.length;
  params.push(...vp);
  return `${col} IN (SELECT dv.device_id FROM devices dv WHERE ${vis.replace(/\$(\d+)/g, (_, n) => `$${base + Number(n)}`)})`;
}
/** An incident is visible when one of its alerts is on a device the principal may see. */
function visible(ctx: Ctx, params: unknown[]): string {
  const c = deviceCond(ctx, 'va.device_id', params);
  return c === 'true' ? c : `EXISTS (SELECT 1 FROM incident_alerts va WHERE va.incident_id = i.incident_id AND ${c})`;
}

function view(ctx: Ctx, r: Row) {
  const acked = r.acked_at == null ? null : Number(r.acked_at);
  return {
    incident_id: r.incident_id, title: r.title, severity: r.severity, status: r.status as IncidentStatus, owner: r.owner, ticket_url: r.ticket_url, first_ts: Number(r.first_ts), last_ts: Number(r.last_ts),
    alert_count: Number(r.alert_count), acked_at: acked, resolution: r.resolution, merged_into: r.merged_into,
    sla: slaStatus(r.severity, Number(r.first_ts), acked, ctx.app.now(), ctx.app.config.incidents.sla_minutes),
  };
}

async function load(ctx: Ctx, id = ctx.params.id!, lock = false): Promise<Row> {
  const p: unknown[] = [id];
  const r = (await ctx.q(`SELECT i.* FROM incidents i WHERE i.incident_id = $1 AND ${visible(ctx, p)}${lock ? ' FOR UPDATE' : ''}`, p))[0];
  if (!r) throw notFound('incident not found');
  return r;
}
/** For changes: locks the incident and refuses one that was merged away. */
async function loadOpen(ctx: Ctx, id?: string): Promise<Row> {
  const r = await load(ctx, id, true);
  if (r.merged_into) throw new ApiError(409, 'conflict', `this incident was merged into ${r.merged_into}`);
  return r;
}
async function publish(ctx: Ctx, id: string) {
  const devs = await ctx.q<{ device_id: string | null }>('SELECT DISTINCT device_id FROM incident_alerts WHERE incident_id = $1 LIMIT 50', [id]);
  ctx.afterCommit(() => { for (const d of devs) ctx.app.services.publish?.(ctx.principal.tenant_id, 'incidents', { incident_id: id, device_id: d.device_id }); });
}

async function detail(ctx: Ctx, r: Row) {
  const p: unknown[] = [r.incident_id];
  const alerts = (await ctx.q<{ doc: AgentEvent }>(`SELECT doc FROM incident_alerts WHERE incident_id = $1 AND ${deviceCond(ctx, 'device_id', p)} ORDER BY ts, event_id LIMIT ${TIMELINE_MAX}`, p)).map((x) => x.doc);
  const uniq = (f: (e: AgentEvent) => string | null) => [...new Set(alerts.map(f).filter((x): x is string => !!x))];
  const sessions = uniq((e) => e.session_id), devices = uniq((e) => e.device_id), users = uniq((e) => e.user_id);
  const pinned = new Set(alerts.map((e) => e.event_id));
  // what the same sessions did around the alerts
  const around = sessions.length ? (await relatedEvents(ctx, { session_ids: sessions.slice(0, 100), device_ids: devices.slice(0, 500) }, Number(r.first_ts) - LEAD_MS, Number(r.last_ts) + LEAD_MS, TIMELINE_MAX)).filter((e) => !pinned.has(e.event_id)) : [];
  const timeline = [...alerts, ...around.slice(0, TIMELINE_MAX - alerts.length)].sort((a, b) => a.timestamp - b.timestamp);
  const entries = await ctx.q('SELECT * FROM incident_log WHERE incident_id = $1 ORDER BY n LIMIT 1000', [r.incident_id]);
  const top = alerts.reduce<AgentEvent | null>((m, e) => (!m || rank(e.severity) > rank(m.severity) ? e : m), null);
  const values = (...keys: string[]) => [...new Set(timeline.flatMap((e) => keys.flatMap((k) => str(e.payload[k]) ?? [])))].slice(0, 100);
  return {
    ...view(ctx, r),
    summary: {
      what: `${alerts.length} alert${alerts.length === 1 ? '' : 's'} on ${devices.length || 1} device${devices.length > 1 ? 's' : ''}: ${r.title}`,
      why: top ? whyOf(top) : 'The alerts behind this incident are no longer available to you.',
      next: rank(r.severity) >= rank('HIGH') ? 'Stop the session, check in the timeline what it reached, then isolate the device if data may have left it.' : 'Review the timeline. Close the incident with a note if the activity was expected.',
    },
    timeline, pinned: [...pinned], truncated: Number(r.alert_count) > TIMELINE_MAX || alerts.length + around.length >= TIMELINE_MAX,
    entities: { users, devices, sessions, destinations: values('host', 'destination', 'domain'), repos: values('repo'), secrets: values('secret_ref', 'ref') },
    log: entries.map((x) => ({ entry_id: x.entry_id, kind: x.kind, at: Number(x.at), by: x.by_user, text: x.text, data: x.data })),
  };
}

export const incidentHandlers: Record<string, Handler> = {
  async listIncidents(ctx) {
    const q = ctx.query, p: unknown[] = [], w = ['i.merged_into IS NULL', visible(ctx, p)];
    const add = (sql: string, v: unknown) => { p.push(v); w.push(sql.replace('?', `$${p.length}`)); };
    if (q.status) add('i.status = ?', q.status);
    if (q.severity) add('i.severity = ?', q.severity);
    if (q.owner) add('i.owner = ?', q.owner);
    if (q.device) add('EXISTS (SELECT 1 FROM incident_alerts fa WHERE fa.incident_id = i.incident_id AND fa.device_id = ?)', q.device);
    if (q.cursor) {
      const [t, id] = Buffer.from(q.cursor, 'base64url').toString().split('|');
      if (!id || !Number.isSafeInteger(Number(t))) throw new ApiError(400, 'bad_request', 'invalid cursor');
      p.push(Number(t), id);
      w.push(`(i.last_ts, i.incident_id) < ($${p.length - 1}, $${p.length})`);
    }
    const limit = q.limit ?? 100;
    p.push(limit + 1);
    const rows = await ctx.q(`SELECT i.* FROM incidents i WHERE ${w.join(' AND ')} ORDER BY i.last_ts DESC, i.incident_id DESC LIMIT $${p.length}`, p);
    const last = rows[limit - 1];
    return { items: rows.slice(0, limit).map((r) => view(ctx, r)), next_cursor: rows.length > limit && last ? Buffer.from(`${last.last_ts}|${last.incident_id}`).toString('base64url') : null };
  },

  async getIncident(ctx) { return detail(ctx, await load(ctx)); },

  async updateIncident(ctx) {
    const r = await loadOpen(ctx), b = ctx.body, now = ctx.app.now();
    if (b.owner && !(await ctx.q('SELECT 1 FROM users WHERE user_id = $1 AND NOT disabled', [b.owner])).length) throw new ApiError(422, 'validation_failed', 'no such user in this tenant');
    const status = (b.status ?? r.status) as IncidentStatus, changed = status !== r.status;
    if (changed && !b.note) throw new ApiError(422, 'validation_failed', 'a status change needs a note');
    const owner = b.owner === undefined ? r.owner : b.owner, ticket = b.ticket_url === undefined ? r.ticket_url : b.ticket_url;
    await ctx.q('UPDATE incidents SET status = $2, owner = $3, ticket_url = $4, acked_at = $5, resolution = $6 WHERE incident_id = $1',
      [r.incident_id, status, owner, ticket, r.acked_at ?? (changed ? now : null), CLOSED.includes(status) ? (changed ? b.note : r.resolution) : null]);
    if (changed) await log(ctx.q, r.incident_id, 'status', who(ctx), b.note, now, { from: r.status, to: status });
    await ctx.audit({ action: 'incident.updated', category: 'protection', target: r.incident_id, reason: b.note ?? null, before: { status: r.status, owner: r.owner, ticket_url: r.ticket_url }, after: { status, owner, ticket_url: ticket } });
    await publish(ctx, r.incident_id);
    return detail(ctx, await load(ctx));
  },

  async addIncidentNote(ctx) {
    const r = await loadOpen(ctx), text = ctx.body.text as string;
    const named = [...new Set([...text.matchAll(/(?:^|\s)@([A-Za-z0-9._:-]{1,128})/g)].map((m) => m[1]!.replace(/[.:-]+$/, '')))];
    const mentions = named.length ? (await ctx.q<{ user_id: string }>('SELECT user_id FROM users WHERE user_id = ANY($1) AND NOT disabled', [named])).map((u) => u.user_id) : [];
    await log(ctx.q, r.incident_id, 'note', who(ctx), text, ctx.app.now(), mentions.length ? { mentions } : {});
    await ctx.audit({ action: 'incident.note_added', category: 'protection', target: r.incident_id, after: { mentions } });
    await publish(ctx, r.incident_id);
    return reply(201, await detail(ctx, r));
  },

  async incidentAction(ctx) {
    const r = await loadOpen(ctx), b = ctx.body;
    const rows = await ctx.q<{ session_id: string | null }>(`SELECT DISTINCT doc->>'session_id' AS session_id FROM incident_alerts WHERE incident_id = $1 AND device_id = $2`, [r.incident_id, b.device_id]);
    if (!rows.length) throw new ApiError(422, 'validation_failed', 'this device is not part of the incident');
    let sessions: string[] = [];
    if (b.type === 'kill') {
      // never an empty list: a kill without sessions would stop everything on the device
      sessions = rows.flatMap((d) => d.session_id ?? []).filter((s) => !b.session_id || s === b.session_id);
      if (!sessions.length) throw new ApiError(422, 'validation_failed', 'no such session of this device in the incident');
    }
    const out = await createCommand(ctx, { device_ids: [b.device_id], session_ids: sessions }, { type: b.type, reason: b.reason, second_approver: b.second_approver, typed_confirmation: b.typed_confirmation });
    await log(ctx.q, r.incident_id, 'action', who(ctx), b.reason, ctx.app.now(), { type: b.type, device_id: b.device_id, command_id: (out.body as Row).command_id, ...(sessions.length ? { session_ids: sessions } : {}) });
    await publish(ctx, r.incident_id);
    return out;
  },

  async mergeIncidents(ctx) {
    const r = await loadOpen(ctx), now = ctx.app.now(), { reason } = ctx.body;
    const from = [...new Set(ctx.body.incident_ids as string[])];
    if (from.includes(r.incident_id)) throw new ApiError(422, 'validation_failed', 'an incident cannot be merged into itself');
    for (const id of from) {
      await loadOpen(ctx, id);
      await ctx.q('UPDATE incident_alerts SET incident_id = $2 WHERE incident_id = $1', [id, r.incident_id]);
      await ctx.q('UPDATE incidents SET merged_into = $2 WHERE incident_id = $1', [id, r.incident_id]);
      await log(ctx.q, id, 'status', who(ctx), reason, now, { merged_into: r.incident_id });
    }
    await refresh(ctx.q, r.incident_id);
    await log(ctx.q, r.incident_id, 'status', who(ctx), reason, now, { merged: from });
    await ctx.audit({ action: 'incident.merged', category: 'protection', target: r.incident_id, reason, after: { merged: from } });
    await publish(ctx, r.incident_id);
    return detail(ctx, await load(ctx));
  },

  async splitIncident(ctx) {
    const r = await loadOpen(ctx), now = ctx.app.now(), { reason } = ctx.body, id = randomId('inc_');
    const ids = [...new Set(ctx.body.event_ids as string[])], p: unknown[] = [r.incident_id, ids];
    const n = Number((await ctx.q<{ n: number }>(`SELECT count(*)::int AS n FROM incident_alerts WHERE incident_id = $1 AND event_id = ANY($2) AND ${deviceCond(ctx, 'device_id', p)}`, p))[0]!.n);
    if (n !== ids.length) throw new ApiError(422, 'validation_failed', 'every event must be an alert of this incident');
    if (n >= Number(r.alert_count)) throw new ApiError(422, 'validation_failed', 'leave at least one alert in the incident');
    // its own key: later alerts of the session keep going to the incident it was split from
    await ctx.q(`INSERT INTO incidents (incident_id, group_key, title, severity, status, first_ts, last_ts) VALUES ($1,$2,$3,$4,'new',$5,$5)`, [id, `split:${id}`, r.title, r.severity, r.first_ts]);
    await ctx.q('UPDATE incident_alerts SET incident_id = $2 WHERE incident_id = $1 AND event_id = ANY($3)', [r.incident_id, id, ids]);
    await refresh(ctx.q, id);
    await refresh(ctx.q, r.incident_id);
    await log(ctx.q, id, 'status', who(ctx), reason, now, { split_from: r.incident_id });
    await log(ctx.q, r.incident_id, 'status', who(ctx), reason, now, { split_to: id });
    await ctx.audit({ action: 'incident.split', category: 'protection', target: r.incident_id, reason, after: { new_incident: id, alerts: n } });
    await publish(ctx, r.incident_id);
    await publish(ctx, id);
    return reply(201, await detail(ctx, await load(ctx, id)));
  },

  async incidentReport(ctx) {
    const d = await detail(ctx, await load(ctx));
    await ctx.audit({ action: 'incident.report_exported', category: 'system', target: d.incident_id });
    return {
      filename: `${d.incident_id}.md`,
      markdown: incidentMarkdown({
        id: d.incident_id, title: d.title, severity: d.severity, status: d.status, first_ts: d.first_ts, last_ts: d.last_ts, summary: d.summary,
        timeline: d.timeline.map((e) => ({ ts: e.timestamp, type: e.event_type, severity: e.severity, summary: titleOf(e) })),
        actions: d.log.filter((x) => x.kind !== 'note').map((x) => ({ ts: x.at, action: x.kind === 'action' ? x.data.type : x.data.to ? `status ${x.data.to}` : x.data.merged || x.data.merged_into ? 'merge' : 'split', by: x.by, reason: x.text })),
        notes: d.log.filter((x) => x.kind === 'note').map((x) => ({ ts: x.at, text: `${x.by}: ${x.text}` })),
      }),
    };
  },
};
