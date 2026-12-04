// EventStore over ClickHouse's HTTP interface (item 21, decision WSC-21): the store for large installs (a billion events).
// No client library: `fetch` against `POST /?database=..` with SQL in the body. Values never go into SQL text: every value
// is a typed query parameter (`{name:Type}` + a `param_name` form field), so there is nothing to inject into.
//
// Layout: one table, partitioned by day, ordered by (tenant_id, ts, event_id). Retention is server-driven (deleteExpired, from
// `retention.events_days`, skipping what legal holds protect), not a table TTL. Tenant scoping is bound into the store (tenant_id is the first condition of every statement),
// the same way pgEventStore is bound to a row-level-security connection.
// Duplicates: appendEvents checks which event ids already exist inside the batch's time window and inserts only new ones;
// ReplacingMergeTree and `LIMIT 1 BY event_id` / `uniqExact` on reads cover two writers racing on the same id.
// ponytail: scoped users with more than MAX_ID_PARAM visible devices are asked to narrow the query (ids travel in the URL).
import { SEVERITIES, type AgentEvent } from '../../src/core/schema.ts';
import { summaryOf } from '../../src/detection/detector.ts';
import { MAX_PAGE, type EventFilter, type EventStore } from '../../src/contracts/storage.ts';
import { decodeCursor, encodeCursor } from './pg-event-store.ts';

export const MAX_ID_PARAM = 2000;
const IDENT = /^[A-Za-z_][A-Za-z0-9_]{0,62}$/;

export interface ClickHouseOptions {
  url: string; tenantId: string; database?: string; user?: string; password?: string;
  /** events older than this are deleted by ClickHouse itself (retention.events_days) */
  ttlDays: number; table?: string; batchRows?: number; fetch?: typeof fetch;
}
/** What the structured query API adds over the contract filter (multi-value ids, decision and ATT&CK ids kept as columns). */
/** `device_ids: []` matches nothing; leave it undefined for no device filter. */
export interface ChFilter extends EventFilter { agent_types?: string[]; device_ids?: string[]; user_ids?: string[]; session_ids?: string[]; decision?: string; attack?: string[] }
export const GROUP_COLUMNS = ['agent_type', 'device_id', 'user_id', 'event_type', 'severity', 'hour', 'day'] as const;
export type GroupColumn = (typeof GROUP_COLUMNS)[number];
const GROUP_EXPR: Record<GroupColumn, string> = {
  agent_type: 'agent_type', device_id: 'device_id', user_id: 'user_id', event_type: 'event_type',
  severity: `arrayElement(['INFO','LOW','MEDIUM','HIGH','CRITICAL'], sev + 1)`, hour: 'intDiv(ts, 3600000) * 3600000', day: 'intDiv(ts, 86400000) * 86400000',
};

type Param = { type: 'String' | 'Int64' | 'UInt8' | 'Array(String)'; value: string | number | string[] };
const esc = (s: string) => s.replace(/[\\\t\n\r']/g, (c) => ({ '\\': '\\\\', '\t': '\\t', '\n': '\\n', '\r': '\\r', "'": "\\'" })[c]!);
/** Text form of a parameter value as ClickHouse parses it (Escaped format; arrays are `['a','b']`). */
export const paramText = (p: Param): string => (Array.isArray(p.value) ? `[${p.value.map((v) => `'${esc(v)}'`).join(',')}]` : p.type === 'String' ? esc(String(p.value)) : String(p.value));

class Query {
  params: Record<string, Param> = {};
  where: string[] = [];
  private n = 0;
  bind(type: Param['type'], value: Param['value']): string { const k = `p${this.n++}`; this.params[k] = { type, value }; return `{${k}:${type}}`; }
  cond(sql: string) { this.where.push(sql); }
  get clause() { return this.where.length ? `WHERE ${this.where.join(' AND ')}` : ''; }
}

function applyFilter(q: Query, f: ChFilter) {
  const s = (col: string, op: string, v: string | undefined) => { if (v) q.cond(`${col} ${op} ${q.bind('String', v)}`); };
  const many = (col: string, v: string[] | undefined) => { if (v?.length) q.cond(`${col} IN ${q.bind('Array(String)', v)}`); };
  if (f.from != null) q.cond(`ts >= ${q.bind('Int64', f.from)}`);
  if (f.to != null) q.cond(`ts <= ${q.bind('Int64', f.to)}`);
  s('agent_type', '=', f.agent_type); s('agent_id', '=', f.agent_id); s('session_id', '=', f.session_id); s('device_id', '=', f.device_id);
  s('user_id', '=', f.user_id); s('correlation_id', '=', f.correlation_id); s('decision', '=', f.decision);
  many('event_type', f.types); many('source', f.sources); many('agent_type', f.agent_types);
  // device_ids is the one list where empty means "no device" (a scoped user who sees none), not "no filter"
  if (f.device_ids) q.cond(`device_id IN ${q.bind('Array(String)', f.device_ids)}`);
  many('user_id', f.user_ids); many('session_id', f.session_ids);
  if (f.min_severity) q.cond(`sev >= ${q.bind('UInt8', SEVERITIES.indexOf(f.min_severity))}`);
  if (f.attack?.length) q.cond(`hasAny(attack, ${q.bind('Array(String)', f.attack)})`);
  if (f.search) q.cond(`positionCaseInsensitive(summary, ${q.bind('String', f.search)}) > 0`);
}

export class ClickHouseError extends Error { status: number; constructor(status: number, msg: string) { super(msg); this.status = status; } }

export function clickhouseEventStore(o: ClickHouseOptions) {
  const table = o.table ?? 'events';
  const database = o.database ?? 'default';
  if (!IDENT.test(table) || !IDENT.test(database)) throw new Error('ClickHouse table and database names must be plain identifiers');
  if (!Number.isInteger(o.ttlDays) || o.ttlDays < 1 || o.ttlDays > 36_500) throw new Error('ttlDays must be an integer between 1 and 36500');
  const doFetch = o.fetch ?? fetch;
  const base = o.url.replace(/\/$/, '');
  const batchRows = o.batchRows ?? 5000;

  async function http(sql: string, params: Record<string, Param> = {}, body?: string): Promise<string> {
    const u = new URL(`${base}/`);
    u.searchParams.set('database', database);
    u.searchParams.set('output_format_json_quote_64bit_integers', '0');
    const headers: Record<string, string> = {};
    if (o.user) headers['x-clickhouse-user'] = o.user;
    if (o.password) headers['x-clickhouse-key'] = o.password;
    let payload: string | FormData;
    if (body !== undefined) { u.searchParams.set('query', sql); payload = body; headers['content-type'] = 'text/plain; charset=utf-8'; } // INSERT: the rows are the body
    else if (Object.keys(params).length) {
      // parameters travel in a multipart body, not the URL: a batch of 5000 event ids would overflow every URL limit on the way
      payload = new FormData();
      payload.append('query', sql);
      for (const [k, p] of Object.entries(params)) payload.append(`param_${k}`, paramText(p));
    } else { payload = sql; headers['content-type'] = 'text/plain; charset=utf-8'; }
    // A pooled keep-alive connection that the server closed while it sat idle resets on first use (ClickHouse closes idle
    // connections after a few seconds, so a call that follows a long pause hits one): the request never reached the server.
    // Retry once on a fresh connection; every statement here is safe to repeat (reads, the retention delete, inserts of ids checked first).
    const RESET = new Set(['ECONNRESET', 'EPIPE', 'UND_ERR_SOCKET']);
    let r: Response | undefined;
    for (let attempt = 0; !r; attempt++) {
      try { r = await doFetch(u, { method: 'POST', headers, body: payload, signal: AbortSignal.timeout(60_000) }); }
      catch (e) {
        const code = (e as { cause?: { code?: string } }).cause?.code;
        if (attempt === 0 && code && RESET.has(code)) continue;
        throw new ClickHouseError(0, `ClickHouse unreachable: ${code ?? (e as Error).message}`);
      }
    }
    const text = await r.text();
    // the message is ClickHouse's own; the SQL and parameter values are never echoed from here
    if (!r.ok) throw new ClickHouseError(r.status, `ClickHouse ${r.status}: ${text.slice(0, 300)}`);
    return text;
  }
  const rows = async <T>(q: Query, select: string, tail = ''): Promise<T[]> => {
    q.where.unshift(`tenant_id = ${q.bind('String', o.tenantId)}`);
    const text = await http(`SELECT ${select} FROM ${table} ${q.clause} ${tail} FORMAT JSONEachRow`, q.params);
    return text.split('\n').filter(Boolean).map((l) => JSON.parse(l) as T);
  };

  const self = {
    /** DDL: daily partitions, ordered for tenant + time range scans. Safe to run on every start. */
    async ensureSchema() {
      await http(`CREATE TABLE IF NOT EXISTS ${table} (
  tenant_id String, event_id String, ts Int64, device_id String, user_id String, agent_type String, session_id String, event_type String,
  source String, agent_id String, correlation_id String, decision String, attack Array(String), policy_ids Array(String), sev UInt8, summary String, doc String,
  INDEX idx_device device_id TYPE bloom_filter GRANULARITY 4, INDEX idx_session session_id TYPE bloom_filter GRANULARITY 4
) ENGINE = ReplacingMergeTree
PARTITION BY toYYYYMMDD(toDateTime(intDiv(ts, 1000)))
ORDER BY (tenant_id, ts, event_id)`);
      // No table TTL: a TTL deletes by itself and cannot know about legal holds (item 81). Retention is server-driven (deleteExpired).
      // A table made by an earlier version still has one: remove it so nothing expires behind a hold.
      await http(`ALTER TABLE ${table} REMOVE TTL`).catch((e) => { if (!(e instanceof ClickHouseError && /no TTL|not have TTL|BAD_ARGUMENTS/i.test(e.message))) throw e; });
    },

    /**
     * Retention (item 21) with legal holds (item 81): deletes this tenant's events older than `cutoff`, except those of held users
     * and devices. The caller skips this entirely while a hold on an incident is active. A mutation: ClickHouse applies it in the background.
     */
    async deleteExpired(cutoff: number, held: { users: string[]; devices: string[] }): Promise<void> {
      const q = new Query();
      q.cond(`tenant_id = ${q.bind('String', o.tenantId)}`);
      q.cond(`ts < ${q.bind('Int64', cutoff)}`);
      if (held.users.length) q.cond(`user_id NOT IN ${q.bind('Array(String)', held.users)}`);
      if (held.devices.length) q.cond(`device_id NOT IN ${q.bind('Array(String)', held.devices)}`);
      await http(`ALTER TABLE ${table} DELETE ${q.clause}`, q.params);
    },

    /** Inserts the events not stored yet (in batches of `batchRows`) and returns how many were new. */
    async appendCounted(events: AgentEvent[]): Promise<number> {
      const byId = new Map<string, AgentEvent>();
      for (const e of events) if (!byId.has(e.event_id)) byId.set(e.event_id, e);
      const all = [...byId.values()];
      let inserted = 0;
      for (let i = 0; i < all.length; i += batchRows) {
        const chunk = all.slice(i, i + batchRows);
        const q = new Query();
        q.cond(`tenant_id = ${q.bind('String', o.tenantId)}`);
        q.cond(`ts >= ${q.bind('Int64', Math.min(...chunk.map((e) => e.timestamp)))}`);
        q.cond(`ts <= ${q.bind('Int64', Math.max(...chunk.map((e) => e.timestamp)))}`);
        q.cond(`event_id IN ${q.bind('Array(String)', chunk.map((e) => e.event_id))}`);
        const have = new Set((await http(`SELECT event_id FROM ${table} ${q.clause} FORMAT JSONEachRow`, q.params)).split('\n').filter(Boolean).map((l) => (JSON.parse(l) as { event_id: string }).event_id));
        const fresh = chunk.filter((e) => !have.has(e.event_id));
        if (!fresh.length) continue;
        const body = fresh.map((e) => {
          const d = e as unknown as Record<string, any>;
          return JSON.stringify({
            tenant_id: o.tenantId, event_id: e.event_id, ts: e.timestamp, device_id: e.device_id ?? '', user_id: e.user_id ?? '', agent_type: e.agent_type ?? '', session_id: e.session_id ?? '',
            event_type: e.event_type, source: d.source ?? '', agent_id: d.agent_id ?? '', correlation_id: d.correlation_id ?? '', decision: d.decision ?? '',
            attack: Array.isArray(d.attack) ? d.attack.map(String) : [], policy_ids: Array.isArray(d.payload?.policy_ids) ? d.payload.policy_ids.map(String) : [],
            sev: SEVERITIES.indexOf(e.severity), summary: summaryOf(e).slice(0, 500), doc: JSON.stringify(e),
          });
        }).join('\n');
        await http(`INSERT INTO ${table} (tenant_id, event_id, ts, device_id, user_id, agent_type, session_id, event_type, source, agent_id, correlation_id, decision, attack, policy_ids, sev, summary, doc) FORMAT JSONEachRow`, {}, body);
        inserted += fresh.length;
      }
      return inserted;
    },
    async appendEvents(events: AgentEvent[]) { await self.appendCounted(events); },

    async getEvent(id: string, visible?: string[] | null): Promise<AgentEvent | null> {
      const q = new Query();
      q.cond(`event_id = ${q.bind('String', id)}`);
      if (visible) q.cond(`device_id IN ${q.bind('Array(String)', visible)}`);
      const r = (await rows<{ doc: string }>(q, 'doc', 'LIMIT 1'))[0];
      return r ? (JSON.parse(r.doc) as AgentEvent) : null;
    },

    async queryEvents(qq: ChFilter & { cursor?: string | null; limit?: number; order?: 'asc' | 'desc' }): Promise<{ items: AgentEvent[]; next_cursor: string | null }> {
      const q = new Query();
      applyFilter(q, qq);
      const asc = qq.order === 'asc';
      const cur = decodeCursor(qq.cursor);
      if (cur) q.cond(`(ts, event_id) ${asc ? '>' : '<'} (${q.bind('Int64', cur[0])}, ${q.bind('String', cur[1])})`);
      const limit = Math.min(Math.max(Math.trunc(qq.limit ?? 100), 1), MAX_PAGE);
      const dir = asc ? 'ASC' : 'DESC';
      const r = await rows<{ doc: string }>(q, 'doc', `ORDER BY ts ${dir}, event_id ${dir} LIMIT 1 BY event_id LIMIT ${limit + 1}`);
      const items = r.slice(0, limit).map((x) => JSON.parse(x.doc) as AgentEvent);
      const last = items.at(-1);
      return { items, next_cursor: r.length > limit && last ? encodeCursor(last.timestamp, last.event_id) : null };
    },

    /** Exact count, never more than `cap + 1` rows scanned when a cap is given (the query cost guard). */
    async ping(): Promise<boolean> { try { await http('SELECT 1 FORMAT JSONEachRow'); return true; } catch { return false; } },

    async countEvents(f: ChFilter, cap?: number): Promise<number> {
      const q = new Query();
      applyFilter(q, f);
      if (cap != null) {
        q.where.unshift(`tenant_id = ${q.bind('String', o.tenantId)}`);
        const text = await http(`SELECT count() AS n FROM (SELECT 1 FROM ${table} ${q.clause} LIMIT ${Math.trunc(cap) + 1}) FORMAT JSONEachRow`, q.params);
        return Number((JSON.parse(text.split(String.fromCharCode(10))[0]!) as { n: number }).n);
      }
      return Number((await rows<{ n: number }>(q, 'uniqExact(event_id) AS n'))[0]?.n ?? 0);
    },

    async groupCount(f: ChFilter, cols: GroupColumn[], limit = 1000): Promise<{ key: Record<string, string | number>; count: number }[]> {
      if (!cols.length || cols.some((c) => !(c in GROUP_EXPR))) throw new Error('unknown group column');
      const q = new Query();
      applyFilter(q, f);
      const sel = cols.map((c, i) => `${GROUP_EXPR[c]} AS k${i}`).join(', ');
      const r = await rows<Record<string, any>>(q, `${sel}, count() AS n`, `GROUP BY ${cols.map((_, i) => `k${i}`).join(', ')} ORDER BY n DESC LIMIT ${Math.min(limit, 1000)}`);
      return r.map((x) => ({ key: Object.fromEntries(cols.map((c, i) => [c, x[`k${i}`] ?? ''])), count: Number(x.n) }));
    },

    /** gate decisions per policy id since `since` (policy list "hits in 24 h"). */
    async policyHits(since: number): Promise<Map<string, number>> {
      const q = new Query();
      q.cond(`event_type = 'gate_decision'`);
      q.cond(`ts >= ${q.bind('Int64', since)}`);
      const r = await rows<{ id: string; n: number }>(q, 'arrayJoin(policy_ids) AS id, count() AS n', 'GROUP BY id');
      return new Map(r.map((x) => [x.id, Number(x.n)]));
    },

    /** gate decisions and denies for a set of devices since `since` (rollout block rate). */
    async gateStats(deviceIds: string[], since: number): Promise<{ n: number; denied: number }> {
      if (!deviceIds.length) return { n: 0, denied: 0 };
      let n = 0, denied = 0;
      for (let i = 0; i < deviceIds.length; i += MAX_ID_PARAM) {
        const q = new Query();
        q.cond(`event_type = 'gate_decision'`);
        q.cond(`ts >= ${q.bind('Int64', since)}`);
        q.cond(`device_id IN ${q.bind('Array(String)', deviceIds.slice(i, i + MAX_ID_PARAM))}`);
        const r = (await rows<{ n: number; d: number }>(q, `count() AS n, countIf(decision = 'deny') AS d`))[0];
        n += Number(r?.n ?? 0); denied += Number(r?.d ?? 0);
      }
      return { n, denied };
    },
  };
  return self satisfies EventStore & Record<string, unknown>;
}
export type ClickHouseEvents = ReturnType<typeof clickhouseEventStore>;
