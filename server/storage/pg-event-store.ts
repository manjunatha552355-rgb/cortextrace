// EventStore over Postgres (item 21 small installs: "Postgres only behind the same EventStore interface").
// Tenant-bound like pgConfigStore. Keyset cursor (ts, event_id), so paging is stable while events arrive.
// ponytail: one table indexed by (tenant, ts); add native daily partitions (or use ClickHouse) past ~100M rows per install.
import { SEVERITIES, type AgentEvent } from '../../src/core/schema.ts';
import { summaryOf } from '../../src/detection/detector.ts';
import { MAX_PAGE, type EventFilter, type EventStore } from '../../src/contracts/storage.ts';
import type { Q } from '../db.ts';

export const encodeCursor = (ts: number, id: string) => Buffer.from(JSON.stringify([ts, id])).toString('base64url');
export function decodeCursor(c: string | null | undefined): [number, string] | null {
  if (!c) return null;
  try {
    const v = JSON.parse(Buffer.from(c, 'base64url').toString('utf8'));
    if (Array.isArray(v) && typeof v[0] === 'number' && typeof v[1] === 'string') return [v[0], v[1]];
  } catch { /* fallthrough */ }
  throw Object.assign(new Error('invalid cursor'), { code: 'bad_request' });
}

/** WHERE clause for a filter; values are always bound parameters. Exported for the ClickHouse builder's tests. */
export function filterSql(f: EventFilter, p: unknown[]): string[] {
  const w: string[] = [];
  const add = (sql: string, v: unknown) => { p.push(v); w.push(sql.replaceAll('?', `$${p.length}`)); };
  if (f.from != null) add('ts >= ?', f.from);
  if (f.to != null) add('ts <= ?', f.to);
  if (f.agent_type) add('agent_type = ?', f.agent_type);
  if (f.agent_id) add(`doc->>'agent_id' = ?`, f.agent_id);
  if (f.session_id) add('session_id = ?', f.session_id);
  if (f.device_id) add('device_id = ?', f.device_id);
  if (f.user_id) add('user_id = ?', f.user_id);
  if (f.types?.length) add('event_type = ANY(?)', f.types);
  if (f.sources?.length) add(`doc->>'source' = ANY(?)`, f.sources);
  if (f.min_severity) add('sev >= ?', SEVERITIES.indexOf(f.min_severity));
  if (f.correlation_id) add(`doc->>'correlation_id' = ?`, f.correlation_id);
  if (f.search) add(`summary ILIKE ? ESCAPE '\\'`, `%${f.search.replace(/[\\%_]/g, (m) => `\\${m}`)}%`);
  return w;
}

export function pgEventStore(q: Q): EventStore & { appendCounted(events: AgentEvent[]): Promise<number> } {
  const self = {
    async appendCounted(events: AgentEvent[]) {
      if (!events.length) return 0;
      // one multi-row insert per 500 events keeps parameter count under the protocol limit
      let inserted = 0;
      for (let i = 0; i < events.length; i += 500) {
        const chunk = events.slice(i, i + 500);
        const p: unknown[] = [];
        const values = chunk.map((e) => {
          p.push(e.event_id, e.timestamp, e.device_id, e.user_id, e.agent_type, e.session_id, e.event_type, SEVERITIES.indexOf(e.severity), summaryOf(e).slice(0, 500), e);
          const b = p.length - 10;
          return `($${b + 1},$${b + 2},$${b + 3},$${b + 4},$${b + 5},$${b + 6},$${b + 7},$${b + 8},$${b + 9},$${b + 10})`;
        });
        const r = await q(`INSERT INTO events (event_id, ts, device_id, user_id, agent_type, session_id, event_type, sev, summary, doc) VALUES ${values.join(',')}
          ON CONFLICT (tenant_id, event_id) DO NOTHING RETURNING event_id`, p);
        inserted += r.length;
      }
      return inserted;
    },
    async appendEvents(events: AgentEvent[]) { await self.appendCounted(events); },
    async getEvent(id: string) {
      return ((await q<{ doc: AgentEvent }>('SELECT doc FROM events WHERE event_id = $1', [id]))[0]?.doc) ?? null;
    },
    async queryEvents(qq: Parameters<EventStore['queryEvents']>[0]) {
      const p: unknown[] = [];
      const w = filterSql(qq, p);
      const asc = qq.order === 'asc';
      const cur = decodeCursor(qq.cursor);
      if (cur) { p.push(cur[0], cur[1]); w.push(`(ts, event_id) ${asc ? '>' : '<'} ($${p.length - 1}, $${p.length})`); }
      const limit = Math.min(Math.max(Math.trunc(qq.limit ?? 100), 1), MAX_PAGE);
      p.push(limit + 1);
      const dir = asc ? 'ASC' : 'DESC';
      const rows = await q<{ doc: AgentEvent }>(`SELECT doc FROM events ${w.length ? `WHERE ${w.join(' AND ')}` : ''} ORDER BY ts ${dir}, event_id ${dir} LIMIT $${p.length}`, p);
      const items = rows.slice(0, limit).map((r) => r.doc);
      const last = items.at(-1);
      return { items, next_cursor: rows.length > limit && last ? encodeCursor(last.timestamp, last.event_id) : null };
    },
    async countEvents(f: EventFilter) {
      const p: unknown[] = [];
      const w = filterSql(f, p);
      return Number((await q<{ n: number }>(`SELECT count(*)::int AS n FROM events ${w.length ? `WHERE ${w.join(' AND ')}` : ''}`, p))[0]?.n ?? 0);
    },
  };
  return self;
}
