// An in-process fake of the ClickHouse HTTP interface: it implements only the SQL subset server/storage/clickhouse-event-store.ts
// emits (CREATE TABLE, ALTER ... REMOVE TTL, ALTER ... DELETE WHERE, INSERT ... FORMAT JSONEachRow, and the SELECT shapes for pages, counts, group-bys
// and gate statistics) with typed `{name:Type}` parameters. A statement outside that subset is a 400 "Syntax error", so a test
// fails if the adapter starts emitting SQL the fake (and so this contract) does not cover. It checks nothing a real server
// would not: the manual check against a real ClickHouse (CLICKHOUSE_URL) is the other half.
import { createServer, type Server } from 'node:http';

type Row = Record<string, any>;
export interface FakeClickHouse {
  url: string; rows: Row[]; ddl: string[]; log: { sql: string; params: Record<string, string>; user: string | undefined; url: string }[];
  /** day partitions (YYYYMMDD) that hold rows */
  partitions(): string[];
  /** closes the connection of the next `n` requests without answering (a pooled connection the server dropped while idle) */
  dropNext(n: number): void;
  close(): Promise<void>;
}

const unesc = (s: string) => s.replace(/\\(.)/g, (_, c) => ({ t: '\t', n: '\n', r: '\r' } as Record<string, string>)[c] ?? c);
function parseArray(t: string): string[] {
  if (!t.startsWith('[') || !t.endsWith(']')) throw new Error(`bad array parameter`);
  const out: string[] = [];
  let i = 1;
  while (i < t.length - 1) {
    if (t[i] !== "'") throw new Error('bad array parameter');
    let v = '';
    i++;
    while (t[i] !== "'") { if (t[i] === '\\') { v += t[i]! + t[i + 1]!; i += 2; } else v += t[i++]; }
    out.push(unesc(v));
    i++;
    if (t[i] === ',') i++;
  }
  return out;
}
const decode = (type: string, text: string): any => (type === 'String' ? unesc(text) : type === 'Array(String)' ? parseArray(text) : Number(text));

class SyntaxError400 extends Error {}
const GROUP: Record<string, (r: Row) => string | number> = {
  'agent_type': (r) => r.agent_type, 'device_id': (r) => r.device_id, 'user_id': (r) => r.user_id, 'event_type': (r) => r.event_type,
  "arrayElement(['INFO','LOW','MEDIUM','HIGH','CRITICAL'], sev + 1)": (r) => ['INFO', 'LOW', 'MEDIUM', 'HIGH', 'CRITICAL'][r.sev]!,
  'intDiv(ts, 3600000) * 3600000': (r) => Math.trunc(r.ts / 3600000) * 3600000, 'intDiv(ts, 86400000) * 86400000': (r) => Math.trunc(r.ts / 86400000) * 86400000,
};

function predicate(cond: string, params: Record<string, any>): (r: Row) => boolean {
  const P = (name: string) => { if (!(name in params)) throw new SyntaxError400(`unknown parameter ${name}`); return params[name]; };
  let m: RegExpExecArray | null;
  if ((m = /^(\w+) (=|>=|<=|<) \{(\w+):(String|Int64|UInt8)\}$/.exec(cond))) {
    const [, col, op, name] = m; const v = P(name!);
    return (r) => (op === '=' ? r[col!] === v : op === '>=' ? r[col!] >= v : op === '<' ? r[col!] < v : r[col!] <= v);
  }
  if ((m = /^(\w+) NOT IN \{(\w+):Array\(String\)\}$/.exec(cond))) { const [, col, name] = m; const set = new Set<string>(P(name!)); return (r) => !set.has(r[col!]); }
  if ((m = /^(\w+) IN \{(\w+):Array\(String\)\}$/.exec(cond))) { const [, col, name] = m; const set = new Set<string>(P(name!)); return (r) => set.has(r[col!]); }
  if ((m = /^\(ts, event_id\) (<|>) \(\{(\w+):Int64\}, \{(\w+):String\}\)$/.exec(cond))) {
    const [, op, a, b] = m; const ts = P(a!), id = P(b!);
    return (r) => { const c = r.ts !== ts ? (r.ts < ts ? -1 : 1) : r.event_id < id ? -1 : r.event_id > id ? 1 : 0; return op === '<' ? c < 0 : c > 0; };
  }
  if ((m = /^positionCaseInsensitive\(summary, \{(\w+):String\}\) > 0$/.exec(cond))) { const needle = String(P(m[1]!)).toLowerCase(); return (r) => String(r.summary).toLowerCase().includes(needle); }
  if ((m = /^hasAny\(attack, \{(\w+):Array\(String\)\}\)$/.exec(cond))) { const want = new Set<string>(P(m[1]!)); return (r) => (r.attack as string[]).some((a) => want.has(a)); }
  if (cond === `event_type = 'gate_decision'`) return (r) => r.event_type === 'gate_decision';
  throw new SyntaxError400(`unsupported condition: ${cond.slice(0, 80)}`);
}

export async function fakeClickHouse(o: { user?: string; password?: string } = {}): Promise<FakeClickHouse> {
  const state = { drop: 0, rows: [] as Row[], tables: new Set<string>(), ddl: [] as string[], log: [] as FakeClickHouse['log'] };

  function run(sql: string, params: Record<string, any>, body: string, quote64: boolean): string {
    const s = sql.trim();
    let m: RegExpExecArray | null;
    if (s === 'SELECT 1 FORMAT JSONEachRow') return '{"1":1}\n';
    if ((m = /^CREATE TABLE IF NOT EXISTS (\w+) \(/.exec(s))) {
      if (!/\nPARTITION BY toYYYYMMDD\(toDateTime\(intDiv\(ts, 1000\)\)\)\n/.test(s) || !/\nORDER BY \(tenant_id, ts, event_id\)(\n|$)/.test(s) || !/ENGINE = ReplacingMergeTree/.test(s)) throw new SyntaxError400('DDL layout');
      if (/\nTTL /.test(s)) throw new SyntaxError400('a table TTL deletes behind legal holds: retention is server-driven');
      state.tables.add(m[1]!); state.ddl.push(s);
      return '';
    }
    if ((m = /^ALTER TABLE (\w+) REMOVE TTL$/.exec(s))) { state.ddl.push(s); return ''; }
    if ((m = /^ALTER TABLE (\w+) DELETE( WHERE .+)$/s.exec(s.replace(/\s+/g, ' ')))) {
      if (!state.tables.has(m[1]!)) throw new SyntaxError400(`unknown table ${m[1]}`);
      const conds = m[2]!.replace(/^ WHERE /, '').split(' AND ');
      if (!/^tenant_id = \{\w+:String\}$/.test(conds[0] ?? '')) throw new SyntaxError400('every statement must start with the tenant condition');
      const tenant = params[/\{(\w+):/.exec(conds[0]!)![1]!];
      const preds = conds.slice(1).map((c) => predicate(c, params));
      state.rows = state.rows.filter((r) => !(r.tenant_id === tenant && preds.every((p) => p(r))));
      return '';
    }
    if ((m = /^INSERT INTO (\w+) \(([\w, ]+)\) FORMAT JSONEachRow$/.exec(s))) {
      if (!state.tables.has(m[1]!)) throw new SyntaxError400(`unknown table ${m[1]}`);
      const cols = m[2]!.split(', ');
      for (const line of body.split('\n').filter(Boolean)) {
        const r = JSON.parse(line) as Row;
        if (Object.keys(r).sort().join() !== [...cols].sort().join()) throw new SyntaxError400('column list does not match the rows');
        state.rows.push(r);
      }
      return '';
    }
    // SELECT shapes (whitespace is not significant)
    const sel0 = s.replace(/\s+/g, ' ');
    const sel = /^SELECT (.+?) FROM (\(SELECT 1 FROM )?(\w+)( WHERE .+?)?( GROUP BY \w+(?:, \w+)*)?( ORDER BY [\w, ]+ (?:ASC|DESC)(?:, \w+ (?:ASC|DESC))*)?( LIMIT 1 BY event_id)?( LIMIT \d+)?\)? FORMAT JSONEachRow$/s.exec(sel0);
    if (!sel) throw new SyntaxError400(`unsupported statement: ${s.slice(0, 120)}`);
    const [, list, sub, table, whereRaw, groupRaw, orderRaw, limit1By, limitRaw] = sel;
    if (!state.tables.has(table!)) throw new SyntaxError400(`unknown table ${table}`);
    const conds = whereRaw ? whereRaw.replace(/^ WHERE /, '').trim().split(' AND ') : [];
    if (!/^tenant_id = \{\w+:String\}$/.test(conds[0] ?? '')) throw new SyntaxError400('every statement must start with the tenant condition');
    const tenant = params[/\{(\w+):/.exec(conds[0]!)![1]!];
    const preds = conds.slice(1).map((c) => predicate(c, params));
    let rows = state.rows.filter((r) => r.tenant_id === tenant && preds.every((p) => p(r)));
    const lim = limitRaw ? Number(limitRaw.replace(' LIMIT ', '')) : null;
    const num = (n: number) => (quote64 ? String(n) : n);
    const out = (objs: Row[]) => objs.map((x) => JSON.stringify(x)).join('\n') + (objs.length ? '\n' : '');
    if (sub) { // SELECT count() AS n FROM (SELECT 1 FROM t WHERE .. LIMIT N)
      if (list !== 'count() AS n') throw new SyntaxError400('count subquery');
      return out([{ n: num(lim == null ? rows.length : Math.min(rows.length, lim)) }]);
    }
    if (list === 'event_id') return out(rows.map((r) => ({ event_id: r.event_id })));
    if (list === 'uniqExact(event_id) AS n') return out([{ n: num(new Set(rows.map((r) => r.event_id)).size) }]);
    if (list === 'count() AS n') return out([{ n: num(rows.length) }]);
    if (list === `count() AS n, countIf(decision = 'deny') AS d`) return out([{ n: num(rows.length), d: num(rows.filter((r) => r.decision === 'deny').length) }]);
    if (list === 'arrayJoin(policy_ids) AS id, count() AS n') {
      if (groupRaw !== ' GROUP BY id') throw new SyntaxError400('group by id');
      const c = new Map<string, number>();
      for (const r of rows) for (const id of r.policy_ids as string[]) c.set(id, (c.get(id) ?? 0) + 1);
      return out([...c].map(([id, n]) => ({ id, n: num(n) })));
    }
    if (groupRaw) {
      const exprs = list!.replace(/, count\(\) AS n$/, '').split(/ AS k\d+, ?/).map((x) => x.replace(/ AS k\d+$/, ''));
      const fns = exprs.map((e) => GROUP[e] ?? (() => { throw new SyntaxError400(`unsupported expression ${e}`); })());
      const c = new Map<string, { k: (string | number)[]; n: number }>();
      for (const r of rows) { const k = fns.map((f) => f(r)); const key = JSON.stringify(k); const cur = c.get(key) ?? { k, n: 0 }; cur.n++; c.set(key, cur); }
      if (orderRaw?.trim() !== 'ORDER BY n DESC') throw new SyntaxError400('group order');
      return out([...c.values()].sort((a, b) => b.n - a.n).slice(0, lim ?? 1e9).map((g) => ({ ...Object.fromEntries(g.k.map((v, i) => [`k${i}`, v])), n: num(g.n) })));
    }
    if (list !== 'doc') throw new SyntaxError400(`unsupported select list: ${list}`);
    const ord = /^ ORDER BY ts (ASC|DESC), event_id (ASC|DESC)$/.exec(orderRaw ?? '');
    if (orderRaw) {
      if (!ord) throw new SyntaxError400('unsupported ORDER BY');
      const dir = ord?.[1] === 'ASC' ? 1 : -1;
      rows = [...rows].sort((a, b) => dir * (a.ts - b.ts || (a.event_id < b.event_id ? -1 : a.event_id > b.event_id ? 1 : 0)));
    }
    if (limit1By) { const seen = new Set<string>(); rows = rows.filter((r) => (seen.has(r.event_id) ? false : (seen.add(r.event_id), true))); }
    if (lim != null) rows = rows.slice(0, lim);
    return out(rows.map((r) => ({ doc: r.doc })));
  }

  const server: Server = createServer((req, res) => {
    const chunks: Buffer[] = [];
    req.on('data', (c: Buffer) => chunks.push(c));
    req.on('end', async () => {
      if (state.drop > 0) { state.drop--; req.socket.destroy(); return; }
      const send = (code: number, text: string) => res.writeHead(code, { 'content-type': 'text/plain' }).end(text);
      try {
        const u = new URL(req.url!, 'http://x');
        const user = req.headers['x-clickhouse-user'] as string | undefined;
        if (o.user && (user !== o.user || req.headers['x-clickhouse-key'] !== o.password)) return send(516, 'Code: 516. Authentication failed');
        const raw: Record<string, string> = {};
        for (const [k, v] of u.searchParams) if (k.startsWith('param_')) raw[k.slice(6)] = v;
        const buf = Buffer.concat(chunks);
        // a request is: SQL as the body, or INSERT (query in the URL, rows in the body), or multipart (query and param_* fields)
        let sql: string, body = '';
        if (/^multipart\/form-data/i.test(req.headers['content-type'] ?? '')) {
          const form = await new Response(buf, { headers: { 'content-type': req.headers['content-type']! } }).formData();
          sql = String(form.get('query'));
          for (const [k, v] of form) if (k.startsWith('param_')) raw[k.slice(6)] = String(v);
        } else if (u.searchParams.has('query')) { sql = u.searchParams.get('query')!; body = buf.toString('utf8'); }
        else sql = buf.toString('utf8');
        state.log.push({ sql, params: raw, user, url: req.url! });
        // parameters are typed in the SQL text: decode each by the type the statement declares
        const types = new Map([...sql.matchAll(/\{(\w+):(Array\(String\)|String|Int64|UInt8)\}/g)].map((m) => [m[1]!, m[2]!]));
        const params: Record<string, any> = {};
        for (const [k, t] of types) { if (!(k in raw)) throw new SyntaxError400(`missing parameter ${k}`); params[k] = decode(t, raw[k]!); }
        send(200, run(sql, params, body, u.searchParams.get('output_format_json_quote_64bit_integers') !== '0'));
      } catch (e) { send(e instanceof SyntaxError400 ? 400 : 500, `Code: 62. DB::Exception: Syntax error: ${(e as Error).message}`); }
    });
  });
  await new Promise<void>((r) => server.listen(0, '127.0.0.1', r));
  const port = (server.address() as { port: number }).port;
  return {
    url: `http://127.0.0.1:${port}`, get rows() { return state.rows; }, get ddl() { return state.ddl; }, get log() { return state.log; },
    dropNext: (n) => { state.drop = n; },
    partitions: () => [...new Set(state.rows.map((r) => new Date(r.ts).toISOString().slice(0, 10).replaceAll('-', '')))].sort(),
    close: () => new Promise<void>((r) => { server.closeAllConnections(); server.close(() => r()); }),
  };
}
