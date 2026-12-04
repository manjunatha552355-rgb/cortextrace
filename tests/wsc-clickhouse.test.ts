// WS-C item 21: the ClickHouse EventStore adapter (decision WSC-21). The same conformance suite runs against
//   1. an in-process fake that implements the SQL subset the adapter emits (always), and
//   2. a real ClickHouse when CLICKHOUSE_URL is set (docs/V2_MANUAL_CHECKS.md); that is the only test here that is skipped.
import test from 'node:test';
import assert from 'node:assert/strict';
import { fixture } from './wsc-fixture.ts';
import { fakeClickHouse, type FakeClickHouse } from './clickhouse-fake.ts';
import { clickhouseEventStore, ClickHouseError, type ClickHouseEvents } from '../server/storage/clickhouse-event-store.ts';
import { makeEvent, type AgentEvent } from '../src/core/schema.ts';
import { serverConfigSchema } from '../server/config.ts';
import { encodeCursor } from '../server/storage/pg-event-store.ts';

const DAY = 86_400_000;
const T0 = Date.UTC(2026, 0, 10, 12, 0, 0);
const NASTY = `it's "quoted" \\ back\\slash \t tab\nnewline ünïcode ] [ ' , {x:String}`;
const ev = (o: Record<string, unknown> = {}): AgentEvent => makeEvent({ event_type: 'tool_call', source: 'api', session_id: 's1', payload: { tool_name: 'x' }, ...o } as never);
const ids = (r: { items: AgentEvent[] }) => r.items.map((e) => e.event_id);

/** Behaviour every EventStore backend must have; `mk(tenant)` gives a store bound to that tenant on the same database. */
async function conformance(mk: (tenant: string) => ClickHouseEvents) {
  const a = mk('t_a'), b = mk('t_b');
  // same timestamp for several events: the cursor must still page without gaps or repeats
  const batch = Array.from({ length: 7 }, (_, i) => ev({ event_id: `e${i}`, timestamp: T0 + (i < 4 ? 0 : i * 1000), session_id: 's-page' }));
  assert.equal(await a.appendCounted(batch), 7);
  assert.equal(await a.appendCounted(batch), 0, 'at-least-once: a resent batch adds nothing');
  assert.equal(await a.appendCounted([batch[0]!, batch[0]!, ev({ event_id: 'e-dup', timestamp: T0, session_id: 's-page' }), ev({ event_id: 'e-dup', timestamp: T0, session_id: 's-page' })]), 1, 'duplicates inside one batch count once');
  assert.equal(await a.countEvents({ session_id: 's-page' }), 8);

  for (const order of ['desc', 'asc'] as const) {
    const seen: string[] = [];
    let cursor: string | null = null;
    do {
      const p: { items: AgentEvent[]; next_cursor: string | null } = await a.queryEvents({ session_id: 's-page', limit: 3, order, cursor });
      assert.ok(p.items.length <= 3);
      seen.push(...ids(p));
      cursor = p.next_cursor;
    } while (cursor);
    assert.equal(seen.length, 8, `${order}: every event once`);
    assert.equal(new Set(seen).size, 8);
    const ts = (await a.queryEvents({ session_id: 's-page', limit: 100, order })).items.map((e) => e.timestamp);
    assert.deepEqual(ts, [...ts].sort((x, y) => (order === 'asc' ? x - y : y - x)), `${order} order`);
  }
  assert.equal((await a.queryEvents({ session_id: 's-page', limit: 8 })).next_cursor, null, 'exact page: no cursor');
  await assert.rejects(async () => a.queryEvents({ cursor: 'not-a-cursor' }), (e: any) => e.code === 'bad_request');
  assert.equal((await a.queryEvents({ limit: 100000 })).items.length, 8, 'limit is clamped');

  // filters, including values that would break SQL if they were ever pasted into it
  const mix = [
    ev({ event_id: 'f1', timestamp: T0 + 10, session_id: NASTY, device_id: 'd1', user_id: 'u1', agent_type: 'claude-code', agent_id: 'ag1', severity: 'HIGH', source: 'engine', event_type: 'gate_decision', decision: 'deny', attack: ['T1059'], correlation_id: 'c1', payload: { policy_ids: ['p1', 'p2'], command: 'rm -rf /' } }),
    ev({ event_id: 'f2', timestamp: T0 + 20, session_id: 's2', device_id: 'd2', user_id: 'u2', agent_type: 'cursor', agent_id: 'ag2', severity: 'LOW', source: 'api', event_type: 'gate_decision', decision: 'allow', payload: { policy_ids: ['p1'] } }),
    ev({ event_id: 'f3', timestamp: T0 + 30, session_id: 's2', device_id: 'd2', user_id: 'u2', agent_type: 'cursor', agent_id: 'ag2', severity: 'CRITICAL', source: 'engine', event_type: 'tool_call', payload: { tool_name: `read ${NASTY}` } }),
  ];
  assert.equal(await a.appendCounted(mix), 3);
  const q = async (f: Record<string, unknown>) => ids(await a.queryEvents({ ...f, order: 'asc', limit: 50 } as never)).filter((x) => x.startsWith('f'));
  assert.deepEqual(await q({ session_id: NASTY }), ['f1']);
  assert.deepEqual(await q({ device_id: 'd2' }), ['f2', 'f3']);
  assert.deepEqual(await q({ user_id: 'u1' }), ['f1']);
  assert.deepEqual(await q({ agent_type: 'cursor' }), ['f2', 'f3']);
  assert.deepEqual(await q({ agent_id: 'ag1' }), ['f1']);
  assert.deepEqual(await q({ types: ['gate_decision'] }), ['f1', 'f2']);
  assert.deepEqual(await q({ sources: ['engine'] }), ['f1', 'f3']);
  assert.deepEqual(await q({ min_severity: 'HIGH' }), ['f1', 'f3']);
  assert.deepEqual(await q({ correlation_id: 'c1' }), ['f1']);
  assert.deepEqual(await q({ from: T0 + 15, to: T0 + 25 }), ['f2']);
  assert.deepEqual(await q({ decision: 'deny' }), ['f1']);
  assert.deepEqual(await q({ attack: ['T1059', 'T9999'] }), ['f1']);
  assert.deepEqual(await q({ agent_types: ['claude-code', 'cursor'], device_ids: ['d1'] }), ['f1']);
  assert.deepEqual(await q({ device_ids: [] }), [], 'an empty device list matches nothing');
  assert.deepEqual(await q({ search: 'RM -RF' }), ['f1'], 'search is a case-insensitive substring of the summary');
  assert.deepEqual(await q({ search: `it's "quoted"` }), ['f3']);
  assert.deepEqual(await q({ search: '%' }), [], 'no wildcard meaning');
  assert.deepEqual(await q({ session_id: `x' OR 1=1 --` }), []);
  assert.deepEqual(await q({ device_id: `d1' OR '1'='1` }), []);
  assert.equal((await a.getEvent('f1'))?.event_id, 'f1');
  assert.equal((await a.getEvent('f1', ['d2'])), null, 'visibility list is applied');
  assert.equal((await a.getEvent('f1', ['d1']))?.event_id, 'f1');
  assert.equal(await a.getEvent('nope'), null);
  assert.equal(await a.countEvents({ types: ['gate_decision'] }), 2);
  assert.equal(await a.countEvents({ device_id: 'd2' }, 1), 2, 'capped count stops at cap + 1');
  assert.deepEqual((await a.groupCount({ types: ['gate_decision'] }, ['agent_type'])).map((g) => [g.key.agent_type, g.count]).sort(), [['claude-code', 1], ['cursor', 1]]);
  assert.deepEqual((await a.groupCount({ session_id: NASTY }, ['severity', 'day']))[0], { key: { severity: 'HIGH', day: Math.trunc((T0 + 10) / DAY) * DAY }, count: 1 });
  assert.deepEqual([...(await a.policyHits(T0)).entries()].sort(), [['p1', 2], ['p2', 1]]);
  assert.deepEqual(await a.gateStats(['d1', 'd2'], T0), { n: 2, denied: 1 });
  assert.deepEqual(await a.gateStats([], T0), { n: 0, denied: 0 });
  assert.equal(await a.ping(), true);

  // tenant scoping is the store's job
  assert.equal(await b.countEvents({}), 0);
  assert.equal(await b.getEvent('f1'), null);
  assert.equal((await b.queryEvents({})).items.length, 0);
  assert.equal(await b.appendCounted([ev({ event_id: 'f1', timestamp: T0 + 10, session_id: 'tb' })]), 1, 'the same event id in another tenant is a different event');
  assert.equal((await a.getEvent('f1'))?.session_id, NASTY, 'and does not overwrite tenant a');
  assert.deepEqual(await b.policyHits(T0), new Map());
}

test('clickhouse adapter against the fake: the EventStore conformance suite', async () => {
  const ch = await fakeClickHouse();
  try {
    const mk = (tenant: string) => clickhouseEventStore({ url: ch.url, tenantId: tenant, ttlDays: 90 });
    await mk('x').ensureSchema();
    await conformance(mk);
    // values only ever travel as typed parameters: none of the awkward strings is in any SQL text
    for (const l of ch.log) for (const s of ['quoted', 'OR 1=1', 'back\\slash', 'ünïcode', 'rm -rf', 'd1']) assert.ok(!l.sql.includes(s), `${s} must not be inlined in: ${l.sql.slice(0, 120)}`);
  } finally { await ch.close(); }
});

test('clickhouse adapter: DDL has daily partitions and no TTL; retention is server-driven and skips held users and devices', async () => {
  const ch = await fakeClickHouse();
  try {
    const mk = (tenant: string) => clickhouseEventStore({ url: ch.url, tenantId: tenant, ttlDays: 30 });
    await mk('t_a').ensureSchema();
    assert.match(ch.ddl[0]!, /PARTITION BY toYYYYMMDD\(toDateTime\(intDiv\(ts, 1000\)\)\)/);
    assert.match(ch.ddl[0]!, /ORDER BY \(tenant_id, ts, event_id\)/);
    assert.ok(!ch.ddl.some((d) => /^\s*TTL |\nTTL |MODIFY TTL/m.test(d)), 'a TTL would delete behind a legal hold');
    assert.equal(ch.ddl.at(-1), 'ALTER TABLE events REMOVE TTL', 'a table made by an earlier version loses its TTL');
    const a = mk('t_a'), b = mk('t_b');
    await a.appendCounted([
      ev({ event_id: 'old', timestamp: T0 - 40 * DAY }), ev({ event_id: 'old-held-user', timestamp: T0 - 40 * DAY, user_id: 'u_held' } as never),
      ev({ event_id: 'old-held-dev', timestamp: T0 - 40 * DAY, device_id: 'd_held' } as never), ev({ event_id: 'new', timestamp: T0 - 2 * DAY }),
    ]);
    await b.appendCounted([ev({ event_id: 'b-old', timestamp: T0 - 40 * DAY })]);
    assert.deepEqual(ch.partitions(), ['20251201', '20260108'], 'one partition per day');
    await a.deleteExpired(T0 - 30 * DAY, { users: ['u_held'], devices: ['d_held'] });
    const left = (await a.queryEvents({ limit: 100 })).items.map((e) => e.event_id).sort();
    assert.deepEqual(left, ['new', 'old-held-dev', 'old-held-user'], 'only the unheld expired event is gone');
    assert.equal(await b.countEvents({}), 1, "another tenant's events are not touched");
    await a.deleteExpired(T0 - 30 * DAY, { users: [], devices: [] });
    assert.deepEqual((await a.queryEvents({ limit: 100 })).items.map((e) => e.event_id), ['new'], 'after release everything past retention goes');
    assert.throws(() => clickhouseEventStore({ url: ch.url, tenantId: 't', ttlDays: 0 }), /ttlDays/);
    assert.throws(() => clickhouseEventStore({ url: ch.url, tenantId: 't', ttlDays: 5, table: 'events; DROP TABLE x' }), /identifiers/);
    // values only travel as typed parameters here too
    for (const l of ch.log.filter((x) => /DELETE/.test(x.sql))) assert.ok(!l.sql.includes('u_held') && !l.sql.includes('d_held'), l.sql);
  } finally { await ch.close(); }
});

test('clickhouse adapter: inserts are batched, the duplicate check is windowed to the batch, errors and credentials', async () => {
  const ch = await fakeClickHouse({ user: 'ct', password: 'pw-for-test' });
  try {
    const mk = (o: object = {}) => clickhouseEventStore({ url: ch.url, tenantId: 't_a', ttlDays: 90, user: 'ct', password: 'pw-for-test', batchRows: 100, ...o });
    const s = mk();
    await s.ensureSchema();
    const many = Array.from({ length: 250 }, (_, i) => ev({ event_id: `b${i}`, timestamp: T0 + i }));
    assert.equal(await s.appendCounted(many), 250);
    const inserts = ch.log.filter((l) => l.sql.startsWith('INSERT'));
    assert.equal(inserts.length, 3, '250 rows at 100 per batch is three INSERTs');
    assert.ok(ch.log.every((l) => l.user === 'ct'), 'credentials travel in headers, never in the URL');
    const probe = ch.log.filter((l) => l.sql.startsWith('SELECT event_id'));
    assert.equal(probe.length, 3);
    assert.ok(probe.every((l) => /ts >= \{p\d+:Int64\} AND ts <= \{p\d+:Int64\}/.test(l.sql)), 'duplicate probe is limited to the batch time window');
    assert.equal(ch.rows.length, 250);
    assert.equal(await s.appendCounted(many), 0);
    assert.equal(ch.log.filter((l) => l.sql.startsWith('INSERT')).length, 3, 'a full replay inserts nothing');
    // a full default-size batch: its 5000 ids go in the multipart body, never in the URL
    const full = clickhouseEventStore({ url: ch.url, tenantId: 't_big', ttlDays: 90, user: 'ct', password: 'pw-for-test' });
    const mark = ch.log.length;
    assert.equal(await full.appendCounted(Array.from({ length: 5000 }, (_, i) => ev({ event_id: `big-${i.toString().padStart(5, '0')}-${'z'.repeat(30)}`, timestamp: T0 + i }))), 5000);
    assert.equal(ch.log.slice(mark).filter((l) => l.sql.startsWith('INSERT')).length, 1, 'one INSERT for 5000 rows');
    assert.ok(ch.log.every((l) => l.url.length < 400), 'no request line carries values');
    assert.ok(ch.log.some((l) => l.sql.startsWith('SELECT event_id') && Object.values(l.params).some((v) => v.length > 100_000)), 'the id list travelled as a parameter field');
    // wrong password: the server's refusal surfaces as an error that does not echo SQL or values
    await assert.rejects(mk({ password: 'nope' }).countEvents({ session_id: 'secret-session' }), (e: any) => e instanceof ClickHouseError && e.status === 516 && !/secret-session/.test(e.message));
    // an unreachable server is an error, not an empty result
    const dead = clickhouseEventStore({ url: 'http://127.0.0.1:1', tenantId: 't', ttlDays: 5 });
    await assert.rejects(dead.countEvents({}));
    assert.equal(await dead.ping(), false);
    assert.equal(encodeCursor(1, 'a').length > 0, true);
  } finally { await ch.close(); }
});

test('server config: storage.events picks the backend; ClickHouse needs a URL and plain http only on localhost', () => {
  assert.equal(serverConfigSchema.parse({}).storage.events, 'postgres');
  assert.equal(serverConfigSchema.parse({ storage: { events: 'clickhouse', clickhouse_url: 'https://ch.example:8443' } }).storage.events, 'clickhouse');
  assert.throws(() => serverConfigSchema.parse({ storage: { events: 'clickhouse' } }), /clickhouse_url/);
  assert.throws(() => serverConfigSchema.parse({ storage: { clickhouse_url: 'http://ch.example:8123' } }), /https/);
  assert.throws(() => serverConfigSchema.parse({ storage: { events: 'duckdb' } }));
  assert.ok(serverConfigSchema.parse({ storage: { clickhouse_url: 'http://127.0.0.1:8123' } }));
});

test('fleet server with storage.events: clickhouse: ingest, list, get, query, policy hits and rollout block rates use ClickHouse, not Postgres', async () => {
  const ch = await fakeClickHouse();
  const fx = await fixture({ storage: { events: 'clickhouse', clickhouse_url: ch.url }, limits: { query_max_rows: 1000 } });
  try {
    assert.match(ch.ddl[0]!, /PARTITION BY/, 'schema created at start (no table TTL: retention is server-driven)');
    const a = fx.tenants.a;
    const admin = await fx.user(a, ['owner'], 'u_admin');
    const dev = await fx.device(a);
    const other = await fx.device(a);
    const now = fx.clock.now;
    const batch = (device_seq: number, events: AgentEvent[]) => fx.api('POST', '/v2/ingest/events', { device: dev, body: { batch_id: `batch-${device_seq}-${'x'.repeat(10)}`, device_seq, events }, idem: `batch-${device_seq}-${'x'.repeat(10)}` });
    const gate = (id: string, decision: 'allow' | 'deny', policy: string) => ev({ event_id: id, timestamp: now - 1000, event_type: 'gate_decision', decision, source: 'engine', payload: { policy_ids: [policy] } });
    const evs = [gate('g1', 'deny', 'pol-a'), gate('g2', 'allow', 'pol-a'), ev({ event_id: 'plain', timestamp: now - 500, summary: 'x' } as never)];
    const r = await batch(1, evs);
    assert.equal(r.status, 200, JSON.stringify(r.body));
    assert.equal(r.body.accepted, 3);
    const replay = await batch(1, evs);
    assert.equal(replay.headers['idempotent-replay'], 'true', 'same Idempotency-Key and body replays the first answer');
    const again = await fx.api('POST', '/v2/ingest/events', { device: dev, body: { batch_id: 'batch-9-xxxxxxxxxx', device_seq: 2, events: evs }, idem: 'batch-9-xxxxxxxxxx' });
    assert.equal(again.body.duplicates, 3, 'a resent event is a duplicate, not stored twice');
    assert.equal(ch.rows.length, 3);
    assert.equal(await fx.db.tx(a, (q) => q('SELECT count(*)::int AS n FROM events')).then((x) => x[0]!.n), 0, 'nothing in the Postgres events table');
    const row = ch.rows.find((x) => x.event_id === 'g1')!;
    assert.equal(row.tenant_id, a);
    assert.equal(row.device_id, dev.device_id, 'identity comes from the certificate');

    const list = await fx.api('GET', '/v2/events?limit=2', { token: admin.token });
    assert.equal(list.status, 200, JSON.stringify(list.body));
    assert.equal(list.body.items.length, 2);
    const page2 = await fx.api('GET', `/v2/events?limit=2&cursor=${encodeURIComponent(list.body.next_cursor)}`, { token: admin.token });
    assert.equal(page2.body.items.length, 1);
    assert.equal(page2.body.next_cursor, null);
    assert.equal((await fx.api('GET', '/v2/events?cursor=garbage', { token: admin.token })).status, 400);
    assert.equal((await fx.api('GET', '/v2/events/g1', { token: admin.token })).body.event_id, 'g1');
    assert.equal((await fx.api('GET', '/v2/events/missing', { token: admin.token })).status, 404);
    // another tenant sees nothing, and cannot fetch by id
    const bAdmin = await fx.user(fx.tenants.b, ['owner']);
    assert.equal((await fx.api('GET', '/v2/events/g1', { token: bAdmin.token })).status, 404);
    assert.equal((await fx.api('GET', '/v2/events', { token: bAdmin.token })).body.items.length, 0);

    const qr = await fx.api('POST', '/v2/query', { token: admin.token, body: { from: now - DAY, to: now + 1000, filters: { event_types: ['gate_decision'], decision: 'deny' } } });
    assert.equal(qr.status, 200, JSON.stringify(qr.body));
    assert.deepEqual(qr.body.items.map((e: any) => e.event_id), ['g1']);
    assert.equal(qr.body.scanned_rows, 1);
    const grp = await fx.api('POST', '/v2/query', { token: admin.token, body: { from: now - DAY, to: now + 1000, group_by: ['event_type'] } });
    assert.deepEqual(grp.body.buckets.map((x: any) => [x.key.event_type, x.count]).sort(), [['gate_decision', 2], ['tool_call', 1]]);
    // cost guard: a scan above limits.query_max_rows needs confirm_large
    await fx.srv.app.services.clickhouse(a).appendCounted(Array.from({ length: 1100 }, (_, i) => ev({ event_id: `bulk${i}`, timestamp: now - 5000 + (i % 100), session_id: 'bulk' })));
    const big = await fx.api('POST', '/v2/query', { token: admin.token, body: { from: now - DAY, to: now + 1000 } });
    assert.equal(big.status, 422);
    assert.equal(big.body.error.code, 'query_too_large');
    assert.equal((await fx.api('POST', '/v2/query', { token: admin.token, body: { from: now - DAY, to: now + 1000, confirm_large: true } })).status, 200);
    ch.rows.splice(0, ch.rows.length, ...ch.rows.filter((r) => r.session_id !== 'bulk'));
    // visibility: a user scoped to a device group sees only that group's devices' events
    await fx.db.tx(a, (q) => q(`UPDATE devices SET groups = '["grp"]' WHERE device_id = $1`, [dev.device_id]));
    const scoped = await fx.user(a, [], 'u_scoped');
    await fx.db.tx(a, (q) => q(`INSERT INTO role_bindings (binding_id, subject, role, scope_type, scope_id, created_by, created_at) VALUES ('rb_s','user:u_scoped','analyst','device_group','grp','test',$1)`, [now]));
    assert.equal((await fx.api('GET', '/v2/events', { token: scoped.token })).body.items.length, 3);
    await fx.db.tx(a, (q) => q(`UPDATE devices SET groups = '[]' WHERE device_id = $1`, [dev.device_id]));
    await fx.db.tx(a, (q) => q(`UPDATE devices SET groups = '["grp"]' WHERE device_id = $1`, [other.device_id]));
    assert.equal((await fx.api('GET', '/v2/events', { token: scoped.token })).body.items.length, 0, 'events of devices outside the scope are invisible');
    assert.equal((await fx.api('GET', '/v2/events/g1', { token: scoped.token })).status, 404);
    assert.equal((await fx.api('GET', `/v2/events?device=${dev.device_id}`, { token: scoped.token })).body.items.length, 0, 'a device filter cannot widen the scope');

    // policy hits come from ClickHouse
    const yaml = (id: string) => `apiVersion: cortextrace.io/v2\nkind: Policy\nmetadata: { id: ${id}, name: ${id} }\nspec: { mode: enforce, decision: deny, match: { action: [command] } }\n`;
    assert.equal((await fx.api('POST', '/v2/policies', { token: admin.token, body: { yaml: yaml('pol-a'), comment: 'c' } })).status, 201);
    const pols = await fx.api('GET', '/v2/policies', { token: admin.token });
    assert.equal(pols.body.items.find((p: any) => p.policy_id === 'pol-a').hits_24h, 2);
    // readyz reports ClickHouse
    const ready = await fx.api('GET', '/readyz', { idem: false });
    assert.equal(ready.body.checks.clickhouse, true);
    await ch.close();
    const down = await fx.api('GET', '/readyz', { idem: false });
    assert.equal(down.status, 503);
    assert.equal(down.body.checks.clickhouse, false);
  } finally { await fx.close(); await ch.close().catch(() => {}); }
});

test('fleet server with ClickHouse events: a block-rate spike in the canary still rolls back automatically', async () => {
  const ch = await fakeClickHouse();
  const fx = await fixture({ storage: { events: 'clickhouse', clickhouse_url: ch.url } });
  try {
    const a = fx.tenants.a;
    const admin = await fx.user(a, ['owner'], 'u_admin');
    const dev = await fx.device(a);
    const yaml = `apiVersion: cortextrace.io/v2
kind: Policy
metadata: { id: p1, name: p1 }
spec: { mode: enforce, decision: deny, match: { action: [command] } }
`;
    await fx.api('POST', '/v2/policies', { token: admin.token, body: { yaml, comment: 'c' } });
    const build = async (comment: string) => (await fx.api('POST', '/v2/bundles/build', { token: admin.token, body: { scope: { type: 'tenant', id: 'all' }, priority: 1, comment } })).body;
    const gate = (decision: 'allow' | 'deny', ts: number) => ev({ timestamp: ts, event_type: 'gate_decision', decision, source: 'engine' });
    const send = async (events: AgentEvent[], seq: number) => {
      const id = `rollout-batch-${seq}-${'y'.repeat(10)}`;
      assert.equal((await fx.api('POST', '/v2/ingest/events', { device: dev, body: { batch_id: id, device_seq: seq, events }, idem: id })).status, 200);
    };
    const b1 = await build('v1');
    await fx.api('POST', `/v2/bundles/${b1.bundle_id}/rollout`, { token: admin.token, body: { stages: [{ percent: 100 }] } });
    await send(Array.from({ length: 100 }, (_, i) => gate(i < 2 ? 'deny' : 'allow', fx.clock.now - 3600_000 + i)), 1);
    fx.clock.now += 700_000;
    await fx.db.tx(a, (q) => q('UPDATE devices SET last_seen = $1', [fx.clock.now]));
    await fx.api('POST', '/v2/devices/self/bundle-state', { device: dev, body: { states: [{ bundle_sha256: b1.sha256, sequence: 1, applied_at: fx.clock.now, error: null }] } });
    await fx.srv.tick();
    assert.equal((await fx.api('GET', `/v2/bundles/${b1.bundle_id}/status`, { token: admin.token })).body.status, 'active');
    const b2 = await build('v2 stricter');
    assert.equal((await fx.api('POST', `/v2/bundles/${b2.bundle_id}/rollout`, { token: admin.token, body: { stages: [{ percent: 100 }], auto_rollback_multiplier: 3 } })).status, 200);
    assert.equal((await fx.api('GET', `/v2/bundles/${b2.bundle_id}/status`, { token: admin.token })).body.baseline_block_rate, 0.02, 'baseline read from ClickHouse');
    await send(Array.from({ length: 50 }, (_, i) => gate(i < 20 ? 'deny' : 'allow', fx.clock.now + 10 + i)), 2);
    fx.clock.now += 1000;
    await fx.srv.tick();
    assert.equal((await fx.api('GET', `/v2/bundles/${b2.bundle_id}/status`, { token: admin.token })).body.status, 'rolled_back');
    assert.equal((await fx.api('GET', '/v2/audit?action=bundle.auto_rolled_back', { token: admin.token })).body.items.length, 1);
  } finally { await fx.close(); await ch.close(); }
});

// ---------- the real thing: only skipped when there is no ClickHouse to talk to ----------
test('clickhouse adapter against a real ClickHouse (set CLICKHOUSE_URL; see docs/V2_MANUAL_CHECKS.md)', { skip: process.env.CLICKHOUSE_URL ? false : 'CLICKHOUSE_URL is not set' }, async () => {
  const url = process.env.CLICKHOUSE_URL!;
  const table = `ct_test_${Date.now().toString(36)}`;
  const opts = { url, database: process.env.CLICKHOUSE_DATABASE ?? 'default', user: process.env.CLICKHOUSE_USER, password: process.env.CLICKHOUSE_PASSWORD, table, ttlDays: 3650 };
  const mk = (tenant: string) => clickhouseEventStore({ ...opts, tenantId: tenant });
  await mk('x').ensureSchema();
  try {
    await conformance(mk);
  } finally {
    const headers: Record<string, string> = {};
    if (opts.user) headers['x-clickhouse-user'] = opts.user;
    if (opts.password) headers['x-clickhouse-key'] = opts.password;
    await fetch(`${url.replace(/\/$/, '')}/?database=${opts.database}`, { method: 'POST', headers, body: `DROP TABLE IF EXISTS ${table}` });
  }
});

test('clickhouse adapter: a connection the server dropped while idle is retried once on a fresh one, a second failure is reported', async () => {
  const ch = await fakeClickHouse();
  try {
    const s = clickhouseEventStore({ url: ch.url, tenantId: 't_a', ttlDays: 30 });
    await s.ensureSchema();
    await s.appendCounted([ev({ event_id: 'old', timestamp: T0 - 40 * DAY }), ev({ event_id: 'new', timestamp: T0 })]);
    ch.dropNext(1);
    await s.deleteExpired(T0 - 30 * DAY, { users: [], devices: [] }); // the first attempt is reset, the retry goes through
    assert.deepEqual((await s.queryEvents({ limit: 10 })).items.map((e) => e.event_id), ['new']);
    ch.dropNext(2);
    await assert.rejects(s.countEvents({}), (e: Error) => /ClickHouse unreachable: (ECONNRESET|UND_ERR_SOCKET|EPIPE)/.test(e.message));
    ch.dropNext(0);
    assert.equal(await s.countEvents({}), 1, 'and it recovers');
  } finally { await ch.close(); }
});
