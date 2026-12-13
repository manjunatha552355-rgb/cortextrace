// WS-C: Postgres storage (items 20, 21) on PGlite: migrations, row-level security, ConfigStore and EventStore contracts.
import test from 'node:test';
import assert from 'node:assert/strict';
import { Db, pgDriver, pgParams, startAlone, MIGRATIONS, DOWN_MIGRATIONS, TENANT_TABLES } from '../server/db.ts';
import { testDriver } from './wsc-fixture.ts';
import { pgConfigStore } from '../server/storage/pg-config-store.ts';
import { pgEventStore } from '../server/storage/pg-event-store.ts';
import { makeEvent } from '../src/core/schema.ts';
import { parsePolicies } from '../src/gate/policy.ts';
import type { ConfigStore, EventStore } from '../src/contracts/storage.ts';

export async function testDb() {
  const db = new Db(await testDriver());
  await db.migrate();
  for (const t of ['t_a', 't_b']) await db.tx('', (q) => q('SELECT ct_create_tenant($1, $2, $3, NULL, $4, $5)', [t, t, 'eu', {}, Date.now()]));
  return db;
}

test('start: servers that start together take turns, and a database that is not up is waited for, not a wrong password', async () => {
  const url = process.env.CORTEXTRACE_TEST_POSTGRES;
  let calls = 0;
  const conn = { query: async () => ({ rows: [] }), exec: async () => {}, release: () => {} };
  const late = { acquire: async () => { if (++calls < 2) throw Object.assign(new Error('x'), { code: 'ECONNREFUSED' }); return conn; }, close: async () => {} };
  assert.equal(await startAlone(late, async () => 'up'), 'up');
  await assert.rejects(startAlone({ ...late, acquire: async () => { throw Object.assign(new Error('password'), { code: '28P01' }); } }, async () => 'x'), /password/);
  await assert.rejects(startAlone({ ...late, acquire: async () => { throw Object.assign(new Error('refused'), { code: 'ECONNREFUSED' }); } }, async () => 'x', 0), /refused/);
  if (!url) return; // the lock itself needs two connections: CI job fleet-postgres
  const a = await pgDriver(url, 2), b = await pgDriver(url, 2);
  const seen: string[] = [];
  const work = (n: string) => async () => { seen.push(`${n} in`); await new Promise((r) => setTimeout(r, 200)); seen.push(`${n} out`); };
  await Promise.all([startAlone(a, work('a')), startAlone(b, work('b'))]);
  assert.equal(seen[0]!.replace('in', 'out'), seen[1], 'the second one waited');
  await a.close(); await b.close();
});

const YAML = `apiVersion: cortextrace.io/v2
kind: Policy
metadata: { id: p1, name: P1 }
spec: { mode: dry_run, decision: deny, match: { action: [command] } }
`;

test('storage: the pg driver sends an array as JSON, and as a Postgres array only where the statement asks for one', () => {
  const a = ['x', 'y'];
  assert.deepEqual(pgParams('INSERT INTO t (tags, n) VALUES ($1, $2)', [a, 3]), ['["x","y"]', 3]);
  assert.deepEqual(pgParams('SELECT 1 WHERE a = ANY($1) AND b <> ALL( $2 ) AND tags ?| $3::text[] AND g ?| $4 AND j = $10', [a, a, a, a, 0, 0, 0, 0, 0, a]), [a, a, a, a, 0, 0, 0, 0, 0,'["x","y"]']);
  assert.equal(pgParams('SELECT 1'), undefined);
});

test('storage: every tenant table has RLS forced, and tenant A cannot read, write or update tenant B rows', async () => {
  const db = await testDb();
  try {
    const forced = await db.tx('', (q) => q<{ relname: string; relrowsecurity: boolean; relforcerowsecurity: boolean }>(
      `SELECT relname, relrowsecurity, relforcerowsecurity FROM pg_class WHERE relname = ANY($1)`, [[...TENANT_TABLES]]));
    assert.equal(forced.length, TENANT_TABLES.length);
    assert.ok(forced.every((r) => r.relrowsecurity && r.relforcerowsecurity));
    await db.tx('t_a', (q) => q(`INSERT INTO kv (key, value) VALUES ('k', 'a-secret')`));
    assert.deepEqual(await db.tx('t_b', (q) => q('SELECT * FROM kv')), []);
    assert.equal((await db.tx('t_b', (q) => q(`UPDATE kv SET value = 'x' RETURNING key`))).length, 0);
    await assert.rejects(db.tx('t_b', (q) => q(`INSERT INTO kv (tenant_id, key, value) VALUES ('t_a', 'k2', 'forged')`)), /row-level security/);
    // the application role cannot switch RLS off
    await assert.rejects(db.tx('t_b', (q) => q('ALTER TABLE kv DISABLE ROW LEVEL SECURITY')), /must be owner|permission/);
    await assert.rejects(db.tx('t_b', async (q) => { await q(`SELECT set_config('row_security', 'off', true)`); return q('SELECT * FROM kv'); }), /row-level security/);
    // audit log is append-only for the app role
    await assert.rejects(db.tx('t_a', (q) => q('DELETE FROM audit_log')), /permission denied/);
  } finally { await db.close(); }
});

test('storage: migrations are reversible', async () => {
  const db = await testDb();
  try {
    assert.equal(DOWN_MIGRATIONS.length, MIGRATIONS.length);
    const c = await db.driver.acquire();
    try { for (const d of [...DOWN_MIGRATIONS].reverse()) await c.exec(d); } finally { c.release(); }
    await db.migrate();
    const c2 = await db.driver.acquire();
    try { assert.equal((await c2.query('SELECT count(*)::int AS n FROM ct_migrations')).rows[0].n, MIGRATIONS.length); } finally { c2.release(); }
  } finally { await db.close(); }
});

test('contract 4: pgConfigStore and pgEventStore implement the storage interfaces, tenant-scoped', async () => {
  const db = await testDb();
  try {
    await db.tx('t_a', async (q) => {
      const config = pgConfigStore(q, 't_a') satisfies ConfigStore;
      await config.updateSettings({ gate: { timeout_s: 60 } }, { actor: { type: 'user', id: 'me', role: 'admin', via: 'test' } });
      assert.equal((await config.getSettings()).gate.timeout_s, 60);
      await assert.rejects(async () => config.updateSettings({ features: { gate: false } }, { actor: { type: 'user', id: 'me', role: 'analyst', via: 'test' } }), /admin_required/);
      const [saved] = await config.savePolicyVersions([{ policy: parsePolicies(YAML).policies[0]!, yaml: YAML }], 'first', 'me');
      assert.deepEqual(saved, { policy_id: 'p1', version: 1 });
      assert.equal((await config.getPolicyVersion('p1'))?.yaml, YAML);
      assert.ok((await config.listPolicies()).some((p) => p.policy_id === 'p1' && p.integrity_ok));
      const e = await config.appendAudit({ actor: { type: 'system', id: 't' }, action: 'test.contract', category: 'system', target: 'storage' });
      assert.equal((await config.auditHead()).seq, e.seq);
      assert.equal(e.seq, 2, 'the settings change was audited first');
      assert.equal((await config.listAudit({ action: 'test.contract' })).entries.length, 1);
      await config.kvSet('k', 'v');
      assert.equal(await config.kvGet('k'), 'v');

      const events = pgEventStore(q) satisfies EventStore;
      const batch = Array.from({ length: 5 }, (_, i) => makeEvent({ event_type: 'tool_call', source: 'api', session_id: 's1', timestamp: 1000 + i, payload: { tool_name: 'x' } }));
      await events.appendEvents(batch);
      await events.appendEvents(batch);
      assert.equal(await events.countEvents({ session_id: 's1' }), 5);
      const p1 = await events.queryEvents({ session_id: 's1', limit: 3 });
      const p2 = await events.queryEvents({ session_id: 's1', limit: 3, cursor: p1.next_cursor });
      assert.equal(p2.next_cursor, null);
      assert.equal(new Set([...p1.items, ...p2.items].map((x) => x.event_id)).size, 5);
      assert.equal((await events.getEvent(batch[0]!.event_id))?.event_id, batch[0]!.event_id);
    });
    await db.tx('t_b', async (q) => {
      assert.equal((await pgConfigStore(q, 't_b').auditHead()).seq, 0, 'separate chain per tenant');
      assert.equal(await pgEventStore(q).countEvents({}), 0);
      assert.equal((await pgConfigStore(q, 't_b').getSettings()).gate.timeout_s, 120);
    });
  } finally { await db.close(); }
});
