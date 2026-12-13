// WS-C item 21: the retention job archives to the BlobStore, verifies, then deletes (never delete first).
import test from 'node:test';
import assert from 'node:assert/strict';
import { fixture } from './wsc-fixture.ts';
import { readArchive } from '../server/archive.ts';
import { makeEvent } from '../src/core/schema.ts';

const DAY = 86_400_000;
async function seed(fx: Awaited<ReturnType<typeof fixture>>, tenant: string, n: number, ageDays: number) {
  const evs = Array.from({ length: n }, (_, i) => ({ ...makeEvent({ event_type: 'agent_started', source: 'engine', agent_type: 'claude-code', adapter_id: 'claude-code', session_id: 's', severity: 'INFO', payload: {}, timestamp: fx.clock.now - ageDays * DAY + i } as never), tenant_id: tenant, device_id: null }));
  await fx.db.tx(tenant, async (q) => { for (const e of evs) await q('INSERT INTO events (event_id, ts, device_id, user_id, agent_type, session_id, event_type, sev, summary, doc) VALUES ($1,$2,NULL,NULL,$3,$4,$5,0,$6,$7)', [e.event_id, e.timestamp, e.agent_type, e.session_id, e.event_type, 'x', JSON.stringify(e)]); });
  return evs;
}
const count = (fx: Awaited<ReturnType<typeof fixture>>, tenant: string) => fx.db.tx(tenant, async (q) => Number((await q('SELECT count(*)::int AS n FROM events'))[0]!.n));

test('retention: expired events are exported, verified and only then deleted; the archive restores; recent events stay', async () => {
  const fx = await fixture();
  try {
    const old = await seed(fx, fx.tenants.a, 30, 100);
    await seed(fx, fx.tenants.a, 5, 1);
    await seed(fx, fx.tenants.b, 3, 100);
    await fx.srv.tick(fx.clock.now);
    assert.equal(await count(fx, fx.tenants.a), 5);
    assert.equal(await count(fx, fx.tenants.b), 0, 'every tenant is processed');
    const keys = [...fx.blobs.m.keys()].filter((k) => k.startsWith('archive/t_a/'));
    assert.equal(keys.length, 1);
    assert.match(keys[0]!, /^archive\/t_a\/events\/\d{4}-\d{2}-\d{2}\//);
    assert.ok(!fx.blobs.m.get(keys[0]!)!.data.toString().includes('agent_started'), 'sealed, not readable from the object store');
    const docs = await readArchive(fx.db, fx.srv.tenancy, fx.blobs, fx.tenants.a, keys[0]!);
    assert.deepEqual(docs.map((d) => d.event_id).sort(), old.map((e) => e.event_id).sort());
    const admin = await fx.user(fx.tenants.a, ['auditor'], 'u_aud');
    const a = await fx.api('GET', '/v2/audit?action=retention.archived', { token: admin.token });
    assert.equal(a.body.items.length, 1);
    assert.equal(a.body.items[0].after.count, 30);
    assert.equal(a.body.items[0].after.key, keys[0]);
    // idempotent: a second pass has nothing to do
    await fx.srv.tick(fx.clock.now);
    assert.equal([...fx.blobs.m.keys()].filter((k) => k.startsWith('archive/t_a/')).length, 1);
  } finally { await fx.close(); }
});

test('retention: when verification fails nothing is deleted, the failure is audited, and the next pass succeeds', async () => {
  const fx = await fixture();
  try {
    await seed(fx, fx.tenants.a, 10, 100);
    const good = fx.blobs.get.bind(fx.blobs);
    // the store returns damaged bytes on read-back
    fx.blobs.get = (k: string) => { const r = good(k); return r ? { ...r, data: Buffer.from(r.data.toString().slice(0, -4) + 'AAAA') } : r; };
    await fx.srv.tick(fx.clock.now);
    assert.equal(await count(fx, fx.tenants.a), 10, 'no row deleted without a verified archive');
    const admin = await fx.user(fx.tenants.a, ['auditor'], 'u_aud');
    assert.equal((await fx.api('GET', '/v2/audit?action=retention.archive_failed', { token: admin.token })).body.items.length, 1);
    fx.blobs.get = good;
    await fx.srv.tick(fx.clock.now);
    assert.equal(await count(fx, fx.tenants.a), 0);
  } finally { await fx.close(); }
});

test('retention: archives expire after archive_days', async () => {
  const fx = await fixture({ retention: { archive_days: 30 } });
  try {
    await seed(fx, fx.tenants.a, 4, 100);
    await fx.srv.tick(fx.clock.now);
    assert.equal([...fx.blobs.m.keys()].filter((k) => k.startsWith('archive/t_a/')).length, 1);
    await fx.srv.tick(fx.clock.now + 29 * DAY);
    assert.equal([...fx.blobs.m.keys()].filter((k) => k.startsWith('archive/t_a/')).length, 1);
    await fx.srv.tick(fx.clock.now + 31 * DAY);
    assert.equal([...fx.blobs.m.keys()].filter((k) => k.startsWith('archive/t_a/')).length, 0);
  } finally { await fx.close(); }
});

test('retention: crypto-shredding the tenant makes its archive unreadable', async () => {
  const fx = await fixture();
  try {
    await seed(fx, fx.tenants.a, 4, 100);
    await fx.srv.tick(fx.clock.now);
    const key = [...fx.blobs.m.keys()].find((k) => k.startsWith('archive/t_a/'))!;
    await fx.srv.tenancy.shred(fx.db, fx.tenants.a);
    await assert.rejects(readArchive(fx.db, fx.srv.tenancy, fx.blobs, fx.tenants.a, key));
  } finally { await fx.close(); }
});

test('retention: with archiving off the old behaviour (delete) applies', async () => {
  const fx = await fixture({ retention: { archive_events: false } });
  try {
    await seed(fx, fx.tenants.a, 6, 100);
    await fx.srv.tick(fx.clock.now);
    assert.equal(await count(fx, fx.tenants.a), 0);
    // nothing is archived; the only blobs are the server's own daily backup (item 81), which has its own prefix
    assert.deepEqual([...fx.blobs.m.keys()].filter((k) => !k.startsWith('backup/')), []);
  } finally { await fx.close(); }
});
