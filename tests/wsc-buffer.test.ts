// WS-C item 17: the endpoint offline disk buffer (caps, oldest dropped first with a report, restart, flush without duplicates).
import test from 'node:test';
import assert from 'node:assert/strict';
import { readdirSync, writeFileSync } from 'node:fs';
import { OfflineBuffer, type DropReport } from '../src/fleet/buffer.ts';
import { FleetAgent } from '../src/fleet/agent.ts';
import { FleetClient } from '../src/fleet/client.ts';
import { fixture } from './wsc-fixture.ts';
import { tempDir } from './helpers.ts';
import { makeEvent } from '../src/core/schema.ts';

const ev = (n: number, ts = Date.now()) => makeEvent({ event_type: 'agent_started', source: 'engine', agent_type: 'claude-code', adapter_id: 'claude-code', session_id: 's', severity: 'INFO', payload: {}, timestamp: ts + n } as never);
const DEV = { hostname: 'laptop', os: 'linux' as const, os_version: '6', arch: 'x64', hardware_serial_sha256: null, engine_version: '2.0.0', sensor_version: null };

test('buffer: batches survive a restart, are sent oldest first and removed only on ack', () => {
  const t = tempDir();
  try {
    const a = new OfflineBuffer(`${t.dir}/b`);
    a.push({ batch_id: 'b1', device_seq: 1, events: [ev(1)] });
    a.push({ batch_id: 'b2', device_seq: 2, events: [ev(2), ev(3)] });
    const b = new OfflineBuffer(`${t.dir}/b`); // "restart"
    assert.equal(b.stats().batches, 2);
    assert.equal(b.stats().events, 3);
    assert.equal(b.peek()?.batch_id, 'b1');
    assert.equal(b.peek()?.batch_id, 'b1', 'peek does not remove');
    b.ack(1);
    assert.equal(b.peek()?.batch_id, 'b2');
    b.ack(2);
    assert.equal(b.peek(), null);
  } finally { t.cleanup(); }
});

test('buffer: over the size cap the OLDEST batches are dropped first and reported; the newest is always kept', () => {
  const t = tempDir();
  try {
    const drops: DropReport[] = [];
    const buf = new OfflineBuffer(`${t.dir}/b`, { max_bytes: 6000 });
    buf.onDrop = (r) => drops.push(r);
    for (let i = 1; i <= 8; i++) buf.push({ batch_id: `b${i}`, device_seq: i, events: [ev(i), ev(i + 100)] });
    const s = buf.stats();
    assert.ok(s.bytes <= 6000, `bytes ${s.bytes}`);
    assert.ok(drops.length > 0 && drops.every((d) => d.reason === 'size' && d.events > 0));
    assert.equal(buf.peek()?.device_seq, 9 - s.batches, 'what is left is the newest run of batches');
    assert.equal(s.dropped_events, drops.reduce((n, d) => n + d.events, 0));
    // the counters survive a restart
    assert.equal(new OfflineBuffer(`${t.dir}/b`, { max_bytes: 6000 }).stats().dropped_batches, s.dropped_batches);
    // one batch bigger than the cap is still kept (most recent evidence), nothing else is
    const small = new OfflineBuffer(`${t.dir}/c`, { max_bytes: 10 });
    small.push({ batch_id: 'x1', device_seq: 1, events: [ev(1)] });
    small.push({ batch_id: 'x2', device_seq: 2, events: [ev(2)] });
    assert.equal(small.stats().batches, 1);
    assert.equal(small.peek()?.device_seq, 2);
  } finally { t.cleanup(); }
});

test('buffer: batches older than 7 days are dropped (age cap) and reported with their oldest event time', () => {
  const t = tempDir();
  try {
    const clock = { now: Date.now() };
    const drops: DropReport[] = [];
    const buf = new OfflineBuffer(`${t.dir}/b`, { now: () => clock.now });
    buf.onDrop = (r) => drops.push(r);
    buf.push({ batch_id: 'old', device_seq: 1, events: [ev(1, clock.now)] });
    clock.now += 7 * 86_400_000 + 1000;
    buf.push({ batch_id: 'new', device_seq: 2, events: [ev(2, clock.now)] });
    assert.equal(drops.length, 1);
    assert.equal(drops[0]!.reason, 'age');
    assert.equal(drops[0]!.batches, 1);
    assert.equal(buf.peek()?.batch_id, 'new');
  } finally { t.cleanup(); }
});

test('buffer: a corrupt file is removed and reported, a leftover .tmp from a crash is ignored', () => {
  const t = tempDir();
  try {
    const buf = new OfflineBuffer(`${t.dir}/b`);
    buf.push({ batch_id: 'b1', device_seq: 1, events: [ev(1)] });
    buf.push({ batch_id: 'b2', device_seq: 2, events: [ev(2)] });
    writeFileSync(`${t.dir}/b/000000000001.json`, '{not json');
    writeFileSync(`${t.dir}/b/000000000003.json.tmp`, 'half a write');
    const drops: DropReport[] = [];
    const again = new OfflineBuffer(`${t.dir}/b`);
    again.onDrop = (r) => drops.push(r);
    assert.equal(again.peek()?.batch_id, 'b2', 'the corrupt first batch no longer blocks the queue');
    assert.equal(drops.length, 1);
    assert.ok(!readdirSync(`${t.dir}/b`).some((f) => f.endsWith('.tmp')));
  } finally { t.cleanup(); }
});

test('agent: offline events are buffered, nothing is lost, and the flush after reconnect leaves no duplicates', async () => {
  const fx = await fixture({ listen: { host: '127.0.0.1', port: 0 }, hostnames: ['localhost', '127.0.0.1'] });
  const l = await fx.srv.listen();
  const admin = await fx.user(fx.tenants.a, ['owner'], 'u_admin');
  const url = `https://127.0.0.1:${l.port}`;
  const t = tempDir();
  try {
    const tok = await fx.api('POST', '/v2/enrolment-tokens', { token: admin.token, body: { tags: [], mode: 'managed', max_uses: 1, expires_at: fx.clock.now + 3600_000 } });
    const c = await FleetClient.enrol(t.dir, { server_url: url, token: tok.body.token, ca_pem: fx.srv.pki.root.pem, device: DEV });
    const all: ReturnType<typeof ev>[] = [];
    const base = Date.now() - 100_000;
    const agent = new FleetAgent(c, { engineVersion: '2.0.0', tags: () => [], applyBundle: () => {}, runCommand: async () => ({ status: 'rejected', detail: '' }),
      readEvents: (from, limit) => all.filter((e) => e.timestamp >= from).slice(0, limit) });
    // outage: the server is unreachable
    c.state.server_url = 'https://127.0.0.1:9';
    for (let round = 0; round < 3; round++) {
      for (let i = 0; i < 4; i++) all.push(ev(round * 10 + i, base));
      await agent.tick();
      assert.equal(agent.online, false);
    }
    assert.ok(agent.offlineSince != null);
    assert.equal(agent.status().buffered.batches, 3);
    assert.equal(agent.status().buffered.events, 12);
    assert.equal(readdirSync(`${t.dir}/buffer`).filter((f) => f.endsWith('.json') && f !== 'meta.json').length, 3);
    // reconnect: all three batches flush, oldest first, exactly once
    c.state.server_url = url;
    await agent.tick();
    assert.equal(agent.lastError, null);
    assert.equal(agent.status().buffered.batches, 0);
    assert.equal(agent.offlineSince, null);
    const list = await fx.api('GET', '/v2/events?limit=100', { token: admin.token });
    assert.equal(list.body.items.length, 12);
    assert.equal(new Set(list.body.items.map((e: any) => e.event_id)).size, 12, 'no duplicates');
    // a second tick sends nothing new
    await agent.tick();
    assert.equal((await fx.api('GET', '/v2/events?limit=100', { token: admin.token })).body.items.length, 12);
  } finally { t.cleanup(); await l.close(); await fx.close(); }
});
