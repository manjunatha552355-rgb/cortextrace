// WS-C governance records on the server (decisions WSC-31, WSC-32): pinned governance key and consent signatures,
// escalations, backup runs, legal holds and the retention they pause (items 77, 79, 81).
import test from 'node:test';
import assert from 'node:assert/strict';
import { mkdtempSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { fixture, type Fixture, type Dev } from './wsc-fixture.ts';
import { KeyVault } from '../src/governance/keys.ts';
import { canonical } from '../src/storage/audit.ts';

const DAY = 86_400_000;
const dirs: string[] = [];
const vault = () => { const d = mkdtempSync(join(tmpdir(), 'ct-gov-')); dirs.push(d); return new KeyVault(d); };
test.after(() => { for (const d of dirs) rmSync(d, { recursive: true, force: true }); });

const unsigned = (o: Record<string, unknown> = {}) => ({ consent_id: 'c_1', user_id: 'u_1', notice_version: '1.0', notice_sha256: 'a'.repeat(64), language: 'en', choices: { baseline: true }, status: 'given', method: 'click', given_at: 1, withdrawn_at: null, app_version: '2.0.0', shared_comment: null, ...o });
const signed = (v: KeyVault, o: Record<string, unknown> = {}) => { const r = unsigned(o); return { ...r, device_signature: v.sign(canonical(r)) }; };
const pin = (fx: Fixture, dev: Dev, v: KeyVault) => fx.api('POST', '/v2/devices/self/governance-key', { device: dev, body: { public_key_pem: v.publicKeyPem() } });
const actions = async (fx: Fixture, token: string): Promise<string[]> => (await fx.api('GET', '/v2/audit?limit=200', { token })).body.items.map((e: any) => e.action as string);

// ---------- consent signatures ----------
test('consent: verified against the key the device pinned; tampered, foreign and unpinned records are refused and audited', async () => {
  const fx = await fixture();
  try {
    const a = fx.tenants.a;
    const auditor = await fx.user(a, ['auditor']);
    const d1 = await fx.device(a);
    const d2 = await fx.device(a);
    const v1 = vault(), v2 = vault();
    const ship = (dev: Dev, body: unknown) => fx.api('POST', '/v2/devices/self/consents', { device: dev, body });

    assert.equal((await ship(d1, signed(v1))).status, 409, 'no pinned key yet');
    const p = await pin(fx, d1, v1);
    assert.equal(p.status, 200, JSON.stringify(p.body));
    assert.equal((await pin(fx, d1, v1)).status, 200, 'the same key again is fine');
    assert.equal((await pin(fx, d1, v2)).status, 409, 'a different key later is refused');
    assert.equal((await fx.api('POST', '/v2/devices/self/governance-key', { device: d1, body: { public_key_pem: '-----BEGIN PUBLIC KEY-----\nAAAA\n-----END PUBLIC KEY-----' } })).status, 422);

    assert.equal((await ship(d1, signed(v1))).status, 201, 'valid');
    const tampered = { ...signed(v1, { consent_id: 'c_2' }), choices: { baseline: false } };
    const t = await ship(d1, tampered);
    assert.equal(t.status, 403, JSON.stringify(t.body));
    // another device's key: d2 pins its own key and ships a record signed with d1's key
    await pin(fx, d2, v2);
    assert.equal((await ship(d2, signed(v1, { consent_id: 'c_3' }))).status, 403, 'signed by another device');
    assert.equal((await ship(d2, signed(v2, { consent_id: 'c_3' }))).status, 201);

    const list = (await fx.api('GET', '/v2/consents', { token: auditor.token })).body.items;
    assert.deepEqual(list.map((c: any) => c.consent_id).sort(), ['c_1', 'c_3'], 'refused records are not stored');
    const acts = await actions(fx, auditor.token);
    for (const x of ['device.governance_key_pinned', 'device.governance_key_mismatch', 'consent.rejected', 'consent.given']) assert.ok(acts.includes(x), x);
  } finally { await fx.close(); }
});

test('consent: a record signed for tenant A is refused for a device of tenant B', async () => {
  const fx = await fixture();
  try {
    const da = await fx.device(fx.tenants.a);
    const db = await fx.device(fx.tenants.b);
    const va = vault(), vb = vault();
    await pin(fx, da, va); await pin(fx, db, vb);
    const rec = signed(va);
    assert.equal((await fx.api('POST', '/v2/devices/self/consents', { device: db, body: rec })).status, 403, "A's signature does not verify under B's pinned key");
    assert.equal((await fx.api('POST', '/v2/devices/self/consents', { device: da, body: rec })).status, 201);
    const b = await fx.user(fx.tenants.b, ['auditor']);
    assert.equal((await fx.api('GET', '/v2/consents', { token: b.token })).body.items.length, 0);
    assert.ok((await actions(fx, b.token)).includes('consent.rejected'), 'the refusal is in the tenant that was attacked');
  } finally { await fx.close(); }
});

// ---------- escalations ----------
const esc = (dev: Dev, o: Record<string, unknown> = {}) => ({
  escalation_id: 'e_1', trigger: 'baseline_consent_withdrawn', user_id: 'u_1', device_id: dev.device_id, notified: ['it_security', 'manager@example.test'], status: 'open', acknowledged_by: null, resolution: null,
  created_at: 1_000, resolved_at: null, sla_due_at: 1_000 + DAY, caused_by: 'user', flags: [], group_count: 1, ...o,
});

test('escalations: shipped by the device, listed, acknowledged and resolved by people with the right role, tenant isolated', async () => {
  const fx = await fixture();
  try {
    const a = fx.tenants.a;
    const dev = await fx.device(a);
    const responder = await fx.user(a, ['responder']);
    const analyst = await fx.user(a, ['analyst']);
    const auditor = await fx.user(a, ['auditor']);
    const ownerB = await fx.user(fx.tenants.b, ['owner']);
    const ship = (b: unknown, d = dev) => fx.api('POST', '/v2/devices/self/escalations', { device: d, body: b });
    const sla = fx.clock.now + DAY;

    assert.equal((await ship(esc(dev, { created_at: fx.clock.now, sla_due_at: sla }))).status, 201);
    const other = await fx.device(a);
    const foreign = await ship(esc(dev, { escalation_id: 'e_x', created_at: fx.clock.now, sla_due_at: sla }), other);
    assert.equal(foreign.body.device_id, other.device_id, 'the device id comes from the certificate, not from the payload');
    assert.equal((await ship(esc(dev, { created_at: fx.clock.now, sla_due_at: sla }))).status, 201, 'a retry is accepted and not duplicated');
    assert.equal((await fx.api('GET', '/v2/escalations', { token: responder.token })).body.items.length, 2, 'e_1 once (the retry did not duplicate) and e_x');
    assert.equal((await fx.api('GET', '/v2/escalations?status=resolved', { token: auditor.token })).body.items.length, 0);
    assert.equal((await fx.api('GET', '/v2/escalations', { token: analyst.token })).status, 403, 'role check');
    assert.equal((await fx.api('GET', '/v2/escalations', { token: ownerB.token })).body.items.length, 0, 'tenant isolation');
    assert.equal((await fx.api('POST', '/v2/escalations/e_1/acknowledge', { token: ownerB.token, body: {} })).status, 404);
    assert.equal((await fx.api('POST', '/v2/escalations/e_1/acknowledge', { token: auditor.token, body: {} })).status, 403);

    const ack = await fx.api('POST', '/v2/escalations/e_1/acknowledge', { token: responder.token, body: { note: 'looking' } });
    assert.equal(ack.status, 200, JSON.stringify(ack.body));
    assert.equal(ack.body.status, 'acknowledged');
    assert.equal(ack.body.acknowledged_by, responder.user_id);
    assert.equal((await fx.api('POST', '/v2/escalations/e_1/acknowledge', { token: responder.token, body: {} })).status, 409);
    assert.equal((await fx.api('POST', '/v2/escalations/e_1/resolve', { token: responder.token, body: { resolution: 'exception_granted', note: 'ok' } })).status, 422, 'an exception needs an expiry');
    const done = await fx.api('POST', '/v2/escalations/e_1/resolve', { token: responder.token, body: { resolution: 'exception_granted', note: 'approved by IT', exception_expires_at: fx.clock.now + 7 * DAY } });
    assert.equal(done.status, 200, JSON.stringify(done.body));
    assert.equal(done.body.status, 'resolved');
    assert.equal((await fx.api('POST', '/v2/escalations/e_1/resolve', { token: responder.token, body: { resolution: 'other', note: 'again' } })).status, 409);
    const acts = await actions(fx, auditor.token);
    for (const x of ['escalation.created', 'escalation.acknowledged', 'exception.granted']) assert.ok(acts.includes(x), x);
  } finally { await fx.close(); }
});

test('escalations: the SLA adds the IT manager once, an expired exception reopens, re-consent on the device closes it', async () => {
  const fx = await fixture();
  try {
    const a = fx.tenants.a;
    const dev = await fx.device(a);
    const responder = await fx.user(a, ['responder']);
    const auditor = await fx.user(a, ['auditor']);
    const ship = (b: unknown) => fx.api('POST', '/v2/devices/self/escalations', { device: dev, body: b });
    const now = fx.clock.now;
    await ship(esc(dev, { escalation_id: 'e_sla', created_at: now, sla_due_at: now + DAY }));
    await ship(esc(dev, { escalation_id: 'e_rc', trigger: 'tamper', created_at: now, sla_due_at: now + 5 * DAY }));
    await fx.srv.tick();
    assert.deepEqual((await fx.api('GET', '/v2/escalations', { token: responder.token })).body.items.find((e: any) => e.escalation_id === 'e_sla').notified, ['it_security', 'manager@example.test']);
    fx.clock.now += DAY + 1000;
    await fx.srv.tick();
    await fx.srv.tick();
    // sessions last 8 hours and this test moves the clock days ahead: sign in again for each read
    const got = async (id: string) => (await fx.api('GET', '/v2/escalations', { token: (await fx.user(a, ['responder'])).token })).body.items.find((e: any) => e.escalation_id === id);
    assert.deepEqual((await got('e_sla')).notified, ['it_security', 'manager@example.test', 'it_manager'], 'added once');
    assert.equal((await actions(fx, (await fx.user(a, ['auditor'])).token)).filter((x) => x === 'escalation.sla_breached').length, 1);

    // exception then expiry
    await fx.api('POST', '/v2/escalations/e_sla/resolve', { token: (await fx.user(a, ['responder'])).token, body: { resolution: 'exception_granted', note: 'temporary', exception_expires_at: fx.clock.now + DAY } });
    fx.clock.now += DAY + 1000;
    await fx.srv.tick();
    assert.equal((await got('e_sla')).status, 'open', 'reopened');

    // re-consent resolves it from the device side, nothing else a device sends changes the workflow
    await ship(esc(dev, { escalation_id: 'e_rc', status: 'acknowledged', acknowledged_by: 'someone', created_at: now, sla_due_at: now + 5 * DAY }));
    assert.equal((await got('e_rc')).status, 'open', 'a device cannot acknowledge');
    await ship(esc(dev, { escalation_id: 'e_rc', status: 'resolved', resolution: 're_consented', resolved_at: fx.clock.now, created_at: now, sla_due_at: now + 5 * DAY }));
    assert.equal((await got('e_rc')).resolution, 're_consented');
  } finally { await fx.close(); }
});

// ---------- backups ----------
const run = (o: Record<string, unknown> = {}) => ({ backup_id: 'b_1', type: 'endpoint_logs', started_at: 1000, finished_at: 2000, size: 4096, location: 'local:x replica:x', status: 'ok', verified: false, ...o });

test('backups: devices ship runs, auditors list them, verification sticks, nobody else reads, tenants are isolated', async () => {
  const fx = await fixture();
  try {
    const a = fx.tenants.a;
    const d1 = await fx.device(a), d2 = await fx.device(a);
    const auditor = await fx.user(a, ['auditor']);
    const analyst = await fx.user(a, ['analyst']);
    const other = await fx.user(fx.tenants.b, ['auditor']);
    const ship = (dev: Dev, b: unknown) => fx.api('POST', '/v2/devices/self/backups', { device: dev, body: b });
    assert.equal((await ship(d1, run())).status, 201);
    assert.equal((await ship(d1, run({ verified: true }))).status, 201);
    assert.equal((await ship(d1, run({ verified: false }))).body.verified, true, 'once verified it stays verified');
    assert.equal((await ship(d2, run())).status, 409, "another device's backup id");
    assert.equal((await ship(d1, run({ backup_id: 'b_2', status: 'failed', size: 0, finished_at: 3000, started_at: 3000 }))).status, 201);
    const l = await fx.api('GET', '/v2/backups', { token: auditor.token });
    assert.equal(l.status, 200, JSON.stringify(l.body));
    assert.deepEqual(l.body.items.map((b: any) => b.backup_id), ['b_2', 'b_1'], 'newest first');
    assert.equal((await fx.api('GET', '/v2/backups?limit=1', { token: auditor.token })).body.next_cursor !== null, true);
    assert.equal((await fx.api('GET', '/v2/backups', { token: analyst.token })).status, 403);
    assert.equal((await fx.api('GET', '/v2/backups', { token: other.token })).body.items.length, 0);
    assert.ok((await actions(fx, auditor.token)).includes('backup.failed'));
    // the restore drill restores server backups; the runs devices report are metadata, so with no server backup yet it says so
    assert.equal((await fx.api('POST', '/v2/backups/verify', { token: auditor.token, body: {} })).status, 404);
  } finally { await fx.close(); }
});

// ---------- legal holds ----------
test('legal holds: created by an auditor, released by an admin, roles and tenants enforced, audited', async () => {
  const fx = await fixture();
  try {
    const a = fx.tenants.a;
    const auditor = await fx.user(a, ['auditor']);
    const admin = await fx.user(a, ['admin']);
    const analyst = await fx.user(a, ['analyst']);
    const ownerB = await fx.user(fx.tenants.b, ['owner']);
    const body = { scope: { users: ['u_held'] }, reason: 'case 42' };
    assert.equal((await fx.api('POST', '/v2/legal-holds', { token: analyst.token, body })).status, 403);
    assert.equal((await fx.api('POST', '/v2/legal-holds', { token: auditor.token, body: { scope: {}, reason: 'x' } })).status, 422, 'a hold names someone');
    const c = await fx.api('POST', '/v2/legal-holds', { token: auditor.token, body });
    assert.equal(c.status, 201, JSON.stringify(c.body));
    assert.equal(c.body.released_at, null);
    assert.equal((await fx.api('GET', '/v2/legal-holds', { token: auditor.token })).body.items.length, 1);
    assert.equal((await fx.api('GET', '/v2/legal-holds', { token: ownerB.token })).body.items.length, 0);
    assert.equal((await fx.api('POST', `/v2/legal-holds/${c.body.hold_id}/release`, { token: ownerB.token, body: { reason: 'x' } })).status, 404);
    assert.equal((await fx.api('POST', `/v2/legal-holds/${c.body.hold_id}/release`, { token: auditor.token, body: { reason: 'x' } })).status, 403, 'the creator role cannot release');
    const r = await fx.api('POST', `/v2/legal-holds/${c.body.hold_id}/release`, { token: admin.token, body: { reason: 'case closed' } });
    assert.equal(r.status, 200, JSON.stringify(r.body));
    assert.notEqual(r.body.released_at, null);
    assert.equal((await fx.api('POST', `/v2/legal-holds/${c.body.hold_id}/release`, { token: admin.token, body: { reason: 'again' } })).status, 409);
    const acts = await actions(fx, auditor.token);
    assert.ok(acts.includes('legal_hold.created') && acts.includes('legal_hold.released'));
  } finally { await fx.close(); }
});

for (const archive of [true, false]) {
  test(`legal holds pause retention (${archive ? 'archive then delete' : 'plain delete'}) for the held user and device only, until released`, async () => {
    const fx = await fixture({ retention: { archive_events: archive } });
    try {
      const a = fx.tenants.a;
      const auditor = await fx.user(a, ['auditor']);
      const admin = await fx.user(a, ['admin']);
      const old = fx.clock.now - (fx.config.retention.events_days + 5) * DAY;
      const put = (id: string, user: string | null, device: string | null) => fx.db.tx(a, (q) => q(`INSERT INTO events (event_id, ts, device_id, user_id, agent_type, event_type, sev, summary, doc) VALUES ($1,$2,$3,$4,'claude-code','agent_started',0,'s',$5)`, [id, old, device, user, JSON.stringify({ event_id: id, tenant_id: a, timestamp: old })]));
      const ids = async () => (await fx.db.tx(a, (q) => q('SELECT event_id FROM events ORDER BY event_id'))).map((r) => r.event_id as string);
      await put('e_free', 'u_free', 'd_free');
      await put('e_user', 'u_held', 'd_x');
      await put('e_dev', 'u_y', 'd_held');
      const h1 = await fx.api('POST', '/v2/legal-holds', { token: auditor.token, body: { scope: { users: ['u_held'], devices: ['d_held'] }, reason: 'case' } });
      assert.equal(h1.status, 201);
      await fx.srv.tick();
      assert.deepEqual(await ids(), ['e_dev', 'e_user'], 'only the unheld event expired');
      await fx.api('POST', `/v2/legal-holds/${h1.body.hold_id}/release`, { token: admin.token, body: { reason: 'done' } });
      await fx.srv.tick();
      assert.deepEqual(await ids(), [], 'after release everything past retention goes');

      // a hold on an incident pauses all deletion
      await put('e_all', 'u_free', 'd_free');
      const h2 = await fx.api('POST', '/v2/legal-holds', { token: auditor.token, body: { scope: { incidents: ['inc_1'] }, reason: 'incident' } });
      await fx.srv.tick();
      assert.deepEqual(await ids(), ['e_all']);
      await fx.api('POST', `/v2/legal-holds/${h2.body.hold_id}/release`, { token: admin.token, body: { reason: 'done' } });
    } finally { await fx.close(); }
  });
}

// ---------- legal holds with ClickHouse (no table TTL: retention is server-driven) ----------
test('legal holds hold with storage.events: clickhouse: held users and devices stay, an incident hold keeps everything, release lets it go', async () => {
  const { fakeClickHouse } = await import('./clickhouse-fake.ts');
  const { clickhouseEventStore } = await import('../server/storage/clickhouse-event-store.ts');
  const { makeEvent } = await import('../src/core/schema.ts');
  const ch = await fakeClickHouse();
  const fx = await fixture({ storage: { events: 'clickhouse', clickhouse_url: ch.url } });
  try {
    const a = fx.tenants.a;
    assert.ok(!ch.ddl.some((d) => /TTL/.test(d) && !/REMOVE TTL/.test(d)), 'no TTL anywhere in the schema');
    const auditor = await fx.user(a, ['auditor']);
    const admin = await fx.user(a, ['admin']);
    const store = clickhouseEventStore({ url: ch.url, tenantId: a, ttlDays: fx.config.retention.events_days });
    const old = fx.clock.now - (fx.config.retention.events_days + 5) * DAY;
    const e = (id: string, o: Record<string, unknown>) => makeEvent({ event_type: 'agent_started', source: 'engine', agent_type: 'claude-code', adapter_id: 'claude-code', session_id: 's', severity: 'INFO', payload: {}, event_id: id, timestamp: old, ...o } as never);
    await store.appendCounted([e('e_free', { user_id: 'u_free', device_id: 'd_free' }), e('e_user', { user_id: 'u_held', device_id: 'd_x' }), e('e_dev', { user_id: 'u_y', device_id: 'd_held' })]);
    const ids = async () => (await store.queryEvents({ limit: 100 })).items.map((x) => x.event_id).sort();
    const h1 = await fx.api('POST', '/v2/legal-holds', { token: auditor.token, body: { scope: { users: ['u_held'], devices: ['d_held'] }, reason: 'case' } });
    await fx.srv.tick();
    assert.deepEqual(await ids(), ['e_dev', 'e_user']);
    await fx.api('POST', `/v2/legal-holds/${h1.body.hold_id}/release`, { token: admin.token, body: { reason: 'done' } });
    await fx.srv.tick();
    assert.deepEqual(await ids(), []);
    await store.appendCounted([e('e_all', { user_id: 'u_free', device_id: 'd_free' })]);
    const h2 = await fx.api('POST', '/v2/legal-holds', { token: auditor.token, body: { scope: { incidents: ['inc_1'] }, reason: 'incident' } });
    await fx.srv.tick();
    assert.deepEqual(await ids(), ['e_all'], 'an incident hold pauses all deletion');
    await fx.api('POST', `/v2/legal-holds/${h2.body.hold_id}/release`, { token: admin.token, body: { reason: 'done' } });
    await fx.srv.tick();
    assert.deepEqual(await ids(), []);
  } finally { await fx.close(); await ch.close(); }
});

test('escalations: the tenant SLA (escalation.ack_sla_h) the device applied is the server clock, not a fixed 24 hours', async () => {
  const fx = await fixture();
  try {
    const a = fx.tenants.a;
    const dev = await fx.device(a);
    const H = 3_600_000;
    const now = fx.clock.now;
    const ship = (id: string, hours: number) => fx.api('POST', '/v2/devices/self/escalations', { device: dev, body: esc(dev, { escalation_id: id, created_at: now, sla_due_at: now + hours * H }) });
    await ship('e_2h', 2); await ship('e_72h', 72);
    const read = async (id: string) => (await fx.api('GET', '/v2/escalations', { token: (await fx.user(a, ['responder'])).token })).body.items.find((e: any) => e.escalation_id === id);
    fx.clock.now = now + 3 * H;
    await fx.srv.tick();
    assert.ok((await read('e_2h')).notified.includes('it_manager'), 'a 2 hour SLA breaches after 3 hours');
    assert.ok(!(await read('e_72h')).notified.includes('it_manager'), 'a 72 hour SLA does not');
    // an exception on the 72 hour escalation reopens it with the same 72 hours
    const responder = await fx.user(a, ['responder']);
    const done = await fx.api('POST', '/v2/escalations/e_72h/resolve', { token: responder.token, body: { resolution: 'exception_granted', note: 'temporary', exception_expires_at: fx.clock.now + H } });
    assert.equal(done.status, 200, JSON.stringify(done.body));
    fx.clock.now += 2 * H;
    await fx.srv.tick();
    const re = await read('e_72h');
    assert.equal(re.status, 'open');
    assert.equal(re.sla_due_at, fx.clock.now + 72 * H);
  } finally { await fx.close(); }
});

// ---------- governance key rotation (WSC-33) ----------
test('key rotation: only a new key signed by the pinned key replaces it; refusals are audited; the old key stops signing', async () => {
  const fx = await fixture();
  try {
    const a = fx.tenants.a;
    const auditor = await fx.user(a, ['auditor']);
    const d1 = await fx.device(a), d2 = await fx.device(a);
    const v1 = vault(), v2 = vault(), stranger = vault();
    const rotate = (dev: Dev, body: unknown) => fx.api('POST', '/v2/devices/self/governance-key/rotate', { device: dev, body });
    const ship = (dev: Dev, body: unknown) => fx.api('POST', '/v2/devices/self/consents', { device: dev, body });

    // nothing pinned yet: rotation is not a way to pin a first key
    const early = new KeyVault(mkdtempSync(join(tmpdir(), 'ct-gov-'))); dirs.push(early.dir);
    early.publicKeyPem();
    assert.equal((await rotate(d1, early.rotate())).status, 409);

    await pin(fx, d1, v1); await pin(fx, d2, v2);
    const oldRecord = signed(v1, { consent_id: 'c_old' });
    const proof = v1.rotate();
    // without proof of the pinned key: a key signed by someone else, or by the new key itself
    assert.equal((await rotate(d1, { new_public_key_pem: proof.new_public_key_pem, signature_by_old_key: stranger.sign('rotate-governance-key:x') })).status, 403);
    assert.equal((await rotate(d1, { new_public_key_pem: stranger.publicKeyPem(), signature_by_old_key: proof.signature_by_old_key })).status, 403, 'a proof is for one new key only');
    // the proof of device 1 is worth nothing for device 2
    assert.equal((await rotate(d2, proof)).status, 403);
    assert.equal((await ship(d1, signed(v1, { consent_id: 'c_a' }))).status, 403, 'v1 now holds the NEW key locally, so this is signed by it: the server still pins the old one');

    const ok = await rotate(d1, proof);
    assert.equal(ok.status, 200, JSON.stringify(ok.body));
    assert.equal((await rotate(d1, proof)).status, 200, 'a retry of the same rotation is fine');
    assert.equal((await ship(d1, signed(v1, { consent_id: 'c_new' }))).status, 201, 'signed by the new key');
    assert.equal((await ship(d1, oldRecord)).status, 403, 'the old key no longer signs: a leaked key is not accepted after rotation');
    assert.equal((await ship(d2, signed(v2, { consent_id: 'c_d2' }))).status, 201, 'the other device is unaffected');
    const acts = await actions(fx, auditor.token);
    assert.equal(acts.filter((x) => x === 'device.governance_key_rotation_refused').length, 3);
    assert.ok(acts.includes('device.governance_key_rotated'));
  } finally { await fx.close(); }
});

test('key rotation in the vault: proof, previous keys, restart-safe', () => {
  const d = mkdtempSync(join(tmpdir(), 'ct-gov-')); dirs.push(d);
  const v = new KeyVault(d);
  const before = v.publicKeyPem();
  const proof = v.rotate();
  assert.notEqual(v.publicKeyPem(), before);
  assert.equal(proof.new_public_key_pem, v.publicKeyPem());
  assert.deepEqual(v.publicKeyPems(), [before, v.publicKeyPem()], 'cuts signed by the old key still verify');
  const again = new KeyVault(d); // a restart
  assert.equal(again.publicKeyPem(), v.publicKeyPem());
  assert.deepEqual(again.pendingRotation(), proof, 'the proof survives until the server has it');
  again.clearRotation();
  assert.equal(again.pendingRotation(), null);
});

// ---------- legal holds made on a device (WSC-33) ----------
test('device legal holds: shipped, scoped to the device itself, kept by the server (retention pauses), released only by their device', async () => {
  const fx = await fixture();
  try {
    const a = fx.tenants.a;
    const d1 = await fx.device(a), d2 = await fx.device(a);
    const auditor = await fx.user(a, ['auditor']);
    const ship = (dev: Dev, body: unknown) => fx.api('POST', '/v2/devices/self/legal-holds', { device: dev, body });
    const hold = (o: Record<string, unknown> = {}) => ({ hold_id: 'h_dev', scope: { devices: ['install-id-of-the-engine'], users: ['u_held'] }, reason: 'case 7', created_by: 'os:alice', created_at: fx.clock.now, released_at: null, ...o });
    const s = await ship(d1, hold());
    assert.equal(s.status, 201, JSON.stringify(s.body));
    assert.deepEqual(s.body.scope.devices, [d1.device_id], 'the device can only name itself');
    assert.equal((await ship(d1, hold())).status, 201, 'a retry is accepted');
    assert.equal((await ship(d2, hold())).status, 409, 'another device cannot take the id over');
    assert.equal((await fx.api('GET', '/v2/legal-holds', { token: auditor.token })).body.items.length, 1);

    // retention pauses for the held user and device
    const old = fx.clock.now - (fx.config.retention.events_days + 5) * DAY;
    const put = (id: string, user: string, device: string) => fx.db.tx(a, (q) => q(`INSERT INTO events (event_id, ts, device_id, user_id, agent_type, event_type, sev, summary, doc) VALUES ($1,$2,$3,$4,'claude-code','agent_started',0,'s',$5)`, [id, old, device, user, JSON.stringify({ event_id: id, tenant_id: a, timestamp: old })]));
    await put('e_free', 'u_free', d2.device_id); await put('e_user', 'u_held', d2.device_id); await put('e_dev', 'u_z', d1.device_id);
    await fx.srv.tick();
    const left = async () => (await fx.db.tx(a, (q) => q('SELECT event_id FROM events ORDER BY event_id'))).map((r) => r.event_id as string);
    assert.deepEqual(await left(), ['e_dev', 'e_user']);

    assert.equal((await ship(d2, hold({ released_at: fx.clock.now }))).status, 409, 'another device cannot release it');
    const rel = await ship(d1, hold({ released_at: fx.clock.now }));
    assert.equal(rel.status, 201);
    assert.notEqual(rel.body.released_at, null);
    await fx.srv.tick();
    assert.deepEqual(await left(), [], 'after release everything past retention goes');
    const acts = await actions(fx, auditor.token);
    assert.ok(acts.includes('legal_hold.created') && acts.includes('legal_hold.released'));
  } finally { await fx.close(); }
});

// ---------- server backup and the restore drill (item 81, WSC-36) ----------
test('restore drill: the latest server backup is restored into an isolated database, the chain and row counts are verified, the result is recorded', async () => {
  const fx = await fixture();
  try {
    const a = fx.tenants.a;
    const auditor = await fx.user(a, ['auditor']);
    const analyst = await fx.user(a, ['analyst']);
    const ownerB = await fx.user(fx.tenants.b, ['auditor']);
    const dev = await fx.device(a);
    const v = vault();
    assert.equal((await fx.api('POST', '/v2/backups/verify', { token: auditor.token, body: {} })).status, 404, 'nothing to restore yet');
    await pin(fx, dev, v);
    await fx.api('POST', '/v2/devices/self/consents', { device: dev, body: signed(v) });
    await fx.api('POST', '/v2/devices/self/escalations', { device: dev, body: esc(dev, { created_at: fx.clock.now, sla_due_at: fx.clock.now + DAY }) });
    await fx.api('POST', '/v2/legal-holds', { token: auditor.token, body: { scope: { users: ['u_x'] }, reason: 'case' } });

    await fx.srv.tick(); // the daily backup
    const runs = (await fx.api('GET', '/v2/backups', { token: auditor.token })).body.items.filter((r: any) => r.type === 'audit_anchors');
    assert.equal(runs.length, 1);
    assert.equal(runs[0].status, 'ok');
    assert.equal(runs[0].verified, true, 'the first backup is drilled at once: there is no drill yet');
    await fx.srv.tick();
    assert.equal((await fx.api('GET', '/v2/backups', { token: auditor.token })).body.items.filter((r: any) => r.type === 'audit_anchors').length, 1, 'once a day, not on every pass');

    assert.equal((await fx.api('POST', '/v2/backups/verify', { token: analyst.token, body: {} })).status, 403, 'role check');
    const live = (await fx.db.tx(a, (q) => q('SELECT count(*)::int AS n FROM audit_log')))[0]!.n;
    const r = await fx.api('POST', '/v2/backups/verify', { token: auditor.token, body: {} });
    assert.equal(r.status, 200, JSON.stringify(r.body));
    assert.equal(r.body.ok, true, r.body.detail);
    assert.equal(r.body.backup_id, runs[0].backup_id);
    assert.equal(r.body.restored.consents, 1);
    assert.equal(r.body.restored.escalations, 1);
    assert.equal(r.body.restored.legal_holds, 1);
    assert.ok(r.body.checked_entries >= 5 && r.body.checked_entries <= live, 'the audit chain was restored and verified');
    assert.equal((await fx.api('GET', '/v2/backups', { token: auditor.token })).body.items.find((x: any) => x.backup_id === runs[0].backup_id).verified, true);
    assert.equal((await actions(fx, auditor.token)).filter((x) => x === 'backup.restore_verified').length, 2, 'the scheduled drill and this one, both recorded');
    // the live database was not touched by the drill: still the same tenant data, no stray tenant rows
    assert.equal((await fx.db.tx(a, (q) => q('SELECT count(*)::int AS n FROM consents')))[0]!.n, 1);

    // tenant isolation: another tenant's auditor can neither see nor restore this backup
    assert.equal((await fx.api('POST', '/v2/backups/verify', { token: ownerB.token, body: { backup_id: runs[0].backup_id } })).status, 404);
  } finally { await fx.close(); }
});

test('restore drill: a tampered backup and a broken audit chain are reported as failures, audited, and alerted', async () => {
  const fx = await fixture();
  try {
    const a = fx.tenants.a;
    const auditor = await fx.user(a, ['auditor']);
    const alerts: string[] = [];
    fx.srv.app.alertSinks.push((x) => alerts.push(x.title));
    await fx.api('POST', '/v2/legal-holds', { token: auditor.token, body: { scope: { users: ['u_x'] }, reason: 'case' } });
    await fx.srv.tick();
    const key = [...fx.blobs.m.keys()].find((k) => k.startsWith('backup/'))!;
    const good = fx.blobs.m.get(key)!;
    // 1. the stored backup is altered
    const bytes = Buffer.from(good.data); bytes[bytes.length - 3] = bytes[bytes.length - 3]! ^ 0xff;
    fx.blobs.m.set(key, { ...good, data: bytes });
    const bad = await fx.api('POST', '/v2/backups/verify', { token: auditor.token, body: {} });
    assert.equal(bad.status, 200);
    assert.equal(bad.body.ok, false);
    assert.match(bad.body.detail, /restore failed/);
    assert.ok(alerts.includes('Backup restore drill failed'));
    assert.ok((await actions(fx, auditor.token)).includes('backup.restore_failed'));
    const run = (await fx.api('GET', '/v2/backups', { token: auditor.token })).body.items.find((x: any) => x.type === 'audit_anchors');
    assert.equal(run.verified, false, 'the last drill failed: the backup is not verified any more');
    fx.blobs.m.set(key, good);

    // 2. the live audit chain was already broken when the backup was taken (an owner connection edits an entry)
    const c = await fx.db.driver.acquire();
    try { await c.query(`UPDATE audit_log SET entry = jsonb_set(entry, '{reason}', '"tampered"') WHERE tenant_id = $1 AND seq = 1`, [a]); } finally { c.release(); }
    fx.clock.now += 2 * DAY;
    await fx.srv.tick();
    const newest = (await fx.api('POST', '/v2/backups/verify', { token: (await fx.user(a, ['auditor'])).token, body: {} })).body;
    assert.equal(newest.ok, false);
    assert.match(newest.detail, /audit chain failed/);
  } finally { await fx.close(); }
});

test('restore drill: runs monthly by itself and a good result is not repeated every pass', async () => {
  const fx = await fixture();
  try {
    const a = fx.tenants.a;
    await fx.srv.tick();
    const acts = async () => (await actions(fx, (await fx.user(a, ['auditor'])).token));
    assert.ok((await acts()).includes('backup.restore_verified'), 'the first backup is drilled at once (no drill yet)');
    const count = async () => (await acts()).filter((x) => x === 'backup.restore_verified').length;
    assert.equal(await count(), 1);
    await fx.srv.tick();
    assert.equal(await count(), 1);
    fx.clock.now += 31 * DAY;
    await fx.srv.tick();
    assert.equal(await count(), 2, 'a month later it runs again');
  } finally { await fx.close(); }
});
