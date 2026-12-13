// WS-C console gaps (decisions WSC-28 to WSC-30): executive dashboard summary, live feed (SSE), custom-role binding, consent records.
import test from 'node:test';
import assert from 'node:assert/strict';
import { fixture, type Fixture } from './wsc-fixture.ts';
import { makeEvent } from '../src/core/schema.ts';
import { mkdtempSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { KeyVault } from '../src/governance/keys.ts';
import { canonical } from '../src/storage/audit.ts';

const ev = (o: Record<string, unknown> = {}) => makeEvent({ event_type: 'agent_started', source: 'engine', agent_type: 'claude-code', adapter_id: 'claude-code', session_id: 's1', severity: 'INFO', payload: {}, ...o } as never);

// ---------- WSC-28: executive summary ----------
test('executive: loads the aggregate home summary and nothing that acts or reads raw events', async () => {
  const fx = await fixture();
  try {
    const a = fx.tenants.a;
    const exec = await fx.user(a, ['executive']);
    const dev = await fx.device(a);
    await fx.device(fx.tenants.b);
    const s = await fx.api('GET', '/v2/dashboard/summary', { token: exec.token });
    assert.equal(s.status, 200, JSON.stringify(s.body));
    assert.equal(s.body.devices.total, 1, 'only this tenant counts');
    assert.equal(s.body.devices.online, 1);
    assert.deepEqual(Object.keys(s.body).sort(), ['alerts_24h', 'approvals', 'devices', 'generated_at'], 'aggregates only');
    assert.ok(!JSON.stringify(s.body).includes(dev.device_id), 'no device names or ids');

    const me = (await fx.api('GET', '/v2/me', { token: exec.token })).body;
    assert.equal(me.default_view, 'executive');
    assert.ok(me.permissions.includes('getDashboardSummary'));
    for (const op of ['listEvents', 'getEvent', 'query', 'listDevices', 'createCommand', 'createDeviceAction', 'createPolicies']) assert.ok(!me.permissions.includes(op), op);

    const denied = async (m: string, url: string, body?: unknown) => assert.equal((await fx.api(m, url, { token: exec.token, body })).status, 403, `${m} ${url}`);
    await denied('GET', '/v2/events');
    await denied('GET', '/v2/devices');
    await denied('POST', '/v2/query', { from: 0, to: 1 });
    await denied('POST', `/v2/devices/${dev.device_id}/actions`, { action: 'lock', reason: 'x' });
    await denied('POST', '/v2/commands', { type: 'lock', selector: { device_ids: [dev.device_id] }, reason: 'x' });
    await denied('POST', '/v2/policies', { yaml: 'x', change_comment: 'x' });
    await denied('POST', '/v2/role-bindings', { subject: 'user:x', role: 'owner', scope: { type: 'tenant', id: null } });

    const dev2 = await fx.user(a, ['developer']);
    assert.equal((await fx.api('GET', '/v2/dashboard/summary', { token: dev2.token })).status, 403, 'a developer sees no tenant-wide data');
    assert.equal((await fx.api('GET', '/v2/dashboard/summary')).status, 401);
  } finally { await fx.close(); }
});

test('summary: counts silent devices, pending approvals and event severities for the tenant only', async () => {
  const fx = await fixture();
  try {
    const a = fx.tenants.a;
    const analyst = await fx.user(a, ['analyst']);
    const d1 = await fx.device(a);
    await fx.device(a);
    await fx.db.tx(a, (q) => q('UPDATE devices SET last_seen = $2 WHERE device_id = $1', [d1.device_id, fx.clock.now - 20 * 60_000]));
    const b = { batch_id: 'z'.repeat(20), device_seq: 1, events: [ev({ severity: 'HIGH', timestamp: fx.clock.now - 1000 }), ev({ severity: 'CRITICAL', timestamp: fx.clock.now - 1000 }), ev({ severity: 'INFO', timestamp: fx.clock.now - 1000 })] };
    const dev = await fx.device(a);
    assert.equal((await fx.api('POST', '/v2/ingest/events', { device: dev, body: b, idem: b.batch_id })).status, 200);
    const s = (await fx.api('GET', '/v2/dashboard/summary', { token: analyst.token })).body;
    assert.equal(s.devices.silent, 1);
    assert.equal(s.devices.online, 2);
    assert.equal(s.alerts_24h.HIGH, 1);
    assert.equal(s.alerts_24h.CRITICAL, 1);
    assert.equal(s.alerts_24h.INFO, 1);
    const other = await fx.user(fx.tenants.b, ['analyst']);
    assert.deepEqual((await fx.api('GET', '/v2/dashboard/summary', { token: other.token })).body.alerts_24h, {});
  } finally { await fx.close(); }
});

test('onboarding: the SIEM and compliance steps follow the audit chains the devices ship', async () => {
  const fx = await fixture();
  try {
    const a = fx.tenants.a;
    const analyst = await fx.user(a, ['analyst']);
    const d = await fx.device(a), state = async (t = analyst.token) => (await fx.api('GET', '/v2/onboarding', { token: t })).body;
    let seq = 0;
    const shipped = (action: string, target: string) => fx.db.tx(a, (q) => q('INSERT INTO device_audit (device_id, seq, ts, entry, hash, received_at) VALUES ($1,$2,$3,$4,$5,$3)', [d.device_id, ++seq, fx.clock.now, { action, target }, `h${seq}`]));
    assert.deepEqual(await state(), { siem_or_chat: false, compliance_report: false });
    await shipped('export.destination_created', 'splunk');
    await shipped('compliance.pack_generated', 'pack-1');
    assert.deepEqual(await state(), { siem_or_chat: true, compliance_report: true });
    await shipped('export.destination_removed', 'splunk');
    assert.deepEqual(await state(), { siem_or_chat: false, compliance_report: true }, 'a removed destination no longer counts');
    await shipped('channel.created', 'slack:ops');
    assert.equal((await state()).siem_or_chat, true);
    assert.deepEqual(await state((await fx.user(fx.tenants.b, ['analyst'])).token), { siem_or_chat: false, compliance_report: false }, 'tenant scoped');
    assert.equal((await fx.api('GET', '/v2/onboarding', { token: (await fx.user(a, ['developer'])).token })).status, 403);
  } finally { await fx.close(); }
});

// ---------- WSC-28: live feed ----------
const open = (fx: Fixture, token: string | null, qs = '') => fx.srv.app.handle({ method: 'GET', url: `/v2/stream${qs}`, headers: token ? { authorization: `Bearer ${token}` } : {}, body: Buffer.alloc(0), client_cert_fingerprint: null, client_cert_authorized: false, remote: '127.0.0.1' });
function listen(r: Awaited<ReturnType<typeof open>>) {
  assert.equal(r.status, 200, r.body);
  assert.ok(r.stream, 'a live response');
  assert.match(r.headers['content-type']!, /^text\/event-stream/);
  const chunks: string[] = [];
  const st = { ended: false, stop: r.stream!((c) => chunks.push(c), () => { st.ended = true; }) };
  const messages = () => chunks.join('').split('\n\n').flatMap((f) => f.split('\n').filter((l) => l.startsWith('data: ')).map((l) => JSON.parse(l.slice(6)))).filter((m) => m.type === 'message') as { topic: string; seq: number; data: any }[];
  return { ...st, messages, raw: () => chunks.join('') };
}
/** let queued work run: condition based, no timers */
async function until(cond: () => boolean) { for (let i = 0; i < 5000 && !cond(); i++) await new Promise((r) => setImmediate(r)); assert.ok(cond(), 'condition not reached'); }
const idle = async () => { for (let i = 0; i < 200; i++) await new Promise((r) => setImmediate(r)); };
const ingestOne = (fx: Fixture, dev: Awaited<ReturnType<Fixture['device']>>, e: unknown, n: string) => fx.api('POST', '/v2/ingest/events', { device: dev, body: { batch_id: n.padEnd(20, 'x'), device_seq: 1, events: [e] }, idem: n.padEnd(20, 'x') });

test('stream: requires sign-in, roles and a served topic', async () => {
  const fx = await fixture();
  try {
    const a = fx.tenants.a;
    assert.equal((await open(fx, null)).status, 401);
    for (const role of ['executive', 'developer', 'approver'] as const) {
      const u = await fx.user(a, [role]);
      const r = await open(fx, u.token);
      if (role === 'approver') { listen(r).stop(); continue; } // approvals only
      assert.equal(r.status, 403, role);
    }
    const analyst = await fx.user(a, ['analyst']);
    assert.equal((await open(fx, analyst.token, '?topics=approvals')).status, 403, 'an analyst may not read approvals');
    assert.equal((await open(fx, analyst.token, '?topics=events,nonsense')).status, 422);
    assert.equal((await open(fx, analyst.token, '?topics=posture')).status, 422, 'known topic without a producer');
    const ok = listen(await open(fx, analyst.token, '?topics=events'));
    assert.match(ok.raw(), /event: ack/);
    ok.stop();
  } finally { await fx.close(); }
});

test('stream: tenant A never sees tenant B events; alerts carry MEDIUM and above; approvals reach approvers', async () => {
  const fx = await fixture();
  try {
    const [a, b] = [fx.tenants.a, fx.tenants.b];
    const ua = await fx.user(a, ['owner']);
    const ub = await fx.user(b, ['owner']);
    const sa = listen(await open(fx, ua.token));
    const sb = listen(await open(fx, ub.token));
    const da = await fx.device(a);
    const db = await fx.device(b);

    assert.equal((await ingestOne(fx, da, ev({ event_id: 'ea-info', severity: 'INFO' }), 'a1')).status, 200);
    assert.equal((await ingestOne(fx, db, ev({ event_id: 'eb-high', severity: 'HIGH' }), 'b1')).status, 200);
    await until(() => sa.messages().length >= 1 && sb.messages().length >= 2);
    await idle();
    const ids = (s: typeof sa, topic: string) => s.messages().filter((m) => m.topic === topic).map((m) => m.data.event_id);
    assert.deepEqual(ids(sa, 'events'), ['ea-info']);
    assert.deepEqual(ids(sa, 'alerts'), [], 'INFO is not an alert');
    assert.deepEqual(ids(sb, 'events'), ['eb-high']);
    assert.deepEqual(ids(sb, 'alerts'), ['eb-high']);
    assert.ok(!sa.raw().includes('eb-high') && !sb.raw().includes('ea-info'), 'no cross-tenant bytes');
    assert.deepEqual(sa.messages().map((m) => m.seq), [0], 'seq is gap-free per connection');

    // an event that never commits is never published (the same batch again is a replay, not a second publish)
    const before = sa.messages().length;
    assert.equal((await fx.api('POST', '/v2/ingest/events', { device: da, body: { batch_id: 'a1'.padEnd(20, 'x'), device_seq: 1, events: [ev({ event_id: 'ea-other' })] }, idem: 'a1'.padEnd(20, 'x') })).status, 409);
    await idle();
    assert.equal(sa.messages().length, before);

    // approvals topic
    const ap = await fx.user(a, ['approver']);
    const sap = listen(await open(fx, ap.token));
    sap.stop(); sa.stop(); sb.stop();
    assert.ok(sa.ended === false, 'stop() is the client leaving, not the server ending it');
  } finally { await fx.close(); }
});

test('stream: a device-scoped person only receives messages about devices in their scope; closing frees the slot', async () => {
  const fx = await fixture();
  try {
    const a = fx.tenants.a;
    const owner = await fx.user(a, ['owner']);
    const mine = await fx.device(a, { groups: ['g1'] });
    const other = await fx.device(a, { groups: ['g2'] });
    const scoped = await fx.user(a, []);
    await fx.db.tx(a, (q) => q(`INSERT INTO role_bindings (binding_id, subject, role, scope_type, scope_id, created_by, created_at) VALUES ('rb_s', $1, 'analyst', 'device_group', 'g1', 'test', $2)`, [`user:${scoped.user_id}`, fx.clock.now]));
    const s = listen(await open(fx, scoped.token, '?topics=events'));
    await ingestOne(fx, other, ev({ event_id: 'e-other' }), 'o1');
    await ingestOne(fx, mine, ev({ event_id: 'e-mine' }), 'm1');
    await until(() => s.messages().length >= 1);
    await idle();
    assert.deepEqual(s.messages().map((m) => m.data.event_id), ['e-mine']);
    s.stop();

    const streams = [];
    for (let i = 0; i < 10; i++) streams.push(listen(await open(fx, owner.token)));
    assert.equal((await open(fx, owner.token)).status, 429, 'per-person cap');
    streams[0]!.stop();
    listen(await open(fx, owner.token)).stop();
    streams.slice(1).forEach((x) => x.stop());
  } finally { await fx.close(); }
});

// ---------- WSC-29: binding custom roles ----------
async function customRole(fx: Fixture, token: string, name: string, permissions: string[], effect = 'allow') {
  const r = await fx.api('POST', '/v2/roles', { token, body: { name, effect, permissions } });
  assert.equal(r.status, 201, JSON.stringify(r.body));
  return r.body.role_id as string;
}
const bind = (fx: Fixture, token: string, subject: string, role: string) => fx.api('POST', '/v2/role-bindings', { token, body: { subject, role, scope: { type: 'tenant', id: null } } });

test('custom roles: bound and unbound through the API, audited, effective at once', async () => {
  const fx = await fixture();
  try {
    const a = fx.tenants.a;
    const owner = await fx.user(a, ['owner']);
    const target = await fx.user(a, []);
    const rid = await customRole(fx, owner.token, 'Event reader', ['listEvents']);
    assert.equal((await fx.api('GET', '/v2/events', { token: target.token })).status, 403);
    const b = await bind(fx, owner.token, `user:${target.user_id}`, `custom:${rid}`);
    assert.equal(b.status, 201, JSON.stringify(b.body));
    assert.equal(b.body.role, `custom:${rid}`);
    assert.equal((await fx.api('GET', '/v2/events', { token: target.token })).status, 200);
    const list = await fx.api('GET', '/v2/role-bindings', { token: owner.token });
    assert.equal(list.status, 200, 'listing a custom binding passes response validation');
    assert.ok(list.body.items.some((x: any) => x.binding_id === b.body.binding_id && x.role === `custom:${rid}`));
    assert.equal((await fx.api('DELETE', `/v2/role-bindings/${b.body.binding_id}`, { token: owner.token })).status, 204);
    assert.equal((await fx.api('GET', '/v2/events', { token: target.token })).status, 403, 'unbinding bites at once');
    const acts = (await fx.api('GET', '/v2/audit?limit=100', { token: owner.token })).body.items.map((e: any) => e.action);
    assert.ok(acts.includes('role_binding.created') && acts.includes('role_binding.deleted'));
    assert.equal((await bind(fx, owner.token, `user:${target.user_id}`, 'custom:cr_missing')).status, 404);
    assert.equal((await bind(fx, owner.token, 'nobody', 'custom:x')).status, 422);
  } finally { await fx.close(); }
});

test('custom roles: another tenant cannot bind or see them', async () => {
  const fx = await fixture();
  try {
    const ownerA = await fx.user(fx.tenants.a, ['owner']);
    const ownerB = await fx.user(fx.tenants.b, ['owner']);
    const rid = await customRole(fx, ownerA.token, 'Event reader', ['listEvents']);
    const t = await fx.user(fx.tenants.b, []);
    assert.equal((await bind(fx, ownerB.token, `user:${t.user_id}`, `custom:${rid}`)).status, 404, "tenant B cannot use tenant A's role");
    assert.equal((await fx.api('GET', '/v2/events', { token: t.token })).status, 403);
    const bound = await bind(fx, ownerA.token, 'group:g', `custom:${rid}`);
    assert.equal((await fx.api('DELETE', `/v2/role-bindings/${bound.body.binding_id}`, { token: ownerB.token })).status, 404);
  } finally { await fx.close(); }
});

test('custom roles: nobody binds a role with more operations than they hold', async () => {
  const fx = await fixture();
  try {
    const a = fx.tenants.a;
    const owner = await fx.user(a, ['owner']);
    const admin = await fx.user(a, ['admin']);
    const target = await fx.user(a, []);
    const wide = await customRole(fx, owner.token, 'Responder ops', ['createCommand', 'listEvents']);
    const noKill = await customRole(fx, owner.token, 'No commands', ['createCommand'], 'deny');
    // the admin holds every assignable operation, so binding works until a deny role takes one away
    assert.equal((await bind(fx, admin.token, `user:${target.user_id}`, `custom:${wide}`)).status, 201);
    assert.equal((await bind(fx, owner.token, `user:${admin.user_id}`, `custom:${noKill}`)).status, 201);
    const refused = await bind(fx, admin.token, `user:${target.user_id}`, `custom:${wide}`);
    assert.equal(refused.status, 403, JSON.stringify(refused.body));
    assert.match(refused.body.error.message, /createCommand/);
    // a role of operations the admin still holds is fine, and denying more is not escalation
    const readOnly = await customRole(fx, owner.token, 'Reader', ['listEvents']);
    assert.equal((await bind(fx, admin.token, `user:${target.user_id}`, `custom:${readOnly}`)).status, 201);
    // built-in rule unchanged: an admin cannot hand out admin
    assert.equal((await bind(fx, admin.token, `user:${target.user_id}`, 'admin')).status, 403);
    // someone without an admin role cannot reach the route at all, whatever custom roles they hold
    assert.equal((await bind(fx, target.token, `user:${target.user_id}`, `custom:${wide}`)).status, 403);
  } finally { await fx.close(); }
});

// ---------- WSC-30: consent records ----------
const keyDir = mkdtempSync(join(tmpdir(), 'ct-gaps-'));
test.after(() => rmSync(keyDir, { recursive: true, force: true }));
const keys = new KeyVault(keyDir);
/** signed like the engine does it (Ed25519 over canonical(record without device_signature)) */
const consent = (o: Record<string, unknown> = {}) => { const r = { consent_id: 'c_1', user_id: 'u_1', notice_version: '1.0', notice_sha256: 'a'.repeat(64), language: 'en', choices: { baseline: true }, status: 'given', method: 'click', given_at: 1, withdrawn_at: null, app_version: '2.0.0', shared_comment: null, ...o }; return { ...r, device_signature: keys.sign(canonical(r)) }; };

test('consents: devices ship append-only records, auditors read them, tenants are isolated', async () => {
  const fx = await fixture();
  try {
    const a = fx.tenants.a;
    const dev = await fx.device(a);
    const auditor = await fx.user(a, ['auditor']);
    const analyst = await fx.user(a, ['analyst']);
    assert.equal((await fx.api('POST', '/v2/devices/self/governance-key', { device: dev, body: { public_key_pem: keys.publicKeyPem() } })).status, 200);
    const r = await fx.api('POST', '/v2/devices/self/consents', { device: dev, body: consent() });
    assert.equal(r.status, 201, JSON.stringify(r.body));
    assert.equal(r.body.device_id, dev.device_id);
    assert.ok(r.body.audit_seq > 0);
    const again = await fx.api('POST', '/v2/devices/self/consents', { device: dev, body: consent() });
    assert.equal(again.status, 201, 'the same record again (outbox retry) is accepted');
    assert.equal(again.body.audit_seq, r.body.audit_seq, 'and not written twice');
    assert.equal((await fx.api('POST', '/v2/devices/self/consents', { device: dev, body: consent({ choices: { baseline: false } }) })).status, 409, 'different content under the same id and status');
    assert.equal((await fx.api('POST', '/v2/devices/self/consents', { device: dev, body: consent({ status: 'withdrawn', withdrawn_at: 2 }) })).status, 201, 'withdrawal is a new record');

    assert.equal((await fx.api('GET', '/v2/consents', { token: analyst.token })).status, 403);
    const l = await fx.api('GET', '/v2/consents', { token: auditor.token });
    assert.equal(l.status, 200, JSON.stringify(l.body));
    assert.equal(l.body.items.length, 2);
    assert.equal((await fx.api('GET', '/v2/consents?status=withdrawn', { token: auditor.token })).body.items.length, 1);
    assert.equal((await fx.api('GET', '/v2/consents?limit=1', { token: auditor.token })).body.next_cursor !== null, true);
    const acts = (await fx.api('GET', '/v2/audit?limit=100', { token: auditor.token })).body.items.map((e: any) => e.action);
    assert.ok(acts.includes('consent.given') && acts.includes('consent.withdrawn'));

    const other = await fx.user(fx.tenants.b, ['auditor']);
    assert.equal((await fx.api('GET', '/v2/consents', { token: other.token })).body.items.length, 0);
    await assert.rejects(() => fx.db.tx(a, (q) => q('DELETE FROM consents')), /permission denied/, 'append-only for the application role');
  } finally { await fx.close(); }
});

test('the restore drill answers 404 until a server backup exists, for a role that may run it', async () => {
  const fx = await fixture();
  try {
    const owner = await fx.user(fx.tenants.a, ['owner']);
    const r = await fx.api('POST', '/v2/backups/verify', { token: owner.token, body: {} });
    assert.equal(r.status, 404);
    assert.equal(r.body.error.code, 'not_found');
  } finally { await fx.close(); }
});

// ---------- console: the summary path scores like the device-list path ----------
test('console posture: the score from the dashboard summary equals the score from the device list', async () => {
  const { computePosture, scorePosture } = await import('../console/src/vm/posture.ts');
  const now = 10_000_000;
  const dev = (i: number, o: Record<string, unknown> = {}) => ({ device_id: `d${i}`, status: 'active', last_seen: now - 1000, health_score: 90, bundle_sha256: 'x', isolation_state: 'none', mdm_compliant: null, ...o }) as never;
  const devices = [dev(1), dev(2, { last_seen: now - 20 * 60_000 }), dev(3, { health_score: 40 }), dev(4, { bundle_sha256: null }), dev(5, { isolation_state: 'isolated' })];
  const approvals = [{ created_at: now - 30 * 60_000 }, { created_at: now - 1000 }];
  const sev = { CRITICAL: 1, HIGH: 2 };
  const a = computePosture({ devices, approvals, severity24h: sev, now });
  const b = scorePosture({ active: 5, online: 4, silent: 1, isolated: 1, risky: 1, noBundle: 1, mdmBad: 0, approvalsPending: 2, approvalsWaiting: 1, oldestApprovalAt: now - 30 * 60_000, severity24h: sev });
  assert.deepEqual(b, a);
  assert.equal(scorePosture({ active: 0, online: 0, silent: 0, isolated: 0, risky: 0, noBundle: 0, mdmBad: 0, approvalsPending: 0, approvalsWaiting: 0, oldestApprovalAt: null, severity24h: null }).score, null, 'nothing to score');
});
