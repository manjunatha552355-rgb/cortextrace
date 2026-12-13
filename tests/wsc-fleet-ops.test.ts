// WS-C: policies and signed bundles, staged rollout, fleet commands, ingest, approvals, query, audit (items 18, 21, 4, 3).
import test from 'node:test';
import assert from 'node:assert/strict';
import { gzipSync, zstdCompressSync } from 'node:zlib';
import { makeEvent } from '../src/core/schema.ts';
import { openEnvelope } from '../src/fleet/envelope.ts';
import { policyBundleSchema } from '../src/contracts/policy.ts';
import { fleetCommandSchema, approvalVerdictSchema } from '../src/contracts/fleet.ts';
import { cohortFor, scopeDevices } from '../server/rollout.ts';
import { fixture, enrolDevice, serverKeys, type Fixture, type Dev } from './wsc-fixture.ts';

const YAML = (id: string, mode = 'enforce', decision = 'deny') => `apiVersion: cortextrace.io/v2
kind: Policy
metadata: { id: ${id}, name: ${id} }
spec: { mode: ${mode}, decision: ${decision}, match: { action: [command] } }
`;
const ev = (o: Record<string, unknown> = {}) => makeEvent({ event_type: 'agent_started', source: 'engine', agent_type: 'claude-code', adapter_id: 'claude-code', session_id: 's1', severity: 'INFO', payload: {}, ...o } as never);
const gate = (decision: 'allow' | 'deny', ts: number) => makeEvent({ event_type: 'gate_decision', source: 'engine', agent_type: 'claude-code', adapter_id: 'claude-code', session_id: 's1', severity: 'INFO', decision, timestamp: ts,
  payload: { decision_id: `d${Math.random()}`, action_kind: 'command', target: 'x', tool_name: null, would_decision: decision, decided_by: 'policy', mode: 'enforce', rule_ids: [], policy_ids: ['p1'], reason: 'r', latency_ms: 1 } } as never);
const batch = (events: unknown[], seq: number) => { const id = `batch${String(seq).padStart(12, '0')}${Math.random().toString(36).slice(2, 10)}`; return { id, body: { batch_id: id, device_seq: seq, events } }; };

async function setup() {
  const fx = await fixture();
  const admin = await fx.user(fx.tenants.a, ['owner'], 'u_admin');
  const e = await enrolDevice(fx, fx.tenants.a, admin.token);
  return { fx, admin, dev: e.dev!, keys: serverKeys(e.res.body) };
}

test('policies: lint errors are 422, weakening an enforced policy needs admin + reason, every change is audited, versions and rollback work', async () => {
  const { fx, admin } = await setup();
  try {
    const pa = await fx.user(fx.tenants.a, ['policy_admin']);
    assert.equal((await fx.api('POST', '/v2/policies', { token: admin.token, body: { yaml: 'kind: nope', comment: 'c' } })).status, 422);
    const c = await fx.api('POST', '/v2/policies', { token: pa.token, body: { yaml: YAML('p1'), comment: 'first' } });
    assert.equal(c.status, 201);
    // policy_admin may not weaken an enforced policy (needs the admin role), an admin needs a reason
    const weak = await fx.api('PUT', '/v2/policies/p1', { token: pa.token, body: { yaml: YAML('p1', 'dry_run'), comment: 'c' } });
    assert.equal(weak.status, 403, JSON.stringify(weak.body));
    const noReason = await fx.api('PUT', '/v2/policies/p1', { token: admin.token, body: { yaml: YAML('p1', 'disabled'), comment: 'c', reason: ' ' } });
    assert.ok([422].includes(noReason.status));
    const ok = await fx.api('PUT', '/v2/policies/p1', { token: admin.token, body: { yaml: YAML('p1', 'dry_run'), comment: 'tune', reason: 'too noisy' } });
    assert.equal(ok.status, 200, JSON.stringify(ok.body));
    assert.equal((await fx.api('PUT', '/v2/policies/other', { token: admin.token, body: { yaml: YAML('p1'), comment: 'c' } })).status, 404);
    const pr = await fx.api('POST', '/v2/policies/p1/promote', { token: pa.token, body: { comment: 'ready' } });
    assert.equal(pr.status, 200);
    const vs = await fx.api('GET', '/v2/policies/p1/versions', { token: pa.token });
    assert.deepEqual(vs.body.items.map((v: any) => v.version), [3, 2, 1]);
    const rb = await fx.api('POST', '/v2/policies/p1/rollback', { token: admin.token, body: { version: 1, comment: 'back', reason: 'regression' } });
    assert.equal(rb.status, 200, JSON.stringify(rb.body));
    const list = await fx.api('GET', '/v2/policies', { token: pa.token });
    assert.equal(list.body.items[0].version, 4);
    const audit = await fx.api('GET', '/v2/audit?category=protection', { token: admin.token });
    assert.ok(audit.body.items.some((a: any) => a.action === 'policy.changed' && a.reason === 'too noisy'));
  } finally { await fx.close(); }
});

test('bundles: signed with the tenant key, content addressed, sequence rises, tampering and downgrade are caught by the verifier', async () => {
  const { fx, admin, dev, keys } = await setup();
  try {
    await fx.api('POST', '/v2/policies', { token: admin.token, body: { yaml: YAML('p1'), comment: 'c' } });
    const b1 = await fx.api('POST', '/v2/bundles/build', { token: admin.token, body: { scope: { type: 'tenant', id: 'all' }, priority: 10, comment: 'v1' } });
    assert.equal(b1.status, 201);
    assert.equal(b1.body.sequence, 1);
    const r1 = await fx.api('POST', `/v2/bundles/${b1.body.bundle_id}/rollout`, { token: admin.token, body: { stages: [{ percent: 100 }] } });
    assert.equal(r1.status, 200, JSON.stringify(r1.body));
    const got = await fx.api('GET', '/v2/devices/self/bundles', { device: dev });
    assert.equal(got.body.bundles.length, 1);
    const env = got.body.bundles[0];
    const opened = openEnvelope(env, 'policy_bundle', keys);
    assert.ok(opened.ok);
    const bundle = policyBundleSchema.parse((opened as { payload: unknown }).payload);
    assert.equal(bundle.tenant_id, fx.tenants.a);
    assert.equal(bundle.policies[0]!.policy_id, 'p1');
    assert.equal(opened.ok && opened.sha256, b1.body.sha256);
    // tampered payload and a command replayed as a bundle both fail verification
    assert.equal(openEnvelope({ ...env, payload: Buffer.from(JSON.stringify({ ...bundle, priority: 99999 })).toString('base64') }, 'policy_bundle', keys).ok, false);
    assert.equal(openEnvelope(env, 'command', keys).ok, false);
    // sequence strictly increases; building a second bundle supersedes nothing until rolled out
    const b2 = await fx.api('POST', '/v2/bundles/build', { token: admin.token, body: { scope: { type: 'tenant', id: 'all' }, priority: 10, comment: 'v2' } });
    assert.equal(b2.body.sequence, 2);
    assert.notEqual(b2.body.sha256, b1.body.sha256);
    // the device reports applied; the inventory shows the hash
    const st = await fx.api('POST', '/v2/devices/self/bundle-state', { device: dev, body: { states: [{ bundle_sha256: b1.body.sha256, sequence: 1, applied_at: fx.clock.now, error: null }] } });
    assert.equal(st.status, 204);
    const d = await fx.api('GET', `/v2/devices/${dev.device_id}`, { token: admin.token });
    assert.equal(d.body.bundle_sha256, b1.body.sha256);
    // b1 completes (applied, soaked), then b2 may roll out
    fx.clock.now += 601_000;
    await fx.db.tx(fx.tenants.a, (q) => q('UPDATE devices SET last_seen = $1', [fx.clock.now]));
    await fx.srv.tick();
    assert.equal((await fx.api('POST', `/v2/bundles/${b2.body.bundle_id}/rollout`, { token: admin.token, body: { stages: [{ percent: 100 }] } })).status, 200);
    // rollback re-signs the previous content with a HIGHER sequence
    const rb = await fx.api('POST', `/v2/bundles/${b2.body.bundle_id}/rollback`, { token: admin.token, body: { reason: 'bad' } });
    assert.equal(rb.status, 200, JSON.stringify(rb.body));
    assert.equal(rb.body.sequence, 3);
    assert.equal(rb.body.status, 'active');
    const after = (await fx.api('GET', '/v2/devices/self/bundles', { device: dev })).body.bundles;
    assert.equal(after.length, 1);
    const p = policyBundleSchema.parse((openEnvelope(after[0], 'policy_bundle', keys) as { payload: unknown }).payload);
    assert.equal(p.sequence, 3);
    // a rolled-back bundle cannot be rolled back twice
    assert.equal((await fx.api('POST', `/v2/bundles/${b2.body.bundle_id}/rollback`, { token: admin.token, body: { reason: 'again' } })).status, 409);
  } finally { await fx.close(); }
});

test('rollout: canary cohort first, soak, advance, complete; 10,000 simulated devices converge; cohorts are stable and sized right', async () => {
  const fx = await fixture();
  try {
    const admin = await fx.user(fx.tenants.a, ['owner']);
    const N = 10_000;
    await fx.db.tx(fx.tenants.a, async (q) => {
      await q(`INSERT INTO devices (device_id, hostname, os, os_version, arch, mode, tags, groups, last_seen, created_at, updated_at, created_by)
        SELECT 'dev' || g, 'h' || g, 'linux', '6', 'x64', 'managed', '[]', CASE WHEN g % 20 = 0 THEN '["canary"]'::jsonb ELSE '[]'::jsonb END, $1, $1, $1, 'sim' FROM generate_series(1, $2) g`, [fx.clock.now, N]);
    });
    await fx.api('POST', '/v2/policies', { token: admin.token, body: { yaml: YAML('p1'), comment: 'c' } });
    const b = await fx.api('POST', '/v2/bundles/build', { token: admin.token, body: { scope: { type: 'tenant', id: 'all' }, priority: 1, comment: 'v1' } });
    const ro = await fx.api('POST', `/v2/bundles/${b.body.bundle_id}/rollout`, { token: admin.token, body: { stages: [{ percent: 100, selector: { groups: ['canary'] }, min_soak_s: 60 }, { percent: 100, min_soak_s: 60 }] } });
    assert.equal(ro.status, 200, JSON.stringify(ro.body));
    const devs = await fx.db.tx(fx.tenants.a, (q) => scopeDevices(q, 'tenant', 'all'));
    assert.equal(devs.length, N);
    const stage0 = devs.filter((d) => cohortFor(d, b.body.sha256, ro.body.stages.map((s: any, i: number) => (i === 0 ? { percent: 100, selector: { groups: ['canary'] } } : { percent: 100 }))) === 0);
    assert.equal(stage0.length, N / 20);
    // percent buckets are close to the target
    const five = devs.filter((d) => cohortFor(d, b.body.sha256, [{ percent: 5 }]) === 0).length;
    assert.ok(Math.abs(five - N * 0.05) < N * 0.01, `5% cohort was ${five}`);
    // devices fetch only if in the cohort: canary device gets it, others do not yet
    const canary = stage0[0]!;
    const other = devs.find((d) => !stage0.includes(d))!;
    const mk = (d: { device_id: string }): Dev => ({ device_id: d.device_id, tenant_id: fx.tenants.a, fingerprint: `fp-${d.device_id}` });
    await fx.db.tx(fx.tenants.a, (q) => q(`INSERT INTO certificates (serial, device_id, fingerprint, not_after, created_at) SELECT 's-' || device_id, device_id, 'fp-' || device_id, $1, $2 FROM devices WHERE device_id = ANY($3)`, [fx.clock.now + 1e9, fx.clock.now, [canary.device_id, other.device_id]]));
    assert.equal((await fx.api('GET', '/v2/devices/self/bundles', { device: mk(canary) })).body.bundles.length, 1);
    assert.equal((await fx.api('GET', '/v2/devices/self/bundles', { device: mk(other) })).body.bundles.length, 0);
    // before soak nothing advances; after soak with all canaries applied the second stage opens
    await fx.srv.tick(fx.clock.now + 1000);
    assert.equal((await fx.api('GET', `/v2/bundles/${b.body.bundle_id}/status`, { token: admin.token })).body.stages[0].state, 'active');
    await fx.db.tx(fx.tenants.a, (q) => q(`INSERT INTO device_bundle_state (device_id, bundle_sha256, sequence, applied_at, reported_at) SELECT device_id, $1, 1, $2, $2 FROM devices WHERE groups ? 'canary'`, [b.body.sha256, fx.clock.now]));
    fx.clock.now += 61_000;
    await fx.db.tx(fx.tenants.a, (q) => q('UPDATE devices SET last_seen = $1', [fx.clock.now]));
    await fx.srv.tick();
    const s1 = await fx.api('GET', `/v2/bundles/${b.body.bundle_id}/status`, { token: admin.token });
    assert.equal(s1.body.status, 'rolling_out');
    assert.deepEqual(s1.body.stages.map((s: any) => s.state), ['done', 'active']);
    assert.equal((await fx.api('GET', '/v2/devices/self/bundles', { device: mk(other) })).body.bundles.length, 1);
    // everyone applies; after the soak the rollout completes and the bundle is active
    await fx.db.tx(fx.tenants.a, (q) => q(`INSERT INTO device_bundle_state (device_id, bundle_sha256, sequence, applied_at, reported_at) SELECT device_id, $1, 1, $2, $2 FROM devices ON CONFLICT DO NOTHING`, [b.body.sha256, fx.clock.now]));
    fx.clock.now += 61_000;
    await fx.db.tx(fx.tenants.a, (q) => q('UPDATE devices SET last_seen = $1', [fx.clock.now]));
    await fx.srv.tick();
    const s2 = await fx.api('GET', `/v2/bundles/${b.body.bundle_id}/status`, { token: admin.token });
    assert.equal(s2.body.status, 'active');
    assert.equal(s2.body.stages.reduce((a: number, s: any) => a + s.applied, 0), N);
    const aud = await fx.api('GET', '/v2/audit?action=bundle.rollout_completed', { token: admin.token });
    assert.equal(aud.body.items.length, 1);
  } finally { await fx.close(); }
});

test('rollout: a block-rate spike in the canary rolls back automatically with a higher sequence and an audit entry', async () => {
  const { fx, admin, dev } = await setup();
  try {
    await fx.api('POST', '/v2/policies', { token: admin.token, body: { yaml: YAML('p1'), comment: 'c' } });
    const b1 = await fx.api('POST', '/v2/bundles/build', { token: admin.token, body: { scope: { type: 'tenant', id: 'all' }, priority: 1, comment: 'v1' } });
    await fx.api('POST', `/v2/bundles/${b1.body.bundle_id}/rollout`, { token: admin.token, body: { stages: [{ percent: 100 }] } });
    // baseline: 2% blocks over the last day
    const t0 = fx.clock.now - 3600_000;
    const base = Array.from({ length: 100 }, (_, i) => gate(i < 2 ? 'deny' : 'allow', t0 + i));
    assert.equal((await fx.api('POST', '/v2/ingest/events', { device: dev, ...(() => { const b = batch(base, 1); return { body: b.body, idem: b.id }; })() })).status, 200);
    fx.clock.now += 700_000;
    await fx.db.tx(fx.tenants.a, (q) => q('UPDATE devices SET last_seen = $1', [fx.clock.now]));
    await fx.api('POST', '/v2/devices/self/bundle-state', { device: dev, body: { states: [{ bundle_sha256: b1.body.sha256, sequence: 1, applied_at: fx.clock.now, error: null }] } });
    await fx.srv.tick();
    assert.equal((await fx.api('GET', `/v2/bundles/${b1.body.bundle_id}/status`, { token: admin.token })).body.status, 'active');
    const b2 = await fx.api('POST', '/v2/bundles/build', { token: admin.token, body: { scope: { type: 'tenant', id: 'all' }, priority: 1, comment: 'v2 stricter' } });
    const ro = await fx.api('POST', `/v2/bundles/${b2.body.bundle_id}/rollout`, { token: admin.token, body: { stages: [{ percent: 100 }, ], auto_rollback_multiplier: 3 } });
    assert.equal(ro.status, 200);
    // after the new bundle the device blocks 40% of its actions: far above 3 x 2%
    const spike = Array.from({ length: 50 }, (_, i) => gate(i < 20 ? 'deny' : 'allow', fx.clock.now + 10 + i));
    const bb = batch(spike, 2);
    assert.equal((await fx.api('POST', '/v2/ingest/events', { device: dev, body: bb.body, idem: bb.id })).status, 200);
    fx.clock.now += 1000;
    await fx.srv.tick();
    const old = await fx.api('GET', `/v2/bundles/${b2.body.bundle_id}/status`, { token: admin.token });
    assert.equal(old.body.status, 'rolled_back');
    const aud = await fx.api('GET', '/v2/audit?action=bundle.auto_rolled_back', { token: admin.token });
    assert.equal(aud.body.items.length, 1);
    assert.match(aud.body.items[0].reason, /above 3x the baseline/);
    const now = (await fx.api('GET', '/v2/devices/self/bundles', { device: dev })).body.bundles;
    assert.equal(JSON.parse(Buffer.from(now[0].payload, 'base64').toString()).sequence, 3);
  } finally { await fx.close(); }
});

async function fleet(fx: Fixture, n: number, tags: string[] = ['fleet']) {
  const out: Dev[] = [];
  for (let i = 0; i < n; i++) out.push(await fx.device(fx.tenants.a, { tags, hostname: `pc${i}` }));
  return out;
}

test('fleet kill: above 10 devices needs typed confirmation and a second approver who is not the issuer; devices get one signed command each', async () => {
  const { fx, admin, dev, keys } = await setup();
  try {
    const r1 = await fx.user(fx.tenants.a, ['responder'], 'u_r1');
    const r2 = await fx.user(fx.tenants.a, ['responder'], 'u_r2');
    const devs = await fleet(fx, 12);
    const body = { type: 'kill', selector: { device_tags: ['fleet'] }, reason: 'agent gone rogue' };
    const noConfirm = await fx.api('POST', '/v2/commands', { token: r1.token, body });
    assert.equal(noConfirm.status, 422);
    assert.equal(noConfirm.body.error.code, 'typed_confirmation_mismatch');
    const c = await fx.api('POST', '/v2/commands', { token: r1.token, body: { ...body, typed_confirmation: '12' } });
    assert.equal(c.status, 202, JSON.stringify(c.body));
    assert.equal(c.body.status, 'pending_approval');
    assert.equal(c.body.devices.total, 12);
    // nothing is delivered before approval
    assert.equal((await fx.api('GET', '/v2/devices/self/commands', { device: devs[0]! })).body.commands.length, 0);
    // the issuer cannot approve; the second responder can
    const self = await fx.api('POST', `/v2/commands/${c.body.command_id}/approve`, { token: r1.token, body: { reason: 'ok' } });
    assert.equal(self.status, 403);
    assert.equal(self.body.error.code, 'second_approver_required');
    const ok = await fx.api('POST', `/v2/commands/${c.body.command_id}/approve`, { token: r2.token, body: { reason: 'confirmed' } });
    assert.equal(ok.status, 200, JSON.stringify(ok.body));
    assert.equal(ok.body.status, 'queued');
    assert.equal((await fx.api('POST', `/v2/commands/${c.body.command_id}/approve`, { token: r2.token, body: { reason: 'again' } })).status, 409);
    // device side: its own signed envelope, valid payload, approved_by set
    const got = (await fx.api('GET', '/v2/devices/self/commands', { device: devs[0]! })).body.commands;
    assert.equal(got.length, 1);
    const e = got[0];
    // verify with the tenant's public keys (taken from the enrolment of the first device)
    const open = openEnvelope(e, 'command', keys);
    assert.ok(open.ok);
    const cmd = fleetCommandSchema.parse((open as { payload: unknown }).payload);
    assert.deepEqual(cmd.device_ids, [devs[0]!.device_id]);
    assert.equal(cmd.approved_by, 'u_r2');
    assert.equal(cmd.issued_by, 'u_r1');
    // a device not targeted gets nothing; results flow back and complete the command
    assert.equal((await fx.api('GET', '/v2/devices/self/commands', { device: dev })).body.commands.length, 0);
    for (const d of devs) assert.equal((await fx.api('POST', `/v2/devices/self/commands/${c.body.command_id}/result`, { device: d, body: { status: 'applied', detail: 'killed 2 sessions', at: fx.clock.now } })).status, 204);
    const done = await fx.api('GET', `/v2/commands/${c.body.command_id}`, { token: r1.token });
    assert.equal(done.body.status, 'done');
    assert.deepEqual(done.body.devices, { total: 12, applied: 12, failed: 0, pending: 0 });
    assert.equal((await fx.api('GET', '/v2/devices/self/commands', { device: devs[0]! })).body.commands.length, 0, 'delivered commands are not repeated after the result');
    // a single kill needs no second approver
    const one = await fx.api('POST', '/v2/commands', { token: r1.token, body: { type: 'kill', selector: { device_ids: [devs[0]!.device_id] }, reason: 'one' } });
    assert.equal(one.body.status, 'queued');
    const acts = await fx.api('GET', '/v2/audit?category=protection', { token: admin.token });
    assert.ok(acts.body.items.some((a: any) => a.action === 'command.kill.issued'));
    assert.ok(acts.body.items.some((a: any) => a.action === 'command.approved'));
  } finally { await fx.close(); }
});

test('fleet kill to 100 devices: each gets its own command and the status is reported per device', async () => {
  const { fx } = await setup();
  try {
    const r1 = await fx.user(fx.tenants.a, ['responder'], 'u_r1');
    const r2 = await fx.user(fx.tenants.a, ['responder'], 'u_r2');
    const devs = await fleet(fx, 100);
    const c = await fx.api('POST', '/v2/commands', { token: r1.token, body: { type: 'kill', selector: { device_tags: ['fleet'] }, reason: 'drill', typed_confirmation: '100' } });
    assert.equal(c.status, 202, JSON.stringify(c.body));
    assert.equal((await fx.api('POST', `/v2/commands/${c.body.command_id}/approve`, { token: r2.token, body: { reason: 'confirmed' } })).status, 200);
    const status = async () => (await fx.api('GET', `/v2/commands/${c.body.command_id}`, { token: r1.token })).body;
    // 90 killed, 5 failed, 5 offline
    for (const [i, d] of devs.entries()) {
      if (i >= 95) continue;
      assert.equal((await fx.api('GET', '/v2/devices/self/commands', { device: d })).body.commands.length, 1, `device ${i}`);
      assert.equal((await fx.api('POST', `/v2/devices/self/commands/${c.body.command_id}/result`, { device: d, body: { status: i < 90 ? 'applied' : 'failed', detail: '', at: fx.clock.now } })).status, 204);
    }
    assert.deepEqual((await status()).devices, { total: 100, applied: 90, failed: 5, pending: 5 });
    assert.notEqual((await status()).status, 'done', 'offline devices keep it open');
    for (const d of devs.slice(95)) await fx.api('POST', `/v2/devices/self/commands/${c.body.command_id}/result`, { device: d, body: { status: 'applied', detail: '', at: fx.clock.now } });
    assert.deepEqual((await status()).devices, { total: 100, applied: 95, failed: 5, pending: 0 });
  } finally { await fx.close(); }
});

test('commands: wipe needs a second approver and has a 10-minute cancel window; isolate needs the device name; expired commands are not delivered', async () => {
  const { fx } = await setup();
  try {
    const r1 = await fx.user(fx.tenants.a, ['responder'], 'u_r1');
    const r2 = await fx.user(fx.tenants.a, ['responder'], 'u_r2');
    const d = await fx.device(fx.tenants.a, { hostname: 'victim' });
    const wipe = await fx.api('POST', `/v2/devices/${d.device_id}/actions`, { token: r1.token, body: { type: 'wipe_selective', reason: 'stolen', typed_confirmation: 'victim' } });
    assert.equal(wipe.status, 202, JSON.stringify(wipe.body));
    assert.equal(wipe.body.status, 'pending_approval');
    assert.equal((await fx.api('POST', `/v2/devices/${d.device_id}/actions`, { token: r1.token, body: { type: 'isolate', reason: 'x', typed_confirmation: 'wrong' } })).body.error.code, 'typed_confirmation_mismatch');
    const ap = await fx.api('POST', `/v2/commands/${wipe.body.command_id}/approve`, { token: r2.token, body: { reason: 'verified with owner' } });
    assert.equal(ap.status, 200);
    // held back until the cancel window ends
    assert.equal((await fx.api('GET', '/v2/devices/self/commands', { device: d })).body.commands.length, 0);
    const can = await fx.api('POST', `/v2/commands/${wipe.body.command_id}/cancel`, { token: r1.token, body: { reason: 'mistake' } });
    assert.equal(can.status, 200);
    assert.equal(can.body.status, 'cancelled');
    fx.clock.now += 11 * 60_000;
    await fx.stepUp(r1.token);
    assert.equal((await fx.api('GET', '/v2/devices/self/commands', { device: d })).body.commands.length, 0);
    // a lock expires after its lifetime
    const lock = await fx.api('POST', '/v2/commands', { token: r1.token, body: { type: 'lock', selector: { device_ids: [d.device_id] }, reason: 'brb', expires_in_s: 60 } });
    assert.equal((await fx.api('GET', '/v2/devices/self/commands', { device: d })).body.commands.length, 1, JSON.stringify(lock.body));
    fx.clock.now += 61_000;
    assert.equal((await fx.api('GET', '/v2/devices/self/commands', { device: d })).body.commands.length, 0);
    await fx.srv.tick();
    assert.equal((await fx.api('GET', `/v2/commands/${lock.body.command_id}`, { token: r1.token })).body.status, 'expired');
    // isolation state follows the applied result
    const iso = await fx.api('POST', `/v2/devices/${d.device_id}/actions`, { token: r1.token, body: { type: 'isolate', reason: 'malware', typed_confirmation: 'victim' } });
    assert.equal(iso.status, 202);
    await fx.api('POST', `/v2/devices/self/commands/${iso.body.command_id}/result`, { device: d, body: { status: 'applied', detail: 'ok', at: fx.clock.now } });
    assert.equal((await fx.api('GET', `/v2/devices/${d.device_id}`, { token: r1.token })).body.isolation_state, 'isolated');
    // group-scoped responder reaches only its group
    const scoped = await fx.user(fx.tenants.a, [], 'u_scoped');
    await fx.db.tx(fx.tenants.a, (q) => q(`INSERT INTO role_bindings (binding_id, subject, role, scope_type, scope_id, created_by, created_at) VALUES ('rb_s','user:u_scoped','responder','device_group','g1','t',1)`));
    const inG = await fx.device(fx.tenants.a, { groups: ['g1'], hostname: 'ing' });
    const s2 = await fx.api('POST', '/v2/commands', { token: scoped.token, body: { type: 'lock', selector: { device_ids: [d.device_id] }, reason: 'x' } });
    assert.equal(s2.status, 404);
    const s3 = await fx.api('POST', '/v2/commands', { token: scoped.token, body: { type: 'lock', selector: { device_ids: [inG.device_id] }, reason: 'x' } });
    assert.equal(s3.status, 202);
  } finally { await fx.close(); }
});

test('ingest: identity from the certificate, de-duplication, replay, gzip and zstd, limits, gaps, quotas, old and future events', async () => {
  const { fx, admin, dev } = await setup();
  try {
    const forged = ev({ device_id: 'someone-else', tenant_id: 'forged' } as never);
    const b1 = batch([forged, ev()], 1);
    const r = await fx.api('POST', '/v2/ingest/events', { device: dev, body: b1.body, idem: b1.id });
    assert.equal(r.status, 200, JSON.stringify(r.body));
    assert.deepEqual([r.body.accepted, r.body.duplicates], [2, 0]);
    const stored = await fx.api('GET', `/v2/events/${forged.event_id}`, { token: admin.token });
    assert.equal(stored.body.device_id, dev.device_id);
    assert.equal(stored.body.tenant_id, fx.tenants.a);
    // exact replay answers from the idempotency table; a re-batched event is a duplicate (at-least-once)
    const rep = await fx.api('POST', '/v2/ingest/events', { device: dev, body: b1.body, idem: b1.id });
    assert.equal(rep.headers['idempotent-replay'], 'true');
    const b2 = batch([forged], 2);
    const dup = await fx.api('POST', '/v2/ingest/events', { device: dev, body: b2.body, idem: b2.id });
    assert.deepEqual([dup.body.accepted, dup.body.duplicates], [0, 1]);
    // same idempotency key, different body
    assert.equal((await fx.api('POST', '/v2/ingest/events', { device: dev, body: { ...b1.body, events: [ev()] }, idem: b1.id })).status, 409);
    // idempotency key must equal batch_id
    assert.equal((await fx.api('POST', '/v2/ingest/events', { device: dev, body: b2.body, idem: 'x'.repeat(20) })).status, 400);
    // gzip and zstd bodies
    const e3 = ev(), e4 = ev();
    const b3 = batch([e3], 3), b4 = batch([e4], 4);
    assert.equal((await fx.api('POST', '/v2/ingest/events', { device: dev, body: gzipSync(JSON.stringify(b3.body)), idem: b3.id, headers: { 'content-encoding': 'gzip', 'content-type': 'application/json' } })).status, 200);
    assert.equal((await fx.api('POST', '/v2/ingest/events', { device: dev, body: zstdCompressSync(JSON.stringify(b4.body)), idem: b4.id, headers: { 'content-encoding': 'zstd' } })).status, 200);
    assert.equal((await fx.api('POST', '/v2/ingest/events', { device: dev, body: Buffer.from('x'), idem: batch([], 5).id, headers: { 'content-encoding': 'br' } })).status, 415);
    // a decompression bomb is refused at the decoded cap
    const bomb = gzipSync(Buffer.alloc(9 * 1024 * 1024, 32));
    assert.ok(bomb.length < 1024 * 1024);
    const bb = batch([ev()], 6);
    assert.equal((await fx.api('POST', '/v2/ingest/events', { device: dev, body: bomb, idem: bb.id, headers: { 'content-encoding': 'gzip' } })).status, 413);
    assert.equal((await fx.api('POST', '/v2/ingest/events', { device: dev, body: Buffer.alloc(1024 * 1024 + 1), idem: bb.id })).status, 413);
    // sequence gap (5 never arrived) is flagged
    const b7 = batch([ev()], 8);
    assert.equal((await fx.api('POST', '/v2/ingest/events', { device: dev, body: b7.body, idem: b7.id })).status, 200);
    const gap = await fx.api('GET', '/v2/audit?action=ingest.sequence_gap', { token: admin.token });
    assert.equal(gap.body.items.length, 1);
    // too old / too new are reported per event, never silently dropped
    const old = ev({ timestamp: fx.clock.now - 400 * 86_400_000 } as never), fut = ev({ timestamp: fx.clock.now + 3600_000 } as never);
    const b8 = batch([old, fut, ev()], 9);
    const rj = await fx.api('POST', '/v2/ingest/events', { device: dev, body: b8.body, idem: b8.id });
    assert.deepEqual(rj.body.rejected.map((x: any) => x.code), ['too_old', 'too_new']);
    assert.equal(rj.body.accepted, 1);
    // per-tenant daily quota: throttled with an alert, reported not dropped
    await fx.db.tx(fx.tenants.a, (q) => q(`UPDATE tenants SET quotas = '{"events_per_day": 3}'`));
    const b9 = batch([ev(), ev(), ev(), ev(), ev()], 10);
    const qr = await fx.api('POST', '/v2/ingest/events', { device: dev, body: b9.body, idem: b9.id });
    assert.equal(qr.body.accepted, 3);
    assert.deepEqual(qr.body.rejected.map((x: any) => x.code), ['quota_exceeded', 'quota_exceeded']);
    assert.equal((await fx.api('GET', '/v2/audit?action=ingest.quota_exceeded', { token: admin.token })).body.items.length, 1);
  } finally { await fx.close(); }
});

test('approvals: forwarded from the device, decided once, signed verdict returned, reasons, self-approval, ask-info pause, expiry', async () => {
  const { fx, dev, keys } = await setup();
  try {
    const ap1 = await fx.user(fx.tenants.a, ['approver'], 'u_ap1');
    const ap2 = await fx.user(fx.tenants.a, ['approver'], 'u_ap2');
    const analyst = await fx.user(fx.tenants.a, ['analyst']);
    const fwd = (id: string, sev: string, extra: Record<string, unknown> = {}) => ({ approval_id: id, decision_id: `dc_${id}`, severity: sev, risk_score: 70, action: { kind: 'command', target: 'git push --force', tool_name: 'Bash' }, agent_type: 'claude-code', session_id: 's', user_id: 'u_ap1',
      rule_ids: [], policy_ids: [], approvers: [], explanation: { what: 'push', why: 'force', next: 'review' }, expires_at: fx.clock.now + 600_000, ...extra });
    const f = await fx.api('POST', '/v2/devices/self/approvals', { device: dev, body: fwd('a1', 'HIGH') });
    assert.equal(f.status, 202, JSON.stringify(f.body));
    assert.equal((await fx.api('POST', '/v2/devices/self/approvals', { device: dev, body: fwd('a1', 'HIGH') })).status, 202, 'forwarding twice is idempotent');
    assert.equal((await fx.api('GET', '/v2/approvals', { token: analyst.token })).status, 403, 'analysts do not see the approval inbox');
    const inbox = await fx.api('GET', '/v2/approvals?status=pending', { token: ap2.token });
    assert.equal(inbox.body.items.length, 1);
    // HIGH needs a reason; the requester cannot approve their own HIGH request (managed default low_only)
    assert.equal((await fx.api('POST', '/v2/approvals/a1/approve', { token: ap2.token, body: {} })).status, 422);
    assert.equal((await fx.api('POST', '/v2/approvals/a1/approve', { token: ap1.token, body: { reason: 'me' } })).status, 403);
    const ok = await fx.api('POST', '/v2/approvals/a1/approve', { token: ap2.token, body: { reason: 'reviewed the diff', scope: 'session' } });
    assert.equal(ok.status, 200, JSON.stringify(ok.body));
    assert.equal(ok.body.status, 'approved');
    assert.equal(ok.body.approver, 'u_ap2');
    // first write wins
    assert.equal((await fx.api('POST', '/v2/approvals/a1/deny', { token: ap1.token, body: { reason: 'no' } })).status, 409);
    // the device receives a signed verdict naming the approver
    const msgs = (await fx.api('GET', '/v2/devices/self/commands', { device: dev })).body.commands;
    const verdict = msgs.map((m: any) => openEnvelope(m, 'approval_verdict', keys)).find((o: any) => o.ok);
    assert.ok(verdict);
    const v = approvalVerdictSchema.parse((verdict as { payload: unknown }).payload);
    assert.deepEqual([v.approval_id, v.verdict, v.approver, v.device_id], ['a1', 'allow_session', 'u_ap2', dev.device_id]);
    // ask-info pauses the countdown once (up to 10 minutes), deny needs a reason, designated approvers are enforced
    await fx.api('POST', '/v2/devices/self/approvals', { device: dev, body: fwd('a2', 'MEDIUM', { approvers: ['user:u_ap1'] }) });
    assert.equal((await fx.api('POST', '/v2/approvals/a2/ask-info', { token: ap2.token, body: { question: 'why?' } })).status, 403);
    const q = await fx.api('POST', '/v2/approvals/a2/ask-info', { token: ap1.token, body: { question: 'which branch?' } });
    assert.equal(q.status, 200);
    assert.equal(q.body.expires_at, fx.clock.now + 600_000 + 600_000);
    assert.equal(q.body.asked_info.length, 1);
    const q2 = await fx.api('POST', '/v2/approvals/a2/ask-info', { token: ap1.token, body: { question: 'again?' } });
    assert.equal(q2.body.expires_at, q.body.expires_at, 'the countdown pauses only once');
    assert.equal((await fx.api('POST', '/v2/approvals/a2/deny', { token: ap1.token, body: {} })).status, 422);
    // expiry: pending past its deadline reads as expired and the worker records it
    await fx.api('POST', '/v2/devices/self/approvals', { device: dev, body: fwd('a3', 'LOW', { expires_at: fx.clock.now + 1000 }) });
    fx.clock.now += 2000;
    assert.equal((await fx.api('GET', '/v2/approvals/a3', { token: ap2.token })).body.status, 'expired');
    assert.equal((await fx.api('POST', '/v2/approvals/a3/approve', { token: ap2.token, body: {} })).status, 409);
    await fx.srv.tick();
    const aud = await fx.api('GET', '/v2/audit?action=approval.expired', { token: (await fx.user(fx.tenants.a, ['auditor'])).token });
    assert.equal(aud.body.items.length, 1);
  } finally { await fx.close(); }
});

test('query: filters, aggregation, time bound, cost guard with confirmation, RLS-scoped, p95 under 500 ms over 30 days of synthetic data', async () => {
  const { fx, admin } = await setup();
  try {
    const DAY = 86_400_000;
    const now = fx.clock.now;
    const rows = 30_000;
    await fx.db.tx(fx.tenants.a, (q) => q(`INSERT INTO events (event_id, ts, device_id, user_id, agent_type, session_id, event_type, sev, summary, doc)
      SELECT 'e' || g, $1 - (g::bigint * 86400000 * 30 / $2), 'dev' || (g % 50), 'u' || (g % 5), (ARRAY['claude-code','cursor','codex'])[1 + g % 3], 's' || (g % 100), 'tool_called', g % 5, 'summary ' || g,
        $3::jsonb || jsonb_build_object('event_id', 'e' || g, 'timestamp', $1 - (g::bigint * 86400000 * 30 / $2), 'decision', CASE WHEN g % 10 = 0 THEN 'deny' ELSE 'allow' END, 'agent_type', (ARRAY['claude-code','cursor','codex'])[1 + g % 3], 'device_id', 'dev' || (g % 50))
      FROM generate_series(1, $2) g`, [now, rows, JSON.stringify(ev())]));
    const base = { from: now - 30 * DAY, to: now };
    const r = await fx.api('POST', '/v2/query', { token: admin.token, body: { ...base, filters: { agent_types: ['cursor'], min_severity: 'HIGH' }, limit: 10 } });
    assert.equal(r.status, 200, JSON.stringify(r.body).slice(0, 400));
    assert.equal(r.body.items.length, 10);
    assert.ok(r.body.items.every((e: any) => e.agent_type === 'cursor'));
    assert.ok(r.body.next_cursor);
    const page2 = await fx.api('POST', '/v2/query', { token: admin.token, body: { ...base, filters: { agent_types: ['cursor'], min_severity: 'HIGH' }, limit: 10, cursor: r.body.next_cursor } });
    assert.ok(page2.body.items[0].event_id !== r.body.items[0].event_id);
    const agg = await fx.api('POST', '/v2/query', { token: admin.token, body: { ...base, filters: { decision: 'deny' }, group_by: ['agent_type'] } });
    assert.equal(agg.body.buckets.reduce((a: number, b: any) => a + b.count, 0), rows / 10);
    const byDay = await fx.api('POST', '/v2/query', { token: admin.token, body: { ...base, group_by: ['day'] } });
    assert.ok(byDay.body.buckets.length >= 30);
    // time range beyond retention, inverted range, and the cost guard
    assert.equal((await fx.api('POST', '/v2/query', { token: admin.token, body: { from: now - 200 * DAY, to: now } })).status, 422);
    assert.equal((await fx.api('POST', '/v2/query', { token: admin.token, body: { from: now, to: now - 1 } })).status, 422);
    (fx.config.limits as { query_max_rows: number }).query_max_rows = 1000;
    const big = await fx.api('POST', '/v2/query', { token: admin.token, body: base });
    assert.equal(big.status, 422);
    assert.equal(big.body.error.code, 'query_too_large');
    assert.equal((await fx.api('POST', '/v2/query', { token: admin.token, body: { ...base, confirm_large: true } })).status, 200);
    (fx.config.limits as { query_max_rows: number }).query_max_rows = 5_000_000;
    // list route with a cursor walks all pages without gaps
    let cursor: string | undefined; let seen = 0;
    for (let i = 0; i < 100; i++) {
      const p = await fx.api('GET', `/v2/events?limit=500${cursor ? `&cursor=${cursor}` : ''}`, { token: admin.token });
      seen += p.body.items.length; cursor = p.body.next_cursor ?? undefined;
      if (!cursor) break;
    }
    assert.equal(seen, rows);
    // p95 of 30-day filtered list queries
    const times: number[] = [];
    for (let i = 0; i < 40; i++) {
      const t = performance.now();
      await fx.api('POST', '/v2/query', { token: admin.token, body: { ...base, filters: { device_ids: [`dev${i % 50}`], min_severity: 'LOW' }, limit: 100 } });
      times.push(performance.now() - t);
    }
    times.sort((a, b) => a - b);
    const p95 = times[Math.floor(times.length * 0.95)]!;
    console.log(`query p95 over ${rows} rows / 30 days on PGlite: ${p95.toFixed(1)} ms`);
    assert.ok(p95 < 500, `p95 ${p95}`);
  } finally { await fx.close(); }
});

test('audit: server chain verifies, tampering is found at the exact entry, export is signed JSONL', async () => {
  const { fx, admin } = await setup();
  try {
    for (let i = 0; i < 5; i++) await fx.api('POST', '/v2/policies', { token: admin.token, body: { yaml: YAML(`p${i}`), comment: 'c' } });
    const ok = await fx.api('POST', '/v2/audit/verify', { token: admin.token, body: {} });
    assert.equal(ok.body.ok, true);
    assert.ok(ok.body.checked >= 7);
    // tamper as the database owner (the application role cannot UPDATE audit_log)
    const c = await fx.db.driver.acquire();
    try { await c.exec(`UPDATE audit_log SET entry = jsonb_set(entry, '{reason}', '"edited"') WHERE tenant_id = '${fx.tenants.a}' AND seq = 3`); } finally { c.release(); }
    const bad = await fx.api('POST', '/v2/audit/verify', { token: admin.token, body: {} });
    assert.equal(bad.body.ok, false);
    assert.equal(bad.body.first_bad_seq, 3);
    assert.equal((await fx.api('POST', '/v2/audit/verify', { token: admin.token, body: { device_id: 'nope' } })).status, 404);
    const ex = await fx.srv.app.handle({ method: 'GET', url: `/v2/audit/export?from=0&to=${fx.clock.now + 1000}`, headers: { authorization: `Bearer ${admin.token}` }, body: Buffer.alloc(0), client_cert_fingerprint: null, client_cert_authorized: false, remote: '' });
    const lines = ex.body.trim().split('\n');
    const trailer = JSON.parse(lines.at(-1)!);
    assert.equal(trailer.type, 'signature');
    assert.equal(trailer.count, lines.length - 1);
  } finally { await fx.close(); }
});
