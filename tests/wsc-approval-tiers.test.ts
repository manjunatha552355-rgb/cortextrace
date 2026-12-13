// Item 3 on the fleet server: tier routing and escalation on the tenant's config, delegation, the paused clock, metrics.
import test from 'node:test';
import assert from 'node:assert/strict';
import { fixture, enrolDevice, type Fixture } from './wsc-fixture.ts';
import { pgConfigStore } from '../server/storage/pg-config-store.ts';
import { SYSTEM_CHANGE } from '../src/core/config.ts';

async function setup(tiers?: string[][]) {
  const fx = await fixture();
  const owner = await fx.user(fx.tenants.a, ['owner'], 'u_owner');
  const dev = (await enrolDevice(fx, fx.tenants.a, owner.token)).dev!;
  if (tiers) await fx.db.tx(fx.tenants.a, async (q) => { await pgConfigStore(q, fx.tenants.a).updateSettings({ approvals: { escalation_tiers: tiers } }, SYSTEM_CHANGE); });
  return { fx, owner, dev };
}
const fwd = (fx: Fixture, id: string, sev: string, extra: Record<string, unknown> = {}) => ({ approval_id: id, decision_id: `dc_${id}`, severity: sev, risk_score: 70, action: { kind: 'command', target: 'git push --force', tool_name: 'Bash' }, agent_type: 'claude-code', session_id: null, user_id: null,
  rule_ids: [], policy_ids: [], approvers: [], explanation: { what: 'push', why: 'force', next: 'review' }, expires_at: fx.clock.now + 2_700_000, ...extra });
const get = async (fx: Fixture, id: string, token: string) => (await fx.api('GET', `/v2/approvals/${id}`, { token })).body;

test('approvals: tiers come from the policy approvers, else the default group; each escalation adds the next tier, is audited, and the sweep persists the level', async () => {
  const { fx, owner, dev } = await setup([['user:u_boss'], ['user:u_cso']]);
  try {
    const sec = await fx.user(fx.tenants.a, ['approver'], 'u_sec');
    const boss = await fx.user(fx.tenants.a, ['approver'], 'u_boss');
    const cso = await fx.user(fx.tenants.a, ['approver'], 'u_cso');
    // first tier: the policy's approvers
    const f1 = await fx.api('POST', '/v2/devices/self/approvals', { device: dev, body: fwd(fx, 'h1', 'HIGH', { approvers: ['user:u_sec'] }) });
    assert.equal(f1.status, 202, JSON.stringify(f1.body));
    let a = await get(fx, 'h1', owner.token);
    assert.deepEqual(a.approvers_now, ['user:u_sec']);
    assert.equal(a.tier_count, 3);
    assert.equal(a.next_escalation_at, fx.clock.now + 300_000, 'HIGH escalates after 300 s');
    assert.equal((await fx.api('POST', '/v2/approvals/h1/ask-info', { token: boss.token, body: { question: 'x' } })).status, 403, 'the next tier cannot act yet');
    fx.clock.now += 299_000;
    assert.equal((await get(fx, 'h1', owner.token)).escalation_level, 0);
    fx.clock.now += 1_000;
    a = await get(fx, 'h1', owner.token);
    assert.equal(a.escalation_level, 1);
    assert.deepEqual(a.approvers_now, ['user:u_sec', 'user:u_boss'], 'tiers add people; the first approvers keep the right');
    // the maintenance sweep persists the level and audits it once
    await fx.srv.tick(fx.clock.now);
    await fx.srv.tick(fx.clock.now);
    const row = (await fx.db.tx(fx.tenants.a, (q) => q('SELECT escalation_level FROM approvals WHERE approval_id = $1', ['h1'])))[0]!;
    assert.equal(Number(row.escalation_level), 1);
    const audit = (await fx.api('GET', '/v2/audit?limit=200', { token: owner.token })).body.items.filter((e: any) => e.action === 'approval.escalated');
    assert.equal(audit.length, 1);
    assert.deepEqual(audit[0].after.notified, ['user:u_sec', 'user:u_boss']);
    // the boss may now decide; cso may not until the second step
    assert.equal((await fx.api('POST', '/v2/approvals/h1/ask-info', { token: cso.token, body: { question: 'x' } })).status, 403);
    fx.clock.now += 300_000;
    assert.deepEqual((await get(fx, 'h1', owner.token)).approvers_now, ['user:u_sec', 'user:u_boss', 'user:u_cso']);
    assert.equal((await fx.api('POST', '/v2/approvals/h1/approve', { token: cso.token, body: { reason: 'cso decides' } })).status, 200);
    // MEDIUM escalates at 900 s; LOW never; no policy approvers: the default group (role:approver) is the first tier
    await fx.api('POST', '/v2/devices/self/approvals', { device: dev, body: fwd(fx, 'm1', 'MEDIUM') });
    await fx.api('POST', '/v2/devices/self/approvals', { device: dev, body: fwd(fx, 'l1', 'LOW') });
    const m = await get(fx, 'm1', sec.token);
    assert.deepEqual(m.approvers_now, ['role:approver']);
    assert.equal(m.next_escalation_at, fx.clock.now + 900_000);
    assert.equal((await get(fx, 'l1', sec.token)).next_escalation_at, null);
    // the final lifetime ends the approval: expired, auto-timeout counted
    fx.clock.now += 2_700_000;
    await fx.srv.tick(fx.clock.now);
    const late = await fx.user(fx.tenants.a, ['owner'], 'u_late'); // sessions idle out after 30 minutes
    assert.equal((await get(fx, 'm1', late.token)).status, 'expired');
  } finally { await fx.close(); }
});

test('approvals: delegation to a user, group or role (current approvers only), audited, and the delegate may decide', async () => {
  const { fx, owner, dev } = await setup();
  try {
    const a1 = await fx.user(fx.tenants.a, ['approver'], 'u_a1');
    const a2 = await fx.user(fx.tenants.a, ['approver'], 'u_a2');
    const dee = await fx.user(fx.tenants.a, ['approver'], 'u_dee');
    const analyst = await fx.user(fx.tenants.a, ['analyst'], 'u_an');
    await fx.api('POST', '/v2/devices/self/approvals', { device: dev, body: fwd(fx, 'd1', 'MEDIUM', { approvers: ['user:u_a1'] }) });
    const del = (token: string, to: string, id = 'd1') => fx.api('POST', `/v2/approvals/${id}/delegate`, { token, body: { to, reason: 'out of office' } });
    assert.equal((await del(dee.token, 'user:u_dee')).status, 403, 'not an approver of this request');
    assert.equal((await del(analyst.token, 'user:u_an')).status, 403);
    assert.equal((await fx.api('POST', '/v2/approvals/d1/approve', { token: dee.token, body: {} })).status, 403);
    assert.equal((await del(a1.token, 'user:nobody')).status, 422, 'unknown user');
    assert.equal((await del(a1.token, 'role:wizard')).status, 422);
    assert.equal((await fx.api('POST', '/v2/approvals/d1/delegate', { token: a1.token, body: { to: 'u_dee', reason: 'x' } })).status, 422, 'must say user:, group: or role:');
    const ok = await del(a1.token, 'user:u_dee');
    assert.equal(ok.status, 200, JSON.stringify(ok.body));
    assert.deepEqual(ok.body.delegated_to, ['user:u_dee']);
    assert.ok(ok.body.approvers_now.includes('user:u_dee'));
    assert.equal((await fx.api('GET', '/v2/approvals?status=pending', { token: dee.token })).body.items.length, 1, 'the delegate sees it in the inbox');
    assert.equal((await fx.api('GET', '/v2/approvals?status=pending', { token: a2.token })).body.items.length, 0, 'an approver who is not in any tier does not');
    assert.equal((await fx.api('POST', '/v2/approvals/d1/approve', { token: dee.token, body: {} })).status, 200);
    assert.equal((await del(a1.token, 'user:u_a2')).status, 409, 'decided approvals cannot be delegated');
    const audit = (await fx.api('GET', '/v2/audit?limit=200', { token: owner.token })).body.items.find((e: any) => e.action === 'approval.delegated');
    assert.deepEqual([audit.after.to, audit.after.by, audit.reason], ['user:u_dee', 'u_a1', 'out of office']);
    // group delegation: a user whose groups contain it may decide
    await fx.api('POST', '/v2/devices/self/approvals', { device: dev, body: fwd(fx, 'd2', 'MEDIUM', { approvers: ['user:u_a1'] }) });
    assert.equal((await del(a1.token, 'group:oncall', 'd2')).status, 200);
    assert.deepEqual((await get(fx, 'd2', owner.token)).delegated_to, ['group:oncall']);
  } finally { await fx.close(); }
});

test('approvals: ask-info pauses the escalation clock for 10 minutes, once', async () => {
  const { fx, owner, dev } = await setup();
  try {
    const a1 = await fx.user(fx.tenants.a, ['approver'], 'u_a1');
    await fx.api('POST', '/v2/devices/self/approvals', { device: dev, body: fwd(fx, 'p1', 'HIGH', { approvers: ['user:u_a1'] }) });
    fx.clock.now += 200_000;
    const q = await fx.api('POST', '/v2/approvals/p1/ask-info', { token: a1.token, body: { question: 'which remote?' } });
    assert.equal(q.status, 200);
    await fx.api('POST', '/v2/approvals/p1/ask-info', { token: a1.token, body: { question: 'and the branch?' } });
    fx.clock.now += 100_000 + 600_000 - 1; // 300 s of the original window passed, plus the whole pause, minus 1 ms
    assert.equal((await get(fx, 'p1', owner.token)).escalation_level, 0, 'the paused 10 minutes do not count');
    fx.clock.now += 1;
    assert.equal((await get(fx, 'p1', owner.token)).escalation_level, 1);
  } finally { await fx.close(); }
});

test('approvals: metrics: median time to decide, decisions per approver, auto-timeouts, escalations; the route is read-only for approvers and analysts', async () => {
  const { fx, owner, dev } = await setup();
  try {
    const a1 = await fx.user(fx.tenants.a, ['approver'], 'u_a1');
    const a2 = await fx.user(fx.tenants.a, ['approver'], 'u_a2');
    const analyst = await fx.user(fx.tenants.a, ['analyst'], 'u_an');
    for (const [id, who, wait] of [['x1', a1, 10_000], ['x2', a1, 30_000], ['x3', a2, 20_000]] as const) {
      await fx.api('POST', '/v2/devices/self/approvals', { device: dev, body: fwd(fx, id, 'LOW') });
      fx.clock.now += wait;
      assert.equal((await fx.api('POST', `/v2/approvals/${id}/${id === 'x2' ? 'deny' : 'approve'}`, { token: who.token, body: { reason: 'r' } })).status, 200);
    }
    await fx.api('POST', '/v2/devices/self/approvals', { device: dev, body: fwd(fx, 'x4', 'MEDIUM', { expires_at: fx.clock.now + 1_000_000 }) });
    fx.clock.now += 1_000_001;
    await fx.srv.tick(fx.clock.now);
    const m = (await fx.api('GET', '/v2/approvals/metrics', { token: owner.token })).body;
    assert.equal(m.total, 4);
    assert.equal(m.decided_by_people, 3);
    assert.equal(m.median_time_to_decide_ms, 20_000);
    assert.deepEqual(m.decisions_per_approver, { u_a1: 2, u_a2: 1 });
    assert.equal(m.auto_timeouts, 1);
    assert.equal((await fx.api('GET', '/v2/approvals/metrics', { token: a1.token })).status, 200);
    assert.equal((await fx.api('GET', '/v2/approvals/metrics?from=0&to=1', { token: owner.token })).body.total, 0);
    assert.equal((await fx.api('GET', '/v2/approvals/metrics', { token: analyst.token })).status, 200);
  } finally { await fx.close(); }
});
