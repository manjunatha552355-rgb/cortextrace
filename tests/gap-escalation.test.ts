import { test } from 'node:test';
import assert from 'node:assert/strict';
import { withEngine } from './helpers.ts';
import { fakeVendor, creds } from './wse-helpers.ts';
import { ChangeRefused } from '../src/core/config.ts';
import type { Engine } from '../src/core/engine.ts';
import type { Approval } from '../src/gate/approvals.ts';

const admin = { actor: { type: 'user' as const, id: 'ana', role: 'admin', via: 'desktop' }, reason: 'setup' };

function approver(e: Engine) {
  const held: Approval[] = [];
  const waiters: ((a: Approval) => void)[] = [];
  e.gateUi = { attached: true, held: (a) => { held.push(a); waiters.shift()?.(a); }, resolved: () => {} };
  const escalated: Approval[] = [];
  e.on('gate.escalated', (a: Approval) => escalated.push({ ...a }));
  const cards: number[] = [];
  e.connectors.notify.onApprovalHeld = (async (a: Approval) => { cards.push(a.escalation_level); }) as never;
  return { held, escalated, cards, next: () => new Promise<Approval>((r) => (held.length > waiters.length ? r(held[held.length - 1]!) : waiters.push(r))) };
}
const ask = (e: Engine, sid: string) => e.decideAction({ kind: 'command', target: 'git push --force', agent_type: 'sdk-agent', session_id: sid });

test('item 3: an undecided HIGH approval escalates every escalate_after_s (tiers 1, 2, 3), notifies each tier, audits, then expires to deny', async (t) => {
  await withEngine(async (e) => {
    e.config.update({ gate: { mode: 'enforce', timeout_s: 100 }, approvals: { escalate_after_s: { high: 10, medium: 10 } } });
    const ui = approver(e);
    t.mock.timers.enable({ apis: ['setTimeout'] });
    const p = ask(e, 'esc1');
    const a = await ui.next();
    assert.ok(['MEDIUM', 'HIGH'].includes(a.severity));
    assert.equal(a.escalation_level, 0);
    t.mock.timers.tick(9_999);
    assert.equal(e.gate.approvals.get(a.approval_id)!.escalation_level, 0, 'not before the first interval');
    t.mock.timers.tick(1);
    assert.equal(e.gate.approvals.get(a.approval_id)!.escalation_level, 1);
    t.mock.timers.tick(10_000);
    t.mock.timers.tick(10_000);
    t.mock.timers.tick(10_000);
    assert.equal(e.gate.approvals.get(a.approval_id)!.escalation_level, 3, 'capped at 3 tiers');
    assert.deepEqual(ui.escalated.map((x) => x.escalation_level), [1, 2, 3]);
    assert.deepEqual(ui.cards, [0, 1, 2, 3], 'the first approver and then each tier are notified through the connectors');
    assert.equal(e.audit.list({ action: 'approval.escalated' }).entries.length, 3);
    t.mock.timers.tick(100_000);
    const r = await p;
    assert.equal(r.decision, 'deny', 'final timeout uses the policy default (deny)');
    assert.equal(r.decided_by, 'timeout');
    assert.equal(e.gate.approvals.get(a.approval_id)!.status, 'expired');
    assert.equal(e.gate.approvals.get(a.approval_id)!.escalation_level, 3);
  });
});

test('item 3: a decision before the first interval stops escalation; escalate_after_s 0 and an interval past the timeout never escalate', async (t) => {
  await withEngine(async (e) => {
    e.config.update({ gate: { mode: 'enforce', timeout_s: 60 }, approvals: { escalate_after_s: { high: 30, medium: 30 } } });
    const ui = approver(e);
    t.mock.timers.enable({ apis: ['setTimeout'] });
    const p = ask(e, 'esc2');
    const a = await ui.next();
    t.mock.timers.tick(29_000);
    await e.gate.respond(a.approval_id, 'deny', { actor: { type: 'user', id: 'owner', role: 'admin', via: 'desktop' }, reason: 'no' });
    assert.equal((await p).decision, 'deny');
    t.mock.timers.tick(120_000);
    assert.equal(ui.escalated.length, 0, 'decided approvals are never escalated');
    // 30 s interval: the second tier would land at the 60 s timeout, so exactly one escalation happens before it
    const p2 = ask(e, 'esc3');
    const b = await ui.next();
    t.mock.timers.tick(60_001);
    assert.equal((await p2).decided_by, 'timeout');
    assert.equal(e.gate.approvals.get(b.approval_id)!.escalation_level, 1);
    // interval past the timeout: no escalation at all (the final timeout wins)
    e.config.update({ approvals: { escalate_after_s: { high: 500, medium: 500 } } });
    const p3 = ask(e, 'esc4');
    const c = await ui.next();
    t.mock.timers.tick(60_001);
    await p3;
    assert.equal(e.gate.approvals.get(c.approval_id)!.escalation_level, 0);
  });
});

test('item 3: lengthening or disabling escalation is a weakening config change; defaults are 300 s HIGH and 900 s MEDIUM', async () => {
  await withEngine(async (e) => {
    assert.deepEqual(e.cfg().approvals.escalate_after_s, { high: 300, medium: 900 });
    const viewer = { actor: { type: 'user' as const, id: 'v', role: 'viewer', via: 'desktop' }, reason: 'x' };
    assert.throws(() => e.config.update({ approvals: { escalate_after_s: { high: 0 } } }, viewer), ChangeRefused);
    assert.throws(() => e.config.update({ approvals: { escalate_after_s: { medium: 3600 } } }, viewer), ChangeRefused);
    e.config.update({ approvals: { escalate_after_s: { high: 60 } } }, admin);
    e.config.update({ approvals: { escalate_after_s: { high: 30 } } }, viewer); // shortening is not a weakening
  });
});

test('item 3: the escalation card goes to the existing chat channel and says it was escalated', async () => {
  const calls: any[] = [];
  const v = await fakeVendor((r) => { calls.push(JSON.parse(r.body || '{}')); return { json: { ok: true, channel: 'C1', ts: `1.${calls.length}` } }; });
  await withEngine(async (e) => {
    e.connectors.deps.fetch = v.fetch;
    e.connectors.deps.credentials = creds({ 'env:SLACK': 'xoxb-test', 'env:SLACK_SIGN': 'slack-signing' });
    e.connectors.store.save('channel', { name: 'Slack #sec', config: { type: 'slack', team_id: 'T1', channel_id: 'C1', bot_token_ref: 'env:SLACK', signing_secret_ref: 'env:SLACK_SIGN', interactive: true, rate_per_min: 30 } }, admin);
    const a = e.gate.approvals.create({ decision_id: 'd1', created_at: Date.now(), expires_at: Date.now() + 600_000, kind: 'command', request: { kind: 'command', target: 'git push --force', arguments: {}, agent_type: 'claude-code', session_id: 's1', workspace: null, tool_name: null, classification: null, user_id: null, device_id: null }, severity: 'HIGH', risk_score: 70, reasons: ['force push'], session_id: 's1', agent_type: 'claude-code', requester: null });
    const up = e.gate.approvals.escalate(a.approval_id, 1)!;
    await e.connectors.notify.onApprovalHeld(up);
    assert.match(JSON.stringify(calls), /ESCALATED to tier 2/);
  });
  await v.close();
});
