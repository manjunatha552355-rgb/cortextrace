// WS-F item 60: health check inputs and the safe self-test.
import test from 'node:test';
import assert from 'node:assert/strict';
import { withEngine } from './helpers.ts';

test('system health reports free disk space for the health check', async () => {
  await withEngine((e) => {
    const h = e.systemHealth();
    assert.equal(typeof h.disk_free_mb, 'number');
    assert.ok((h.disk_free_mb as number) > 0);
  });
});

test('self-test creates a demo detection from synthetic events only, and is audited', async () => {
  await withEngine(async (e) => {
    e.config.update({ gate: { mode: 'observe' } });
    const r = e.selfTest();
    assert.equal(r.approval, false, 'observe mode holds nothing, so no demo approval');
    await e.flush();
    const evs = e.store.queryEvents({ session_id: r.session_id });
    assert.ok(evs.length >= 1);
    assert.ok(evs.filter((x) => x.event_type === 'command_execution').every((x) => x.source === 'synthetic'), 'never a real source');
    assert.ok(e.store.queryDetections({ session_id: r.session_id, limit: 50 }).some((d) => d.severity !== 'INFO'), 'demo detection');
    assert.ok(e.audit.list({ limit: 20 } as any).entries.some((a) => a.action === 'selftest.run'));
  });
});

test('policy lint back-test returns the last matching events as samples (item 55 sample-match panel)', async () => {
  await withEngine(async (e) => {
    for (let i = 0; i < 25; i++) e.ingestApiEvents([{ event_type: 'command_execution', agent_type: 'sdk-agent', session_id: 's1', timestamp: Date.now() - (25 - i) * 1000, payload: { command: `git push --force origin b${i}` } }]);
    await e.flush();
    const yaml = 'apiVersion: cortextrace.io/v2\nkind: Policy\nmetadata: { id: force-push, name: Force push }\nspec: { mode: dry_run, priority: 10, decision: deny, match: { action: [git_push] }, conditions: [{ field: target, op: contains, value: "--force" }] }\n';
    const r = e.lintPolicies(yaml);
    assert.deepEqual(r.errors, []);
    const bt = r.backtest[0]!;
    assert.ok(bt.matched >= 20, `matched ${bt.matched}`);
    assert.equal(bt.samples.length, 20);
    assert.ok(bt.samples[0]!.timestamp >= bt.samples[19]!.timestamp, 'newest first');
    assert.ok(bt.samples.every((s) => s.event_id && /force/.test(s.summary ?? '')));
  });
});

// ---- WS-F follow-up: bulk approvals in the inbox (items 3 and 56) ----
import { withEngine as withEngineBulk } from './helpers.ts';
import { actionRequestSchema } from '../src/gate/action.ts';
import { bulkBlocked } from '../src/renderer/ui/inbox-model.ts';

const bulkOwner = (reason?: string) => ({ actor: { type: 'user' as const, id: 'owner', role: 'admin', via: 'desktop' }, reason: reason ?? null });
const lowReq = (target: string) => actionRequestSchema.parse({ kind: 'network', target, agent_type: 'sdk-agent', session_id: 'b1' });
const card = (o: Partial<Parameters<typeof bulkBlocked>[0][number]> = {}) => ({ status: 'pending', severity: 'LOW' as const, kind: 'Connect to', target: 'a.example', agent_type: 'x', ...o });

test('bulk rule model: identical low-risk pending cards only, never MEDIUM or higher', () => {
  assert.equal(bulkBlocked([card(), card()]), null);
  assert.equal(bulkBlocked([card({ severity: 'INFO' }), card()]), null);
  for (const s of ['MEDIUM', 'HIGH', 'CRITICAL'] as const) assert.equal(bulkBlocked([card(), card({ severity: s })]), 'inbox.bulk.blocked_risk', s);
  assert.equal(bulkBlocked([card(), card({ target: 'b.example' })]), 'inbox.bulk.blocked_mixed');
  assert.equal(bulkBlocked([card(), card({ same_key: 'other' })]), 'inbox.bulk.blocked_mixed');
  assert.equal(bulkBlocked([card(), card({ status: 'approved' })]), 'inbox.bulk.blocked_pending');
  assert.equal(bulkBlocked([card()]), 'inbox.bulk.blocked_few');
});

test('engine gate.respondBulk agrees with the UI rule: identical low-risk ok, mixed or risky refused, deny needs a reason', async () => {
  await withEngineBulk(async (e) => {
    const a1 = e.gate.requestAccess(lowReq('https://same.example/x'), 'blocked destination');
    const a2 = e.gate.requestAccess(lowReq('https://same.example/x'), 'blocked destination');
    const other = e.gate.requestAccess(lowReq('https://other.example/y'), 'blocked destination');
    await assert.rejects(() => e.gate.respondBulk([a1.approval_id, other.approval_id], 'allow_once', bulkOwner()), /identical/);
    await assert.rejects(() => e.gate.respondBulk([a1.approval_id, a2.approval_id], 'deny', bulkOwner()), /reason is required to deny/);
    const out = await e.gate.respondBulk([a1.approval_id, a2.approval_id], 'allow_once', bulkOwner('same reviewed host'));
    assert.deepEqual(out.map((a) => a.status), ['approved', 'approved']);
    const risky = { ...lowReq('https://r.example'), arguments: {} };
    const m = e.gate.approvals.create({ decision_id: 'd-risk', created_at: Date.now(), expires_at: Date.now() + 60_000, kind: 'command', request: { ...risky, kind: 'command', target: 'rm -rf build' }, severity: 'HIGH', risk_score: 80, reasons: [], session_id: 'b1', agent_type: 'sdk-agent', requester: null });
    await assert.rejects(() => e.gate.respondBulk([m.approval_id], 'allow_once', bulkOwner('x')), /low-risk/);
  });
});
