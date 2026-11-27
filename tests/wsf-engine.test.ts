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
