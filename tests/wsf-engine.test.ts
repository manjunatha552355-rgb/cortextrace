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
