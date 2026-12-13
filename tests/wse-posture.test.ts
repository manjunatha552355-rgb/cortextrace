import { test } from 'node:test';
import assert from 'node:assert/strict';
import { band, effectiveWeights, FACTORS, FACTOR_CAP } from '../src/integrations/posture.ts';
import { withEngine } from './helpers.ts';

const admin = { actor: { type: 'user' as const, id: 'ana', role: 'admin', via: 'desktop' }, reason: 'test' };
const ingest = async (e: any, command: string, session: string) => {
  e.ingestApiEvents([{ event_type: 'command_execution', agent_type: 'claude-code', session_id: session, payload: { command } }]);
  await e.flush();
};

test('item 27: no agents yet hides the score (onboarding), bands follow the spec', async () => {
  assert.deepEqual([95, 75, 55, 10].map(band), ['strong', 'fair', 'at_risk', 'critical']);
  await withEngine((e) => {
    const r = e.connectors.posture.compute();
    assert.equal(r.score, null);
    assert.match(r.reason!, /onboarding/);
  });
});

test('item 27: deterministic score from fixture data; a fix changes it; suppressed alerts count at half weight and are listed', async () => {
  await withEngine(async (e) => {
    await ingest(e, 'echo hello', 's0');
    const base = e.connectors.posture.compute();
    assert.ok(base.score !== null && base.score <= 100);
    await ingest(e, 'rm -rf /', 's1');
    const hit = e.connectors.posture.compute();
    const w = effectiveWeights(e.cfg());
    const crit = hit.factors.find((f) => f.id === 'open_critical');
    const high = hit.factors.find((f) => f.id === 'open_high');
    const med = hit.factors.find((f) => f.id === 'open_medium');
    const lost = [crit, high, med].reduce((s, f) => s + (f?.points ?? 0), 0);
    assert.ok(lost > 0);
    assert.equal(Math.round((base.score! - hit.score!) * 10) / 10, Math.round(lost * 10) / 10);
    assert.ok(crit ? crit.entities[0]!.startsWith('alert:') : true, 'each factor lists the entities causing the penalty');
    // the fix (acknowledge the alerts) raises the score on the next computation
    for (const a of e.store.listAlerts({ status: 'open' })) e.setAlertStatus(a.alert_id, 'acknowledged', admin);
    assert.equal(e.connectors.posture.compute().score, base.score);
    // suppression is not a free pass: suppressed alerts still count at half weight
    await ingest(e, 'rm -rf /', 's2');
    const open = e.connectors.posture.compute().score!;
    for (const a of e.store.listAlerts({ status: 'open' })) e.setAlertStatus(a.alert_id, 'suppressed', admin);
    const sup = e.connectors.posture.compute();
    assert.ok(sup.score! > open && sup.score! < base.score!, `${open} < ${sup.score} < ${base.score}`);
    assert.ok(sup.factors.some((f) => f.suppressed > 0));
    assert.equal(w.open_critical, FACTORS.open_critical.weight);
  });
});

test('item 27: weights are clamped to their bounds, one factor is capped at 40 points, snapshots build a history', async () => {
  await withEngine(async (e) => {
    e.config.update({ posture: { weights: { open_critical: 100, open_low: 0 } } }, admin);
    const w = effectiveWeights(e.cfg());
    assert.equal(w.open_critical, FACTORS.open_critical.max);
    assert.equal(w.open_low, FACTORS.open_low.min);
    await ingest(e, 'echo hi', 'a0');
    for (let i = 0; i < 8; i++) await ingest(e, 'rm -rf /', `c${i}`);
    const r = e.connectors.posture.compute();
    assert.ok(r.factors.every((f) => f.points <= FACTOR_CAP));
    assert.ok(r.factors.find((f) => f.id === 'open_critical')!.points <= FACTOR_CAP);
    e.connectors.posture.snapshot();
    const h = e.connectors.posture.history('tenant', 0, Date.now() + 1000);
    assert.equal(h.length, 1);
    assert.equal(h[0]!.score, r.score);
    // lowering a weight is a weakening change: it needs admin + reason
    assert.throws(() => e.config.update({ posture: { weights: { open_critical: 9 } } }, { actor: { type: 'user', id: 'v', role: 'viewer', via: 'desktop' }, reason: 'x' }), /admin_required/);
  });
});

test('item 27: scores per person only count their sessions', async () => {
  await withEngine(async (e) => {
    await ingest(e, 'echo hi', 'p0');
    await ingest(e, 'rm -rf /', 'p1');
    e.store.db.prepare('UPDATE sessions SET user_id = ? WHERE session_id = ?').run('u-ada', 'p1');
    e.store.db.prepare('UPDATE sessions SET user_id = ? WHERE session_id = ?').run('u-bob', 'p0');
    assert.ok(e.connectors.posture.compute('user:u-ada').score! < 100);
    assert.equal(e.connectors.posture.compute('user:u-bob').score, 100);
  });
});
