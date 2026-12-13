// WSH-30 (red team RT-FLT-06): hook entries removed or altered outside CorteXtrace raise a CRITICAL protection_disabled
// (route hooks_removed) with an audit entry and an alert; CorteXtrace's own audited uninstall is never flagged; one change is
// raised once however many polls and sensor events follow; the sensor path names the process.
import test from 'node:test';
import assert from 'node:assert/strict';
import { existsSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { join } from 'node:path';
import { withEngine } from './helpers.ts';
import type { Engine } from '../src/core/engine.ts';

const admin = (why: string) => ({ actor: { type: 'user' as const, id: 'u', role: 'admin', via: 'cli' }, reason: why });
const until = async (cond: () => boolean, ms = 5000) => { const t = Date.now(); while (!cond()) { if (Date.now() - t > ms) throw new Error('timeout'); await new Promise((r) => setTimeout(r, 20)); } };
const setup = (e: Engine) => {
  const home = (e as unknown as { home: string }).home;
  const file = join(home, '.claude', 'settings.json');
  const id = ((e as any).registry.get('claude-code').integrations(home) as { id: string; kind: string }[]).find((i) => i.kind === 'hooks')!.id;
  assert.equal(e.installIntegration('claude-code', id, true, admin('arm')).ok, true);
  const raised = () => e.store.queryEvents({ types: ['protection_disabled'] as never, limit: 50 }).filter((x: any) => x.payload?.route === 'hooks_removed') as any[];
  const sensorSees = (op: string, pid = 4242) => (e as any).sensor.onEvent({ event_id: Math.random().toString(16).slice(2), observed_at_ms: Date.now(), file_activity: { pid, op, path: file, new_path: null, sha256: null, entropy: null } });
  return { file, id, raised, sensorSees };
};

test('removal is detected from the sensor event, naming the file and the process, with an audit entry and an alert', async () => {
  await withEngine(async (e) => {
    const { file, raised, sensorSees } = setup(e);
    assert.ok(/cortextrace/i.test(readFileSync(file, 'utf8')));
    const doc = JSON.parse(readFileSync(file, 'utf8')); delete doc.hooks; writeFileSync(file, JSON.stringify(doc));
    sensorSees('modify');
    await e.flush();
    await until(() => raised().length === 1);
    const ev = raised()[0];
    assert.equal(ev.severity, 'CRITICAL');
    assert.equal(ev.payload.component, 'hooks');
    assert.equal(ev.payload.change, 'removed');
    assert.equal(ev.payload.pid, 4242);
    assert.match(ev.payload.file, /settings\.json$/);
    assert.ok(e.audit.list({ limit: 50 }).entries.some((x: any) => x.action === 'integration.hooks_removed' && /4242/.test(x.reason)));
    assert.ok(e.store.db.prepare(`SELECT 1 FROM alerts WHERE rule_id = 'hooks.removed' OR title LIKE '%hooks%'`).get() !== undefined || e.store.db.prepare(`SELECT 1 FROM detections WHERE rule_id = 'hooks.removed'`).get() !== undefined, 'a system alert was raised');
    // nothing reinstalled the hooks behind the alert
    assert.ok(!/cortextrace/i.test(readFileSync(file, 'utf8')));
  });
});

test('deleting the file and a rename-over are detected without a sensor, by the poll, with no process named', async () => {
  await withEngine(async (e) => {
    const { file, id, raised } = setup(e);
    rmSync(file);
    assert.equal(e.hookIntegrity.check(), 1);
    await e.flush();
    await until(() => raised().length === 1);
    assert.equal(raised()[0].payload.pid, undefined);
    assert.equal(raised()[0].payload.by, 'unknown');
    assert.equal(e.installIntegration('claude-code', id, true, admin('re-arm')).ok, true);
    writeFileSync(`${file}.new`, '{}'); writeFileSync(file, readFileSync(`${file}.new`)); rmSync(`${file}.new`);
    assert.equal(e.hookIntegrity.check(), 1);
    await e.flush();
    await until(() => raised().length === 2);
  });
});

test('an altered entry (still ours, now doing something else) is detected as altered', async () => {
  await withEngine(async (e) => {
    const { file, raised } = setup(e);
    const text = readFileSync(file, 'utf8');
    const altered = text.replace(/("command"\s*:\s*")/, '$1true; ');
    assert.notEqual(altered, text);
    writeFileSync(file, altered);
    assert.equal(e.hookIntegrity.check(), 1);
    await e.flush();
    await until(() => raised().length === 1);
    assert.equal(raised()[0].payload.change, 'altered');
  });
});

test('a CorteXtrace-initiated uninstall, install and refresh are not flagged, even when the sensor reports the file change', async () => {
  await withEngine(async (e) => {
    const { file, id, raised, sensorSees } = setup(e);
    assert.equal(e.installIntegration('claude-code', id, false, admin('retire the integration')).ok, true);
    assert.ok(!existsSync(file) || !/cortextrace/i.test(readFileSync(file, 'utf8')));
    sensorSees('modify', 31);
    assert.equal(e.hookIntegrity.check(), 0);
    assert.equal(e.installIntegration('claude-code', id, true, admin('back')).ok, true);
    sensorSees('modify', 31);
    e.refreshHooks();
    assert.equal(e.hookIntegrity.check(), 0);
    await e.flush();
    assert.equal(raised().length, 0);
    assert.ok(!e.audit.list({ limit: 100 }).entries.some((x: any) => /hooks_(removed|altered)/.test(x.action)));
  });
});

test('debounce: one change is raised once however many polls and sensor events follow; a second change raises again', async () => {
  await withEngine(async (e) => {
    const { file, id, raised, sensorSees } = setup(e);
    const doc = JSON.parse(readFileSync(file, 'utf8')); delete doc.hooks; writeFileSync(file, JSON.stringify(doc));
    for (let i = 0; i < 5; i++) { sensorSees('modify'); e.hookIntegrity.check(); }
    await e.flush();
    await until(() => raised().length >= 1);
    await new Promise((r) => setTimeout(r, 100));
    assert.equal(raised().length, 1);
    // an unrelated file does not trigger a check
    (e as any).sensor.onEvent({ event_id: 'x', observed_at_ms: Date.now(), file_activity: { pid: 1, op: 'modify', path: join(file, '..', 'other.json'), new_path: null, sha256: null, entropy: null } });
    e.installIntegration('claude-code', id, true, admin('re-arm'));
    writeFileSync(file, '{}');
    assert.equal(e.hookIntegrity.check(), 1);
    await e.flush();
    await until(() => raised().length === 2);
  });
});
