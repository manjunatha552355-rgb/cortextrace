// WS-H: config defaults and weakening rules for the sensor keys; privileged-mode settings (item 75).
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { defaultConfig, weakenings, configSchema, checkChange, ChangeRefused, type Config } from '../src/core/config.ts';
import { planPrivilegedMode, sensorStatusText } from '../src/sensor/privileged.ts';

const base = defaultConfig();
const withSensor = (patch: Record<string, unknown>): Config => configSchema.parse({ ...base, sensor: { ...base.sensor, ...patch } });

test('sensor config is secure by default and off for personal mode', () => {
  const s = base.sensor;
  assert.equal(s.enabled, false);
  assert.equal(s.edr.prevention, 'detect_only');
  assert.equal(s.apps.mode, 'audit');
  assert.equal(s.dlp.content_inspection, 'off');
  assert.equal(s.actions.wipe_requires_two_person, true);
  assert.equal(s.devices.stale_after_days, 7);
  assert.equal(s.checks.patch_max_age_days, 30);
  assert.equal(s.mail.remediation, 'tag_only');
  assert.equal(s.ransomware.cache_gb, 5);
  assert.equal(s.ransomware.auto_isolate, true);
  assert.deepEqual(weakenings(base, base), []);
});

test('weakening sensor changes need the admin role and a reason', () => {
  const strong = withSensor({ enabled: true, edr: { prevention: 'prevent', compat_mode: 'auto' }, apps: { mode: 'block' }, extension_mode: 'block' });
  const cases: [string, Config][] = [
    ['turn off the privileged sensor channel', withSensor({ ...strong.sensor, enabled: false })],
    ['reduce endpoint protection to detection only', withSensor({ ...strong.sensor, edr: { prevention: 'detect_only', compat_mode: 'auto' } })],
    ['relax application control', withSensor({ ...strong.sensor, apps: { mode: 'audit' } })],
    ['stop blocking browser extensions', withSensor({ ...strong.sensor, extension_mode: 'audit' })],
  ];
  for (const [text, next] of cases) {
    const w = weakenings(strong, next);
    assert.ok(w.includes(text), `${text}: ${w.join(', ')}`);
  }
  assert.ok(weakenings(base, withSensor({ dlp: { content_inspection: 'on' } })).includes('read file content for DLP'));
  assert.ok(weakenings(base, withSensor({ ransomware: { cache_gb: 1, cache_hours: 24, auto_isolate: true } })).includes('shrink the ransomware rollback cache'));
  assert.ok(weakenings(base, withSensor({ isolation: { allow_hosts: ['evil.example'] } })).includes('widen the hosts an isolated device can reach'));
  const w = weakenings(base, withSensor({ actions: { wipe_requires_two_person: false } }));
  assert.deepEqual(w, ['allow a wipe without a second approver']);
  assert.throws(() => checkChange({ actor: { type: 'user', id: 'u', role: 'viewer', via: 'cli' }, reason: 'x' }, w), ChangeRefused);
  assert.throws(() => checkChange({ actor: { type: 'user', id: 'u', role: 'admin', via: 'cli' }, reason: '' }, w), /reason/);
  assert.doesNotThrow(() => checkChange({ actor: { type: 'user', id: 'u', role: 'admin', via: 'cli' }, reason: 'approved' }, w));
});

test('item 75: privileged mode is per group, needs owner or admin, step-up, a reason and a notice that covers content inspection', () => {
  const ok = { actor: { id: 'alice', role: 'admin', type: 'user' as const }, step_up: true, reason: 'roll out EDR to finance', group_id: 'finance', enabled: true, capabilities: ['edr', 'isolation'] as const, notice_version: 'n-3', notice_covers_content_inspection: false, device_count: 40 };
  const p = planPrivilegedMode(ok);
  assert.equal(p.ok, true);
  if (p.ok) {
    assert.deepEqual(p.section, { enabled: true, capabilities: ['edr', 'isolation'], notice_version: 'n-3' });
    assert.equal(p.impact.length, 2);
    assert.equal(p.audit.action, 'privileged_mode.enabled');
    assert.equal(p.audit.category, 'protection');
  }
  const bad = (o: object) => { const r = planPrivilegedMode({ ...ok, ...o } as never); return r.ok ? 'ok' : r.reason; };
  assert.match(bad({ actor: { id: 'bob', role: 'viewer', type: 'user' } }), /owner or admin/);
  assert.match(bad({ actor: { id: 'svc', role: 'admin', type: 'system' } }), /owner or admin/);
  assert.match(bad({ step_up: false }), /step-up/);
  assert.match(bad({ reason: ' ' }), /reason/);
  assert.match(bad({ group_id: 'bob@acme.com' }), /per device group/);
  assert.match(bad({ capabilities: [] }), /at least one/);
  assert.match(bad({ notice_version: '' }), /notice version/);
  assert.match(bad({ capabilities: ['edr', 'dlp_content_inspection'] }), /file content is read/);
  assert.equal(bad({ capabilities: ['dlp_content_inspection'], notice_covers_content_inspection: true }), 'ok');
  const off = planPrivilegedMode({ ...ok, enabled: false, capabilities: [] });
  assert.ok(off.ok && off.audit.action === 'privileged_mode.disabled' && off.section.capabilities.length === 0);
  assert.equal(sensorStatusText('active').tray, 'Advanced protection on');
  assert.match(sensorStatusText('degraded', ['driver']).label, /missing approval driver/);
});
