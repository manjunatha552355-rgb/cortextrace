// WS-C item 17 edge cases: duplicate certificate (cloned VM) -> quarantine + alert; device clock skew -> report + alert.
import test from 'node:test';
import assert from 'node:assert/strict';
import { fixture } from './wsc-fixture.ts';
import { DuplicateCertDetector } from '../server/fleet-health.ts';
import { clockSkewReport, releaseQuarantine } from '../server/fleet-health.ts';
import type { Alert } from '../server/app.ts';

test('detector: A,B (a device that moved) is fine; A,B,A (two hosts at once) is flagged', () => {
  const d = new DuplicateCertDetector();
  assert.equal(d.observe('fp', 'A', 1000, 300_000), false);
  assert.equal(d.observe('fp', 'A', 2000, 300_000), false);
  assert.equal(d.observe('fp', 'B', 3000, 300_000), false, 'moved');
  assert.equal(d.observe('fp', 'B', 4000, 300_000), false);
  assert.equal(d.observe('fp', 'A', 5000, 300_000), true, 'A came back after B appeared');
  // outside the window the old sighting no longer counts
  const e = new DuplicateCertDetector();
  e.observe('fp', 'A', 0, 1000); e.observe('fp', 'B', 500, 1000);
  assert.equal(e.observe('fp', 'A', 5000, 1000), false);
});

test('duplicate certificate: both hosts alternate -> device quarantined, refused, alerted, audited; release restores it', async () => {
  const fx = await fixture();
  const alerts: Alert[] = [];
  fx.srv.app.alertSinks.push((a) => alerts.push(a));
  try {
    const admin = await fx.user(fx.tenants.a, ['owner'], 'u_admin');
    const dev = await fx.device(fx.tenants.a);
    const call = (inst: string) => fx.api('GET', '/v2/devices/self/bundles', { device: dev, headers: { 'x-ct-instance': inst.repeat(8) } });
    assert.equal((await call('a')).status, 200);
    assert.equal((await call('b')).status, 200, 'first sighting of the second host is not yet proof');
    const r = await call('a');
    assert.equal(r.status, 403);
    assert.equal(r.body.error.code, 'device_quarantined');
    assert.equal(alerts.length, 1);
    assert.equal(alerts[0]!.severity, 'HIGH');
    // every later call is refused, from either host
    assert.equal((await call('b')).status, 401);
    const audit = await fx.api('GET', '/v2/audit?action=device.quarantined', { token: admin.token });
    assert.equal(audit.body.items.length, 1);
    assert.equal(audit.body.items[0].target, dev.device_id);
    const view = await fx.api('GET', `/v2/devices/${dev.device_id}`, { token: admin.token });
    assert.equal(view.body.status, 'stale');
    // release (false alarm) is audited with a reason and the device works again
    assert.equal(await releaseQuarantine(fx.db, fx.tenants.a, dev.device_id, 'u_admin', 'NAT flap, verified', fx.clock.now, () => fx.srv.app.invalidateDevice()), true);
    assert.equal((await call('a')).status, 200);
    assert.equal(await releaseQuarantine(fx.db, fx.tenants.a, dev.device_id, 'u_admin', 'again', fx.clock.now, () => {}), false);
    // tenant isolation: tenant b's admin cannot see it
    const other = await fx.user(fx.tenants.b, ['owner'], 'u_b');
    assert.equal((await fx.api('GET', '/v2/audit?action=device.quarantined', { token: other.token })).body.items.length, 0);
  } finally { await fx.close(); }
});

test('duplicate certificate without an instance id falls back to the source address', async () => {
  const fx = await fixture();
  try {
    const dev = await fx.device(fx.tenants.a);
    const from = (ip: string) => fx.api('GET', '/v2/devices/self/bundles', { device: dev, remote: ip });
    assert.equal((await from('10.0.0.1')).status, 200);
    assert.equal((await from('10.0.0.2')).status, 200);
    assert.equal((await from('10.0.0.1')).status, 403);
  } finally { await fx.close(); }
});

test('clock skew: above 5 minutes alerts once and is reported, back in range clears; below the limit stays quiet', async () => {
  const fx = await fixture();
  const alerts: Alert[] = [];
  fx.srv.app.alertSinks.push((a) => alerts.push(a));
  try {
    const admin = await fx.user(fx.tenants.a, ['owner'], 'u_admin');
    const dev = await fx.device(fx.tenants.a);
    const at = (skew: number) => fx.api('GET', '/v2/devices/self/bundles', { device: dev, headers: { 'x-ct-time': String(fx.clock.now + skew) } });
    assert.equal((await at(2000)).status, 200);
    assert.equal(alerts.length, 0);
    await at(20 * 60_000);
    await at(20 * 60_000 + 1000);
    assert.equal(alerts.length, 1, 'once per episode');
    assert.equal(alerts[0]!.severity, 'MEDIUM');
    const rep = await clockSkewReport(fx.db, fx.tenants.a, fx.config.limits.clock_skew_ms);
    assert.equal(rep.length, 1);
    assert.equal(rep[0]!.device_id, dev.device_id);
    assert.ok(Math.abs(rep[0]!.skew_ms - 20 * 60_000) < 2000);
    await at(0);
    assert.equal((await clockSkewReport(fx.db, fx.tenants.a, fx.config.limits.clock_skew_ms)).length, 0);
    const audit = await fx.api('GET', '/v2/audit?limit=50', { token: admin.token });
    const acts = audit.body.items.map((e: any) => e.action);
    assert.ok(acts.includes('device.clock_skew') && acts.includes('device.clock_skew_cleared'));
    // a device that sends no clock header is simply not measured
    assert.equal((await fx.api('GET', '/v2/devices/self/bundles', { device: dev })).status, 200);
  } finally { await fx.close(); }
});
