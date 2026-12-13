// WSH-24: what a managed device reports to the fleet (inventory, sensor status, local sensor rows) and how the agent ships it.
import test from 'node:test';
import assert from 'node:assert/strict';
import { fixture } from './wsc-fixture.ts';
import { FleetClient } from '../src/fleet/client.ts';
import { FleetAgent } from '../src/fleet/agent.ts';
import { buildSensorReport, sensorStatus } from '../src/sensor/report.ts';
import { sensorStateReport } from '../src/contracts/fleet-sensor.ts';
import { withEngine, tempDir } from './helpers.ts';

const base = { enabled: true, state: 'off' as const, sensor_version: null, protocol_version: null, activation: null, capabilities: null, compat_mode: false, other_edr: null, refused_reason: null, activation_reason: null, last_heartbeat: null, missing_approvals: [] as { approval: string; detail: string }[] };
const H = (c: string) => c.repeat(64);

test('sensor status in the console words: no sensor or an unverified one is inactive; a missing OS approval is named; capabilities only while verified', () => {
  assert.equal(sensorStatus(base as never).status, 'inactive');
  assert.equal(sensorStatus({ ...base, state: 'refused' } as never).status, 'inactive');
  assert.equal(sensorStatus({ ...base, state: 'awaiting_consent' } as never).status, 'awaiting_consent');
  assert.equal(sensorStatus({ ...base, state: 'heartbeat_lost' } as never).status, 'degraded');
  const missing = sensorStatus({ ...base, state: 'connecting', missing_approvals: [{ approval: 'full_disk_access', detail: 'needs approval in System Settings' }] } as never);
  assert.equal(missing.status, 'awaiting_os_approval');
  assert.equal(missing.missing_approvals[0]!.approval, 'full_disk_access');
  const active = sensorStatus({ ...base, state: 'active', sensor_version: '2.0.0', other_edr: 'Defender', compat_mode: true, activation: { status: 'ACTIVATION_STATUS_ACTIVE', active: ['CAPABILITY_EDR', 'CAPABILITY_ISOLATION'], reason: '' } } as never);
  assert.deepEqual([active.status, active.active, active.other_edr, active.compat_mode], ['active', ['edr', 'isolation'], 'Defender', true]);
  assert.deepEqual(sensorStatus({ ...base, state: 'refused', activation: { status: 'ACTIVATION_STATUS_ACTIVE', active: ['CAPABILITY_EDR'], reason: '' } } as never).active, []);
});

test('the report holds only what the device knows: real OS facts, the local sensor rows and the inventory it already keeps; it passes the fleet schema', async () => {
  await withEngine(async (engine) => {
    const db = engine.store.db;
    db.prepare(`INSERT INTO sensor_quarantine (quarantine_id, sha256, original_path, device_id, reason, quarantined_at) VALUES ('q1',?,'/tmp/x.exe','d','ep.rule',100)`).run(H('a'));
    db.prepare(`INSERT INTO sensor_ransomware_events (ts, pid, signal, files_affected, cached_files, process_chain, status) VALUES (200, 7, 'mass_rename', 10, 10, ?, 'open')`).run(JSON.stringify(['a.exe', 'b.exe']));
    db.prepare(`INSERT INTO sensor_mail_verdicts (message_id_hash, sender_domain, verdict, signals, action, ts) VALUES ('mmmmmmmmmmmmmmmm','x.test','phishing',?, 'tag', 300)`).run(JSON.stringify(['lookalike']));
    db.prepare(`INSERT INTO sensor_browser_extensions (browser, ext_id, version, permissions, risk_score, status, seen_at) VALUES ('chrome','abc','1.0',?,10,'audit',400)`).run(JSON.stringify(['cookies']));
    db.prepare(`INSERT INTO wse_inventory_items (device_id, kind, name, version, category, ai, first_seen, last_seen) VALUES (?, 'mcp_server', 'files-mcp', '0.3.1', 'other', 'known', 1, 1)`).run(engine.deviceId);
    const r = buildSensorReport({ db, deviceId: engine.deviceId, status: engine.sensor.status(), withInventory: true });
    assert.deepEqual(sensorStateReport.parse(r), r);
    assert.equal(r.sensor!.status, 'inactive');
    assert.equal(r.inventory!.os.name.length > 0, true);
    assert.deepEqual(r.inventory!.software, [{ name: 'files-mcp', version: '0.3.1', kind: 'mcp_package' }]);
    assert.equal(r.inventory!.hardware.serial_sha256, null);
    assert.equal(r.quarantine![0]!.original_path, '/tmp/x.exe');
    assert.deepEqual(r.incidents![0]!.process_chain, ['a.exe', 'b.exe']);
    assert.equal(r.mail_verdicts![0]!.verdict, 'phishing');
    assert.equal(r.extensions![0]!.install_source, 'unknown');
    assert.equal(buildSensorReport({ db, deviceId: engine.deviceId, status: engine.sensor.status(), withInventory: false }).inventory, undefined);
    // a personal-mode device reports nothing at all (item 63: managed devices only, after consent)
    assert.equal(engine.sensorReport(), null);
  });
});

test('the agent ships the report when it changes and at most hourly otherwise; the fleet shows it', async () => {
  const fx = await fixture({ listen: { host: '127.0.0.1', port: 0 }, hostnames: ['localhost', '127.0.0.1'] });
  const l = await fx.srv.listen();
  const t = tempDir();
  try {
    const admin = await fx.user(fx.tenants.a, ['owner'], 'u_admin');
    const tok = await fx.api('POST', '/v2/enrolment-tokens', { token: admin.token, body: { tags: [], mode: 'managed', max_uses: 1, expires_at: fx.clock.now + 3600_000 } });
    const c = await FleetClient.enrol(t.dir, { server_url: `https://127.0.0.1:${l.port}`, token: tok.body.token, ca_pem: fx.srv.pki.root.pem, device: { hostname: 'laptop', os: 'linux', os_version: '6', arch: 'x64', hardware_serial_sha256: null, engine_version: '2.0.0', sensor_version: null } });
    let state: 'inactive' | 'active' = 'inactive';
    let now = Date.now();
    const agent = new FleetAgent(c, {
      engineVersion: '2.0.0', tags: () => [], applyBundle: () => {}, runCommand: async () => ({ status: 'rejected', detail: '' }), readEvents: () => [], now: () => now,
      sensorState: () => sensorStateReport.parse({ sensor: { status: state, version: null, active: state === 'active' ? ['edr'] : [], missing_approvals: [], other_edr: null, compat_mode: false } }),
    });
    const sent = () => fx.srv.app.metrics.by_op.get('reportSensorState') ?? 0;
    await agent.tick();
    assert.equal(agent.lastError, null);
    assert.equal(sent(), 1);
    await agent.tick();
    assert.equal(sent(), 1, 'unchanged within the hour: not sent again');
    state = 'active';
    await agent.tick();
    assert.equal(sent(), 2);
    now += 3_700_000;
    await agent.tick();
    assert.equal(sent(), 3, 'hourly refresh');
    const d = await fx.api('GET', `/v2/devices/${c.state.device_id}/sensor`, { token: admin.token });
    assert.equal(d.body.sensor.status, 'active');
    assert.deepEqual(d.body.sensor.active, ['edr']);
  } finally { await l.close(); await fx.close(); }
});
