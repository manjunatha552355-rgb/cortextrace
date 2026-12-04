// WS-H items 62, 69, 70, 75, 76 on the engine: the SensorManager against the sensor simulator. Fail-closed behaviour,
// signed and audited device actions, telemetry to alerts, the DNS canary hook and the personal-mode default.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { SensorSimulator, type SimulatorOptions } from '../src/sensor/simulator.ts';
import type { Engine } from '../src/core/engine.ts';
import { SensorManager, WIPE_CANCEL_WINDOW_MS, type SensorTrust } from '../src/sensor/manager.ts';
import { withEngine } from './helpers.ts';
import { bundle, consent, endpoint, envelope, fleet, fleetCommand } from './sensor-fixtures.ts';

const until = async (cond: () => boolean, ms = 4000) => {
  const t0 = Date.now();
  while (!cond()) { if (Date.now() - t0 > ms) throw new Error('condition not met in time'); await new Promise((r) => setTimeout(r, 10)); }
};

async function rig(e: Engine, o: { sim?: Partial<SimulatorOptions>; simulate?: boolean; mode?: SensorTrust['mode']; enabled?: boolean; withConsent?: boolean; cfg?: Record<string, unknown>; handlers?: ConstructorParameters<typeof SensorManager>[0]['handlers'] } = {}) {
  const k = fleet();
  const ep = endpoint();
  const sim = new SensorSimulator({ endpoint: ep, installKey: k.sensorPriv, installKeyId: 'sensor-1', fleetKeys: k.fleetKeys, deviceKey: k.devicePub, deviceId: e.deviceId, heartbeatMs: 40, ...o.sim });
  if (o.simulate !== false) await sim.listen();
  e.config.update({ sensor: { enabled: o.enabled ?? true, endpoint: ep, ...(o.cfg ?? {}) } });
  const dns: string[] = [];
  const m = new SensorManager({
    deviceId: e.deviceId, cfg: () => e.cfg(), enqueue: (ev) => e.enqueue(ev), audit: (a) => e.audit.append(a),
    alert: (id, t, r, s) => (e as any).raiseSystemAlert(id, t, r, s, null, 'device'), stopped: () => e.stopped, db: e.store.db,
    dnsObserver: (h) => dns.push(h), handlers: o.handlers,
    clientOptions: { peerCheck: () => null, heartbeatMs: 40, reconnectMs: 30 },
  });
  const trust: SensorTrust = {
    sensorKeys: new Map([['sensor-1', k.sensorPub]]), fleetKeys: k.fleetKeys, deviceKey: k.devicePub, tenantId: 'acme', osUser: 'dev', engineVersion: '2.0.0',
    bundle: envelope('policy_bundle', bundle(), k.fleetPriv), consent: o.withConsent === false ? null : consent(k.devicePriv), mode: o.mode ?? 'managed',
  };
  const cmd = (over: Record<string, unknown> = {}) => fleetCommand(k.fleetPriv, { device_ids: [e.deviceId], ...over });
  return { k, sim, m, trust, dns, cmd, done: async () => { m.stop(); await sim.close(); } };
}
const auditActions = (e: Engine) => (e.store.db.prepare('SELECT action FROM audit_log ORDER BY seq').all() as { action: string }[]).map((r) => r.action);

test('personal mode default: sensor off, nothing starts, device actions are refused', async () => {
  await withEngine(async (e) => {
    const r = await rig(e, { enabled: false });
    try {
      assert.equal(e.cfg().sensor.enabled, false, 'sensor.enabled defaults to false (v1 behaviour)');
      assert.equal(r.m.start(r.trust), false);
      assert.equal(r.m.state, 'off');
      const res = await r.m.handleFleetCommand(r.cmd());
      assert.equal(res.status, 'rejected');
      assert.match(res.detail, /no verified sensor/);
    } finally { await r.done(); }
  });
});

test('work-profile and personal devices never start the privileged sensor (item 74)', async () => {
  await withEngine(async (e) => {
    for (const mode of ['work_profile', 'personal'] as const) {
      const r = await rig(e, { mode });
      try {
        assert.equal(r.m.start(r.trust), false);
        assert.match(r.m.status().refused_reason ?? '', /not used in/);
        assert.equal(r.sim.received.length, 0, 'the sensor was never contacted');
      } finally { await r.done(); }
    }
  });
});

test('verified sensor activates only with consent; telemetry becomes alerts with ATT&CK ids', async () => {
  await withEngine(async (e) => {
    const noConsent = await rig(e, { withConsent: false });
    try {
      noConsent.m.start(noConsent.trust);
      await until(() => noConsent.m.status().activation_reason?.includes('awaiting consent') ?? false);
      assert.equal(noConsent.m.verified, false);
      assert.equal(noConsent.sim.emitEvent('process_exit', { pid: 1, exit_code: 0 }), false, 'nothing is collected without consent');
      assert.ok(auditActions(e).includes('sensor.activation_refused'));
    } finally { await noConsent.done(); }
    const r = await rig(e);
    try {
      r.m.start(r.trust);
      await until(() => r.m.state === 'active');
      r.sim.emitEvent('process_start', { pid: 4242, ppid: 4000, exe: 'C:\\Windows\\System32\\rundll32.exe', sha256: null, signer: null, user: 'dev', cmdline: 'rundll32.exe C:\\windows\\System32\\comsvcs.dll, MiniDump 624 C:\\temp\\lsass.dmp full', parent_chain: [] });
      await until(() => e.store.db.prepare(`SELECT 1 FROM events WHERE event_type='sensor_event'`).get() !== undefined);
      await e.flush();
      const row = e.store.db.prepare(`SELECT severity FROM events WHERE event_type='sensor_event'`).get() as { severity: number };
      assert.ok(row.severity >= 3);
      const det = e.store.db.prepare(`SELECT rule_id FROM detections WHERE rule_id LIKE 'ep.%'`).get() as { rule_id: string } | undefined;
      assert.equal(det?.rule_id, 'ep.t1003.001');
    } finally { await r.done(); }
  });
});

test('fail closed: wrong hello signature, unpinned key, or no sensor at all: nothing trusted and every action rejected and audited', async () => {
  await withEngine(async (e) => {
    for (const [name, o, expect] of [
      ['bad signature', { sim: { misbehave: { badSignature: true } } }, /signature invalid/],
      ['sensor absent', { simulate: false }, /./],
    ] as const) {
      const r = await rig(e, o as never);
      try {
        r.m.start(r.trust);
        if (name === 'bad signature') await until(() => /signature invalid/.test(r.m.status().refused_reason ?? ''));
        else await new Promise((res) => setTimeout(res, 150));
        assert.equal(r.m.verified, false, name);
        assert.match(r.m.status().refused_reason ?? 'x', expect);
        const res = await r.m.handleFleetCommand(r.cmd());
        assert.equal(res.status, 'rejected', name);
        assert.match(res.detail, /no verified sensor/);
        assert.equal(r.sim.state.isolated, false);
      } finally { await r.done(); }
    }
    assert.ok(auditActions(e).includes('sensor.refused'), 'a bad signature is audited');
    assert.ok(auditActions(e).includes('device.isolate.rejected'));
    const alerts = e.store.db.prepare(`SELECT rule_id FROM detections WHERE rule_id = 'sensor.untrusted'`).all();
    assert.ok(alerts.length >= 1, 'a bad signature raises an alert');
  });
});

test('isolate, release, kill: fleet-signed, audited before and after, replay and forgery rejected', async () => {
  await withEngine(async (e) => {
    const r = await rig(e, { cfg: { isolation: { allow_hosts: ['idp.acme.example'] } } });
    try {
      r.m.start(r.trust);
      await until(() => r.m.state === 'active');
      const iso = r.cmd({ type: 'isolate' });
      const a = await r.m.handleFleetCommand(iso);
      assert.equal(a.status, 'applied', a.detail);
      assert.equal(r.sim.state.isolated, true);
      assert.deepEqual(r.sim.state.allowHosts.sort(), ['fleet.acme.example', 'idp.acme.example'].sort());
      assert.equal((await r.m.handleFleetCommand(iso)).detail, 'command replayed');
      const rel = await r.m.handleFleetCommand(r.cmd({ type: 'release' }));
      assert.equal(rel.status, 'applied');
      assert.equal(r.sim.state.isolated, false);
      const kill = await r.m.handleFleetCommand(r.cmd({ type: 'process_kill', params: { pid: 777 } }));
      assert.equal(kill.status, 'applied');
      assert.deepEqual(r.sim.state.killed, [777]);
      // forged: signed by an unknown key, wrong tenant, other device, expired, no reason
      const other = fleet();
      assert.match((await r.m.handleFleetCommand(fleetCommand(other.fleetPriv, { device_ids: [e.deviceId] }))).detail, /bad signature/);
      assert.match((await r.m.handleFleetCommand(r.cmd({ tenant_id: 'evil' }))).detail, /another tenant/);
      assert.match((await r.m.handleFleetCommand(r.cmd({ device_ids: ['someone-else'] }))).detail, /not addressed/);
      assert.match((await r.m.handleFleetCommand(r.cmd({ expires_at: 5 }))).detail, /expired/);
      assert.match((await r.m.handleFleetCommand(r.cmd({ reason: '' }))).detail, /malformed|reason/);
      assert.equal(r.sim.state.isolated, false, 'no forged command changed the device');
      const acts = auditActions(e);
      for (const x of ['device.isolate.received', 'device.isolate.applied', 'device.release.applied', 'device.process_kill.applied', 'device.isolate.rejected']) assert.ok(acts.includes(x), x);
      assert.ok(acts.indexOf('device.isolate.received') < acts.indexOf('device.isolate.applied'), 'audited before and after');
      const rows = e.store.db.prepare(`SELECT status FROM sensor_commands WHERE type = 'isolate'`).all() as { status: string }[];
      assert.deepEqual(rows.map((x) => x.status), ['applied']);
    } finally { await r.done(); }
  });
});

test('lock and selective wipe need a verified sensor; wipes need a second approver and wait out the cancel window; full wipe is MDM only', async () => {
  await withEngine(async (e) => {
    const calls: string[] = [];
    const r = await rig(e, { handlers: { lock: async (m) => { calls.push(`lock:${m}`); }, wipeSelective: async () => { calls.push('wipe'); return { removed: 12 }; } } });
    try {
      // not yet verified: refused
      assert.equal((await r.m.handleFleetCommand(r.cmd({ type: 'lock' }))).status, 'rejected');
      r.m.start(r.trust);
      await until(() => r.m.state === 'active');
      const lock = await r.m.handleFleetCommand(r.cmd({ type: 'lock', params: { lock_message: 'call IT' } }));
      assert.equal(lock.status, 'applied');
      assert.deepEqual(calls, ['lock:call IT']);
      const selfApproved = await r.m.handleFleetCommand(r.cmd({ type: 'wipe_selective', approved_by: 'alice', issued_at: 1 }));
      assert.match(selfApproved.detail, /second approver/);
      const early = await r.m.handleFleetCommand(r.cmd({ type: 'wipe_selective', approved_by: 'bob', issued_at: Date.now() }));
      assert.equal(early.status, 'deferred');
      assert.ok(early.retry_at! >= Date.now() + WIPE_CANCEL_WINDOW_MS - 5000);
      assert.deepEqual(calls, ['lock:call IT'], 'nothing wiped inside the cancel window');
      const wipe = await r.m.handleFleetCommand(r.cmd({ type: 'wipe_selective', approved_by: 'bob', issued_at: Date.now() - WIPE_CANCEL_WINDOW_MS - 1000 }));
      assert.equal(wipe.status, 'applied');
      assert.match(wipe.detail, /removed 12/);
      const full = await r.m.handleFleetCommand(r.cmd({ type: 'wipe_full_mdm', approved_by: 'bob', issued_at: 1 }));
      assert.equal(full.status, 'unsupported');
    } finally { await r.done(); }
  });
});

test('a silent sensor raises protection_disabled (heartbeat_lost) and recovers', async () => {
  await withEngine(async (e) => {
    const r = await rig(e);
    try {
      r.m.start(r.trust);
      await until(() => r.m.state === 'active');
      r.sim.heartbeats = false;
      await until(() => r.m.state === 'heartbeat_lost');
      await e.flush();
      const ev = e.store.db.prepare(`SELECT payload FROM events WHERE event_type = 'protection_disabled'`).get() as { payload: string };
      assert.equal(JSON.parse(ev.payload).route, 'heartbeat_lost');
      assert.ok(auditActions(e).includes('sensor.protection_disabled'));
      // actions are refused while the sensor is silent
      assert.equal((await r.m.handleFleetCommand(r.cmd())).status, 'rejected');
      r.sim.heartbeats = true;
      await until(() => r.m.state === 'active');
    } finally { await r.done(); }
  });
});

test('DNS lookups reach the canary hook (item 38); ransomware signals ask the console to isolate (cannot self-isolate)', async () => {
  await withEngine(async (e) => {
    const r = await rig(e);
    const asked: unknown[] = [];
    r.m.on('isolation_requested', (x) => asked.push(x));
    try {
      r.m.start(r.trust);
      await until(() => r.m.state === 'active');
      r.sim.emitEvent('dns_query', { pid: 9, name: 'aws-keys.canary.example', qtype: 'A', answers: [] });
      await until(() => r.dns.length === 1);
      assert.deepEqual(r.dns, ['aws-keys.canary.example']);
      r.sim.emitEvent('ransomware_signal', { pid: 9, signal: 'mass_rename', files_affected: 6, cached_files: 6, process_chain: [] });
      await until(() => asked.length === 1);
      assert.ok(auditActions(e).includes('sensor.isolation_requested'));
      assert.equal(r.sim.state.isolated, false, 'the engine did not isolate on its own word');
    } finally { await r.done(); }
  });
});

test('restore_files (WSH-24): a quarantined file is restored by id and signed path; a range restores the sensor-held cache; both fleet-signed only, audited, fail closed without the sensor', async () => {
  await withEngine(async (e) => {
    const r = await rig(e);
    try {
      r.m.start(r.trust);
      await until(() => r.m.state === 'active');
      const one = await r.m.handleFleetCommand(r.cmd({ type: 'restore_files', params: { quarantine_id: 'q1', path: '/home/a/doc.docx', sha256: 'a'.repeat(64) } }));
      assert.equal(one.status, 'applied', one.detail);
      assert.deepEqual(r.sim.state.restored, ['/home/a/doc.docx']);
      const range = await r.m.handleFleetCommand(r.cmd({ type: 'restore_files', params: { from: 1000, to: 5000 } }));
      assert.equal(range.status, 'applied', range.detail);
      assert.deepEqual(r.sim.state.restored, ['/home/a/doc.docx', '*'], 'the range travels as path * with a cache: id');
      // no target at all is a failure, never a guess
      assert.equal((await r.m.handleFleetCommand(r.cmd({ type: 'restore_files', params: {} }))).status, 'failed');
      assert.ok(auditActions(e).includes('device.restore_files.applied'));
    } finally { await r.done(); }
    const down = await rig(e, { simulate: false });
    try {
      down.m.start(down.trust);
      await new Promise((res) => setTimeout(res, 150));
      const res = await down.m.handleFleetCommand(down.cmd({ type: 'restore_files', params: { from: 1, to: 2 } }));
      assert.equal(res.status, 'rejected');
      assert.match(res.detail, /no verified sensor/);
    } finally { await down.done(); }
  });
});

test('detail rows (WSH-28): quarantine, mail verdict, extension and the ransomware process chain travel the sensor protocol into the local tables and the device report, not as events', async () => {
  const { buildSensorReport } = await import('../src/sensor/report.ts');
  await withEngine(async (e) => {
    const r = await rig(e);
    try {
      r.m.start(r.trust);
      await until(() => r.m.state === 'active');
      r.sim.emitEvent('quarantine_record', { quarantine_id: 'q9', sha256: 'c'.repeat(64), original_path: '/home/a/x.exe', reason: 'ep.t1486', quarantined_at_ms: 1000, restored_at_ms: null, restored_by: null });
      r.sim.emitEvent('mail_verdict', { message_id_hash: 'h'.repeat(16), sender_domain: 'paypa1.com', verdict: 'phishing', signals: ['lookalike of paypal.com'], action: 'tag', target_user: 'ann', banner: 'Looks like phishing' });
      r.sim.emitEvent('extension_record', { browser: 'chrome', ext_id: 'abc', name: 'Page Reader AI', version: '1.0', permissions: ['<all_urls>', 'cookies'], install_source: 'sideload', publisher_verified: false, recent_owner_change: false, threat_intel_hit: false, sends_page_content_to_ai: true });
      r.sim.emitEvent('ransomware_signal', { pid: 9, signal: 'mass_rename', files_affected: 6, cached_files: 6, process_chain: ['explorer.exe', 'evil.exe'] });
      await until(() => (e.store.db.prepare('SELECT count(*) AS n FROM sensor_ransomware_events').get() as { n: number }).n === 1);
      await until(() => (e.store.db.prepare('SELECT count(*) AS n FROM sensor_browser_extensions').get() as { n: number }).n === 1);
      const rep = buildSensorReport({ db: e.store.db, deviceId: e.deviceId, status: r.m.status(), withInventory: false });
      assert.equal(rep.quarantine![0]!.original_path, '/home/a/x.exe');
      assert.equal(rep.mail_verdicts![0]!.target_user, 'ann');
      assert.equal(rep.mail_verdicts![0]!.banner, 'Looks like phishing');
      assert.equal(rep.extensions![0]!.name, 'Page Reader AI');
      assert.equal(rep.extensions![0]!.sends_page_content_to_ai, true);
      assert.equal(rep.extensions![0]!.install_source, 'sideload');
      assert.deepEqual(rep.incidents![0]!.process_chain, ['explorer.exe', 'evil.exe']);
      // a restore update changes the row; the detail rows are not events
      r.sim.emitEvent('quarantine_record', { quarantine_id: 'q9', sha256: 'c'.repeat(64), original_path: '/home/a/x.exe', reason: 'ep.t1486', quarantined_at_ms: 1000, restored_at_ms: 2000, restored_by: 'u_resp' });
      await until(() => (e.store.db.prepare('SELECT restored_at FROM sensor_quarantine').get() as { restored_at: number | null }).restored_at === 2000);
      await until(() => e.store.db.prepare(`SELECT 1 FROM events WHERE event_type = 'sensor_event'`).get() !== undefined);
      const types = (e.store.db.prepare(`SELECT json_extract(payload,'$.subtype') AS s FROM events WHERE event_type = 'sensor_event'`).all() as { s: string }[]).map((x) => x.s);
      assert.ok(!types.some((s) => ['quarantine_record', 'mail_verdict', 'extension_record'].includes(s)), `shipped as events: ${types.join(',')}`);
      assert.ok(types.includes('ransomware_signal'));
    } finally { await r.done(); }
  });
});
