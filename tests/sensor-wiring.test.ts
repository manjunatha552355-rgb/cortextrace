// WS-H (WSH-20, WSH-22, WSH-23): the engine starts the privileged sensor channel only when every gate allows, and the one selective wipe
// removes company data (item 74) unless a legal hold applies. The native sensor itself is not run here (manual checks, WS-H-*).
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { generateKeyPairSync } from 'node:crypto';
import { mkdirSync, writeFileSync } from 'node:fs';
import { join } from 'node:path';
import { withEngine } from './helpers.ts';
import { SYSTEM_CHANGE, type ChangeContext } from '../src/core/config.ts';
import type { Engine } from '../src/core/engine.ts';
import { loadSensorTrust, PRIVILEGED_BUNDLE_FILE, type TrustResult } from '../src/sensor/trust.ts';
import { endpoint } from './sensor-fixtures.ts';

const desk: ChangeContext = { actor: { type: 'user', id: 'os:alice', role: 'admin', via: 'desktop' } };
const raw = (k: ReturnType<typeof generateKeyPairSync>) => (k.publicKey.export({ format: 'der', type: 'spki' }) as Buffer).subarray(-32).toString('base64');
const trustOf = (r: TrustResult) => { assert.ok(r.ok); return (r as Extract<TrustResult, { ok: true }>).trust; };
const keys = () => generateKeyPairSync('ed25519');

/** the files an enrolled managed device holds: fleet.json with pinned keys; optionally the sensor installer's pinned key */
function enrol(dir: string, o: { sensorKey?: boolean; expired?: boolean } = {}) {
  const fleetDir = join(dir, 'fleet');
  mkdirSync(fleetDir, { recursive: true });
  writeFileSync(join(fleetDir, 'fleet.json'), JSON.stringify({ tenant_id: 'acme', server_keys: [{ key_id: 'fleet-1', alg: 'Ed25519', public_key: raw(keys()), purposes: ['policy_bundle', 'command'], not_after: o.expired ? 1 : null }] }));
  if (o.sensorKey) { mkdirSync(join(dir, 'sensor'), { recursive: true }); writeFileSync(join(dir, 'sensor', 'install-keys.json'), JSON.stringify({ keys: [{ key_id: 'sensor-1', public_key: raw(keys()) }] })); }
  return fleetDir;
}
const setup = (e: Engine, mode: 'managed' | 'work_profile' = 'managed') => {
  e.config.update({ consent: { device_mode: mode } }, SYSTEM_CHANGE);
  e.config.update({ sensor: { enabled: true, endpoint: endpoint() } }, SYSTEM_CHANGE);
};
const choices = (e: Engine) => Object.fromEntries(e.gov.consent.notice().items.map((i) => [i.id, true]));

test('loadSensorTrust: no trust without enrolment, a pinned sensor key, or a given consent record', () => {
  const src = (dir: string, over = {}) => ({ dataDir: dir, fleetDir: join(dir, 'fleet'), deviceMode: 'managed', osUser: 'dev', engineVersion: '2.0.0', consentKeyPem: keys().publicKey.export({ format: 'pem', type: 'spki' }) as string, consentRecord: null as string | null, ...over });
  return withEngine((_e, dir) => {
    assert.match((loadSensorTrust(src(dir)) as { reason: string }).reason, /not enrolled/);
    enrol(dir);
    assert.match((loadSensorTrust(src(dir)) as { reason: string }).reason, /no sensor install key/);
    enrol(dir, { sensorKey: true });
    const ok = loadSensorTrust(src(dir));
    assert.ok(ok.ok);
    if (!ok.ok) return;
    assert.equal(ok.trust.consent, null, 'no consent record: nothing to activate with');
    assert.equal(ok.trust.bundle, null);
    assert.equal(ok.trust.mode, 'managed');
    assert.equal(ok.trust.fleetKeys.size, 1);
    const given = JSON.stringify({ status: 'given' }), gone = JSON.stringify({ status: 'withdrawn' });
    assert.ok(trustOf(loadSensorTrust(src(dir, { consentRecord: given }))).consent);
    assert.equal(trustOf(loadSensorTrust(src(dir, { consentRecord: gone }))).consent, null, 'withdrawn consent is no consent');
    writeFileSync(join(dir, 'fleet', PRIVILEGED_BUNDLE_FILE), JSON.stringify({ envelope_version: 1 }));
    assert.deepEqual(trustOf(loadSensorTrust(src(dir))).bundle, { envelope_version: 1 });
    enrol(dir, { sensorKey: true, expired: true });
    assert.equal(trustOf(loadSensorTrust(src(dir))).fleetKeys.size, 0, 'an expired fleet key is not pinned');
    assert.equal(trustOf(loadSensorTrust(src(dir, { deviceMode: 'personal' }))).mode, 'personal');
  });
});

test('engine starts the sensor channel only after consent allows it, and stops it on withdrawal (item 76, WSH-20)', async () => {
  await withEngine(async (e, dir) => {
    enrol(dir, { sensorKey: true });
    setup(e);
    e.refreshSensor();
    assert.equal(e.sensor.running, false, 'notice not acknowledged: the privileged channel stays closed');
    assert.ok(e.gov.gateRestriction());
    e.gov.consent.give(choices(e), desk);
    assert.equal(e.gov.gateRestriction(), null);
    assert.equal(e.sensor.running, true, 'consent given: the engine opens the channel (activation is still verified by the sensor)');
    e.gov.consent.withdraw(Object.keys(choices(e)), desk);
    assert.equal(e.sensor.running, false, 'consent withdrawn: the channel is closed');
  });
});

test('engine never starts the sensor when a gate is missing: disabled, personal, work profile, no pinned sensor key', async () => {
  await withEngine(async (e, dir) => {
    enrol(dir, { sensorKey: true });
    e.refreshSensor();
    assert.equal(e.sensor.running, false, 'sensor.enabled defaults to false');
    setup(e, 'work_profile');
    e.gov.consent.give(choices(e), desk);
    assert.equal(e.sensor.running, false, 'work-profile devices run user level only (item 74)');
    e.config.update({ consent: { device_mode: 'personal' } }, SYSTEM_CHANGE);
    e.refreshSensor();
    assert.equal(e.sensor.running, false, 'personal mode');
  });
  await withEngine(async (e, dir) => {
    enrol(dir); // no sensor install key: the native sensor is not installed
    setup(e);
    e.gov.consent.give(choices(e), desk);
    assert.equal(e.sensor.running, false, 'fail closed without a pinned sensor key');
  });
});

test('selective wipe removes company data and keeps the audit chain, consent records and the wipe evidence (item 74)', async () => {
  await withEngine(async (e) => {
    setup(e, 'work_profile');
    e.gov.consent.give(choices(e), desk);
    e.ingestApiEvents([{ event_type: 'tool_call', agent_type: 'sdk-agent', session_id: 's1', payload: { tool_name: 'x' } }]);
    await e.flush();
    const db = e.store.db;
    db.prepare("INSERT INTO sensor_dlp_events (ts, channel, action) VALUES (1, 'usb', 'block')").run();
    db.prepare("INSERT INTO sensor_mail_verdicts (message_id_hash, sender_domain, verdict, signals, action, ts) VALUES ('h', 'x.test', 'phish', '[]', 'tag', 1)").run();
    db.prepare("INSERT INTO sensor_commands (command_id, type, issued_by, reason, received_at, status, detail) VALUES ('c1', 'wipe_selective', 'a', 'r', 1, 'applied', '')").run();
    const n = (t: string) => Number((db.prepare(`SELECT COUNT(*) AS n FROM ${t}`).get() as { n: number }).n);
    assert.ok(n('events') > 0);
    const r = e.gov.consent.wipeWorkProfile();
    assert.equal(r.held, false);
    assert.ok(r.deleted >= 3);
    for (const t of ['events', 'sessions', 'sensor_dlp_events', 'sensor_mail_verdicts']) assert.equal(n(t), 0, `${t} wiped`);
    assert.equal(n('sensor_commands'), 1, 'the command history is the evidence of the wipe');
    assert.ok(n('ws_d_consents') >= 1, 'consent records stay');
    assert.ok(n('audit_log') > 0 && e.audit.list({ action: 'data.deleted' }).entries.some((x) => x.target === 'work_profile'));
  });
});

test('a legal hold pauses the selective wipe completely', async () => {
  await withEngine(async (e) => {
    setup(e, 'work_profile');
    e.gov.consent.give(choices(e), desk);
    e.ingestApiEvents([{ event_type: 'tool_call', agent_type: 'sdk-agent', payload: { tool_name: 'x' } }]);
    await e.flush();
    e.store.db.prepare("INSERT INTO sensor_dlp_events (ts, channel, action) VALUES (1, 'usb', 'block')").run();
    e.gov.backups.createHold({ devices: [e.deviceId] }, 'litigation 7', desk);
    assert.deepEqual(e.gov.consent.wipeWorkProfile(), { deleted: 0, held: true });
    const n = (t: string) => Number((e.store.db.prepare(`SELECT COUNT(*) AS n FROM ${t}`).get() as { n: number }).n);
    assert.ok(n('events') > 0);
    assert.equal(n('sensor_dlp_events'), 1);
  });
});
