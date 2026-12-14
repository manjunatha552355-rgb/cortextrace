// WS-H items 62, 66, 69, 70, 71, 75, 76 (engine side): the sensor channel end to end against the sensor simulator,
// and the authority rules the sensor applies (C-29 to C-32).
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { once } from 'node:events';
import { SensorClient } from '../src/sensor/client.ts';
import { SensorSimulator, type SimulatorOptions } from '../src/sensor/simulator.ts';
import { authorizeCommand, gateActivation, verifyActivation, type SensorAuthorityState } from '../src/sensor/authority.ts';
import type { EnforcementCommand } from '../src/sensor/types.ts';
import { bundle, consent, endpoint, envelope, fleet, fleetCommand, H } from './sensor-fixtures.ts';

const until = async (cond: () => boolean, ms = 3000) => {
  const t0 = Date.now();
  while (!cond()) { if (Date.now() - t0 > ms) throw new Error('condition not met in time'); await new Promise((r) => setTimeout(r, 10)); }
};

async function rig(simOver: Partial<SimulatorOptions> = {}, clientOver: Record<string, unknown> = {}) {
  const k = fleet();
  const ep = endpoint();
  const sim = new SensorSimulator({ endpoint: ep, installKey: k.sensorPriv, installKeyId: 'sensor-1', fleetKeys: k.fleetKeys, deviceKey: k.devicePub, deviceId: 'dev-1', heartbeatMs: 40, ...simOver });
  await sim.listen();
  const client = new SensorClient({ endpoint: ep, sensorKeys: new Map([['sensor-1', k.sensorPub]]), deviceId: 'dev-1', osUser: 'dev', engineVersion: '2.0.0', peerCheck: () => null, heartbeatMs: 40, reconnectMs: 30, ...clientOver });
  const events: unknown[] = [];
  const refused: string[] = [];
  client.on('event', (e) => events.push(e));
  client.on('refused', (r) => refused.push(r));
  const done = async () => { client.stop(); await sim.close(); };
  return { k, sim, client, events, refused, done, signedBundle: (over = {}) => envelope('policy_bundle', bundle(over), k.fleetPriv) };
}

test('handshake: signed hello verified against the pinned sensor key; capability report; nothing collected before activation', async () => {
  const r = await rig({ otherEdr: 'CrowdStrike Falcon', missingApprovals: [] });
  try {
    r.client.start();
    await once(r.client, 'ready');
    await until(() => r.client.capabilities !== null);
    assert.equal(r.client.protocolVersion, 1);
    assert.equal(r.client.activation?.status, 'ACTIVATION_STATUS_INACTIVE');
    assert.equal(r.client.capabilities!.compat_mode, true, 'item 62 compatibility mode reported');
    assert.equal(r.sim.emitEvent('process_exit', { pid: 1, exit_code: 0 }), false, 'the sensor collects nothing before activation');
    await new Promise((res) => setTimeout(res, 100));
    assert.equal(r.events.length, 0);
    assert.deepEqual([...new Set(r.sim.received)].sort(), ['heartbeat', 'hello'], 'before activation only Hello and Heartbeat cross the channel');
    // a command before activation is refused by the sensor itself
    const res = await r.client.command({ command_id: 'c0', kind: 'COMMAND_KIND_ISOLATE_NETWORK', fleet_command: fleetCommand(r.k.fleetPriv), bundle_sha256: '', rule_id: '', isolate: { allow_hosts: [] } });
    assert.equal(res.status, 'RESULT_STATUS_REJECTED_INACTIVE');
    assert.equal(r.sim.state.isolated, false);
  } finally { await r.done(); }
});

test('handshake refusals: unpinned key, bad hello signature, gap in seq, telemetry before activation, failed peer check', async () => {
  for (const [name, sim, cli, expect] of [
    ['unpinned key', {}, { sensorKeys: new Map() }, /not pinned/],
    ['bad signature', { misbehave: { badSignature: true } }, {}, /signature invalid/],
    ['seq gap', { misbehave: { skipSeq: true } }, {}, /gap-free/],
    ['event before activation', { misbehave: { eventBeforeActivation: true } }, {}, /inactive/],
    ['peer check', {}, { peerCheck: () => 'sensor socket is not owned by root' }, /not owned by root/],
  ] as const) {
    const r = await rig(sim as Partial<SimulatorOptions>, cli as Record<string, unknown>);
    try {
      r.client.start();
      await until(() => r.refused.length > 0);
      assert.match(r.refused[0]!, expect, name);
      assert.notEqual(r.client.state, 'ready', name);
      assert.equal(r.events.length, 0, name);
    } finally { await r.done(); }
  }
});

test('items 75 + 76: activation needs a fleet-signed bundle enabling privileged mode AND an acknowledged notice', async () => {
  const r = await rig();
  try {
    r.client.start();
    await once(r.client, 'ready');
    const ok = consent(r.k.devicePriv);
    // the engine-side gate refuses to send anything without consent
    const noConsent = gateActivation(r.signedBundle(), null, 'dev', r.k.fleetKeys, r.k.devicePub);
    assert.ok(!noConsent.ok && /awaiting consent/.test(noConsent.reason));
    const off = gateActivation(r.signedBundle({ privileged_mode: { enabled: false, capabilities: ['edr'], notice_version: 'n-2' } }), ok, 'dev', r.k.fleetKeys, r.k.devicePub);
    assert.ok(!off.ok && /not enabled/.test(off.reason));
    // the sensor re-checks everything even if a (compromised) engine skips the gate
    const forged = envelope('policy_bundle', bundle(), (await import('node:crypto')).generateKeyPairSync('ed25519').privateKey);
    let s = await r.client.activate({ bundle: forged, consent_record: ok, os_user: 'dev', requested: ['CAPABILITY_EDR'] });
    assert.equal(s.status, 'ACTIVATION_STATUS_INACTIVE'); assert.match(s.reason, /bad signature/);
    s = await r.client.activate({ bundle: r.signedBundle(), consent_record: consent(r.k.devicePriv, { notice_version: 'n-1' }), os_user: 'dev', requested: ['CAPABILITY_EDR'] });
    assert.equal(s.status, 'ACTIVATION_STATUS_AWAITING_CONSENT'); assert.match(s.reason, /not the current one/);
    s = await r.client.activate({ bundle: r.signedBundle(), consent_record: consent(r.k.devicePriv, { user_id: 'someone-else' }), os_user: 'dev', requested: ['CAPABILITY_EDR'] });
    assert.equal(s.status, 'ACTIVATION_STATUS_AWAITING_CONSENT');
    s = await r.client.activate({ bundle: r.signedBundle(), consent_record: consent(r.k.devicePriv, { status: 'withdrawn' }), os_user: 'dev', requested: ['CAPABILITY_EDR'] });
    assert.equal(s.status, 'ACTIVATION_STATUS_AWAITING_CONSENT');
    s = await r.client.activate({ bundle: r.signedBundle(), consent_record: Buffer.from(ok.toString().replace('"en"', '"hi"')), os_user: 'dev', requested: ['CAPABILITY_EDR'] });
    assert.match(s.reason, /not signed by this device/, 'a consent record edited after signing is refused');
    s = await r.client.activate({ bundle: r.signedBundle(), consent_record: ok, os_user: 'dev', requested: ['CAPABILITY_DLP_CONTENT_INSPECTION'] });
    assert.match(s.reason, /needs its own consent choice/, 'DLP content inspection is optional tier');
    assert.equal(r.sim.emitEvent('process_exit', { pid: 1, exit_code: 0 }), false, 'still nothing collected');

    const g = gateActivation(r.signedBundle(), ok, 'dev', r.k.fleetKeys, r.k.devicePub);
    assert.ok(g.ok);
    assert.ok(!g.value.requested.includes('CAPABILITY_DLP_CONTENT_INSPECTION'), 'not requested without its consent choice');
    s = await r.client.activate(g.value);
    assert.equal(s.status, 'ACTIVATION_STATUS_ACTIVE');
    assert.deepEqual(s.active.sort(), ['CAPABILITY_DEVICE_CONTROL', 'CAPABILITY_EDR', 'CAPABILITY_ISOLATION', 'CAPABILITY_RANSOMWARE_PROTECTION']);
    assert.ok(r.sim.emitEvent('process_start', { pid: 9, ppid: 1, exe: '/bin/sh', sha256: null, signer: null, user: 'dev', cmdline: 'sh -c true', parent_chain: [] }));
    await until(() => r.events.length === 1);
    // admin disables privileged mode: collection stops at once
    r.sim.deactivate('privileged mode disabled by admin');
    await until(() => r.client.activation?.status === 'ACTIVATION_STATUS_DISABLED');
    assert.equal(r.sim.emitEvent('process_exit', { pid: 9, exit_code: 0 }), false);
  } finally { await r.done(); }
});

test('item 75 edge case: missing OS approval gives Degraded with the approval named', async () => {
  const r = await rig({ missingApprovals: [{ approval: 'network_extension', detail: 'MDM profile not approved' }] });
  try {
    r.client.start();
    await once(r.client, 'ready');
    const g = gateActivation(r.signedBundle(), consent(r.k.devicePriv), 'dev', r.k.fleetKeys, r.k.devicePub);
    assert.ok(g.ok);
    const s = await r.client.activate(g.value);
    assert.equal(s.status, 'ACTIVATION_STATUS_DEGRADED');
    assert.match(s.reason, /network_extension/);
  } finally { await r.done(); }
});

test('C-32: three missed sensor heartbeats raise protection_disabled (heartbeat_lost) once, and it clears when heartbeats resume', async () => {
  const r = await rig();
  try {
    const raised: unknown[] = [];
    let restored = 0;
    r.client.on('protection_disabled', (x) => raised.push({ ...x, at: Date.now() }));
    r.client.on('protection_restored', () => restored++);
    r.client.start();
    await once(r.client, 'ready');
    await new Promise((res) => setTimeout(res, 150));
    assert.equal(raised.length, 0, 'healthy heartbeats');
    r.sim.heartbeats = false;
    await until(() => raised.length === 1);
    // measured from the last heartbeat received (not from when the test paused them: one may have just arrived)
    const first = raised[0] as { at: number; since: number };
    // >=: the client counts more than 120 ms on a precise clock, which two whole-millisecond readings can show as exactly 120
    assert.ok(first.at - first.since >= 3 * 40, 'not before three missed intervals');
    await new Promise((res) => setTimeout(res, 200));
    assert.equal(raised.length, 1, 'raised once, not per tick');
    assert.deepEqual((raised[0] as { route: string }).route, 'heartbeat_lost');
    r.sim.heartbeats = true;
    await until(() => restored === 1);
    // the sensor process dying is caught the same way, and the client reconnects when it comes back
    await r.sim.close();
    await until(() => raised.length === 2);
    await r.sim.listen();
    await until(() => restored === 2);
  } finally { await r.done(); }
});

test('C-32: a stalled or sleeping engine is not a lost sensor: no false protection_disabled, and real silence is still caught', async () => {
  const r = await rig();
  try {
    let raised = 0;
    r.client.on('protection_disabled', () => raised++);
    r.client.start();
    await once(r.client, 'ready');
    // the whole process stops for longer than three intervals (laptop sleep, CPU starvation); timers then run before the socket is read
    for (let i = 0; i < 3; i++) {
      const end = performance.now() + 400;
      while (performance.now() < end) { /* block the event loop */ }
      await new Promise((res) => setTimeout(res, 60));
    }
    assert.equal(raised, 0, 'the sensor never went silent');
    r.sim.heartbeats = false;
    await until(() => raised === 1);
  } finally { await r.done(); }
});

test('C-30 authority: the user-level engine alone cannot command the sensor', async () => {
  const r = await rig();
  try {
    r.client.start();
    await once(r.client, 'ready');
    const b = r.signedBundle();
    const g = gateActivation(b, consent(r.k.devicePriv), 'dev', r.k.fleetKeys, r.k.devicePub);
    assert.ok(g.ok);
    await r.client.activate(g.value);
    const send = (c: Partial<EnforcementCommand>) => r.client.command({ command_id: `c${Math.random()}`, kind: 'COMMAND_KIND_ISOLATE_NETWORK', fleet_command: null, bundle_sha256: '', rule_id: '', ...c } as EnforcementCommand);

    // item 70: isolation by fleet-signed command; release only by fleet-signed command
    const iso = fleetCommand(r.k.fleetPriv);
    assert.equal((await send({ fleet_command: iso, isolate: { allow_hosts: ['fleet.acme.example'] } })).status, 'RESULT_STATUS_APPLIED');
    assert.equal(r.sim.state.isolated, true);
    assert.equal((await send({ fleet_command: iso, isolate: { allow_hosts: [] } })).status, 'RESULT_STATUS_REJECTED_UNAUTHORISED', 'replay refused');
    assert.equal((await send({ kind: 'COMMAND_KIND_RELEASE_ISOLATION', fleet_command: iso })).status, 'RESULT_STATUS_REJECTED_UNAUTHORISED', 'an isolate command does not authorise release');
    assert.equal((await send({ kind: 'COMMAND_KIND_RELEASE_ISOLATION', fleet_command: fleetCommand(r.k.fleetPriv, { type: 'release', device_ids: ['other-device'] }) })).status, 'RESULT_STATUS_REJECTED_UNAUTHORISED', 'not addressed to this device');
    assert.equal((await send({ kind: 'COMMAND_KIND_RELEASE_ISOLATION', fleet_command: fleetCommand(r.k.fleetPriv, { type: 'release', expires_at: Date.now() - 1 }) })).status, 'RESULT_STATUS_REJECTED_UNAUTHORISED', 'expired');
    assert.equal(r.sim.state.isolated, true, 'automatic or forged release never happens');
    assert.equal((await send({ kind: 'COMMAND_KIND_RELEASE_ISOLATION', fleet_command: fleetCommand(r.k.fleetPriv, { type: 'release' }) })).status, 'RESULT_STATUS_APPLIED');
    assert.equal(r.sim.state.isolated, false);

    // item 65: block by a rule of the applied bundle; a rule that is not in it, or another bundle, is refused
    const app = { match_type: 'hash' as const, value: H('a'), action: 'block' as const };
    assert.equal((await send({ kind: 'COMMAND_KIND_BLOCK_APP', bundle_sha256: b.sha256, rule_id: 'app-1', app })).status, 'RESULT_STATUS_APPLIED');
    assert.equal((await send({ kind: 'COMMAND_KIND_BLOCK_APP', bundle_sha256: b.sha256, rule_id: 'app-404', app })).status, 'RESULT_STATUS_REJECTED_UNAUTHORISED');
    assert.equal((await send({ kind: 'COMMAND_KIND_BLOCK_APP', bundle_sha256: H('f'), rule_id: 'app-1', app })).status, 'RESULT_STATUS_REJECTED_UNAUTHORISED');
    assert.equal((await send({ kind: 'COMMAND_KIND_UNBLOCK_APP', bundle_sha256: b.sha256, rule_id: 'app-1', app: { ...app, action: 'allow' } })).status, 'RESULT_STATUS_REJECTED_UNAUTHORISED', 'a block rule never authorises an unblock');
    // item 66: USB policy from the bundle rule, and only the mode the rule says
    assert.equal((await send({ kind: 'COMMAND_KIND_SET_USB_POLICY', bundle_sha256: b.sha256, rule_id: 'usb-1', usb: { device_class: 'mass_storage', mode: 'allow', vendor_id: null, product_id: null, expires_at_ms: null } })).status, 'RESULT_STATUS_REJECTED_UNAUTHORISED');
    assert.equal((await send({ kind: 'COMMAND_KIND_SET_USB_POLICY', bundle_sha256: b.sha256, rule_id: 'usb-1', usb: { device_class: 'mass_storage', mode: 'read_only', vendor_id: null, product_id: null, expires_at_ms: null } })).status, 'RESULT_STATUS_APPLIED');
    assert.equal(r.sim.state.usb.get('mass_storage'), 'read_only');
    // item 71: kill and suspend writes by the ransomware rule's bundle response; restore only by fleet command
    assert.equal((await send({ kind: 'COMMAND_KIND_KILL_PROCESS', bundle_sha256: b.sha256, rule_id: 'ep.t1486', process: { pid: 666, sha256: null, tree: true } })).status, 'RESULT_STATUS_APPLIED');
    assert.equal((await send({ kind: 'COMMAND_KIND_SUSPEND_WRITES', bundle_sha256: b.sha256, rule_id: 'ep.t1486', process: { pid: 666, sha256: null, tree: true } })).status, 'RESULT_STATUS_APPLIED');
    assert.equal((await send({ kind: 'COMMAND_KIND_QUARANTINE_FILE', bundle_sha256: b.sha256, rule_id: 'ep.t1486', file: { path: '/tmp/x', sha256: null, quarantine_id: null } })).status, 'RESULT_STATUS_REJECTED_UNAUTHORISED', 'the rule does not call for quarantine');
    assert.deepEqual(r.sim.state.killed, [666]);
    // regression: an invalid command used to throw out of command() and leave its timer pending; it now fails locally
    const restore = await send({ kind: 'COMMAND_KIND_RESTORE_FILE', bundle_sha256: b.sha256, rule_id: 'ep.t1486', file: { path: '/tmp/x', sha256: null, quarantine_id: 'q1' } });
    assert.equal(restore.status, 'RESULT_STATUS_FAILED');
    assert.match(restore.detail, /needs a fleet-signed command/);
    assert.deepEqual(r.sim.state.restored, []);
  } finally { await r.done(); }
});

test('item 62 compatibility mode: with another EDR present, prevention commands are detection only', async () => {
  const r = await rig({ otherEdr: 'SentinelOne' });
  try {
    r.client.start();
    await once(r.client, 'ready');
    const b = r.signedBundle();
    const g = gateActivation(b, consent(r.k.devicePriv), 'dev', r.k.fleetKeys, r.k.devicePub);
    assert.ok(g.ok);
    await r.client.activate(g.value);
    const res = await r.client.command({ command_id: 'k1', kind: 'COMMAND_KIND_KILL_PROCESS', fleet_command: null, bundle_sha256: b.sha256, rule_id: 'ep.t1486', process: { pid: 5, sha256: null, tree: true } });
    assert.equal(res.status, 'RESULT_STATUS_UNSUPPORTED');
    assert.match(res.detail, /SentinelOne/);
    assert.deepEqual(r.sim.state.killed, []);
  } finally { await r.done(); }
});

test('authority unit: inactive capability, tenant mismatch, wrong key purpose, kill pid bound to the signed command', () => {
  const k = fleet();
  const b = envelope('policy_bundle', bundle({ privileged_mode: { enabled: true, capabilities: ['edr'], notice_version: 'n-2' } }), k.fleetPriv);
  const grant = verifyActivation({ bundle: b, consent_record: consent(k.devicePriv), os_user: 'dev', requested: ['CAPABILITY_EDR'] }, k.fleetKeys, k.devicePub);
  assert.ok(grant.ok);
  const st = (): SensorAuthorityState => ({ deviceId: 'dev-1', deviceTags: ['laptops'], fleetKeys: k.fleetKeys, grant: grant.ok ? grant.value : null, seenCommands: new Set() });
  const cmd = (c: Partial<EnforcementCommand>): EnforcementCommand => ({ command_id: 'x', kind: 'COMMAND_KIND_KILL_PROCESS', fleet_command: null, bundle_sha256: '', rule_id: '', ...c });
  assert.equal(authorizeCommand(cmd({ kind: 'COMMAND_KIND_ISOLATE_NETWORK', fleet_command: fleetCommand(k.fleetPriv) }), st()).status, 'RESULT_STATUS_REJECTED_INACTIVE', 'isolation capability not enabled');
  const kill = (pid: number, over = {}) => cmd({ fleet_command: fleetCommand(k.fleetPriv, { type: 'process_kill', params: { pid }, ...over }), process: { pid: 77, sha256: null, tree: true } });
  assert.equal(authorizeCommand(kill(77), st()).status, 'RESULT_STATUS_APPLIED');
  assert.equal(authorizeCommand(kill(78), st()).status, 'RESULT_STATUS_REJECTED_UNAUTHORISED');
  assert.equal(authorizeCommand(kill(77, { tenant_id: 'other' }), st()).status, 'RESULT_STATUS_REJECTED_UNAUTHORISED');
  assert.equal(authorizeCommand(kill(77, { device_ids: [], device_tags: ['laptops'] }), st()).status, 'RESULT_STATUS_APPLIED', 'tag-targeted');
  assert.equal(authorizeCommand(cmd({ fleet_command: fleetCommand(k.fleetPriv, { type: 'lock' }), process: { pid: 77, sha256: null, tree: true } }), st()).status, 'RESULT_STATUS_REJECTED_UNAUTHORISED', 'lock never authorises a sensor command');
  const bundleOnly = new Map([['fleet-1', { key: [...k.fleetKeys.values()][0]!.key, purposes: ['policy_bundle'] as const }]]);
  assert.equal(authorizeCommand(kill(77), { ...st(), fleetKeys: bundleOnly }).status, 'RESULT_STATUS_REJECTED_UNAUTHORISED', 'key not allowed to sign commands');
  const expired = envelope('policy_bundle', bundle({ expires_at: 5 }), k.fleetPriv);
  const e = verifyActivation({ bundle: expired, consent_record: consent(k.devicePriv), os_user: 'dev', requested: ['CAPABILITY_EDR'] }, k.fleetKeys, k.devicePub);
  assert.ok(!e.ok && /expired/.test(e.reason));
});
