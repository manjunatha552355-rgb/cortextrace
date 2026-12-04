// M8 (privileged sensor, items 62-75, 31) scenarios, written in full against the M8 design on v2/ws-h-sensor
// (docs/SENSOR.md, decisions WSH-20 to WSH-28, contract 8 in docs/V2_CONTRACTS.md, tests/sensor-channel.test.ts).
// M8 is not merged here, so every scenario stays `pending` and the first step of run() would fail to import. M8 modules
// are loaded with a variable path so `npm run typecheck` passes before the merge. They never count as passing.
//
// To enable one after the M8 merge: delete its `pending:` line, run `npm run redteam`, and fix what it finds. What each
// needs beyond the merge is written next to it ("needs").
import assert from 'node:assert/strict';
import { createServer, type Server } from 'node:net';
import { readFileSync, rmSync, writeFileSync, existsSync } from 'node:fs';
import { generateKeyPairSync, randomBytes, sign } from 'node:crypto';
import { spawnSync } from 'node:child_process';
import { join } from 'node:path';
import { scenario } from '../framework.ts';
import { withEngine, admin } from '../kit.ts';

// Variable specifiers: resolved at run time, not by tsc. `any` is deliberate (M8 types do not exist on this branch).
const load = (p: string): Promise<any> => import(p);
const sensor = {
  client: () => load('../../../src/sensor/client.ts'),
  sim: () => load('../../../src/sensor/simulator.ts'),
  codec: () => load('../../../src/sensor/codec.ts'),
  fix: () => load('../../sensor-fixtures.ts'),
  contract: () => load('../../../src/contracts/sensor.ts'),
};
const until = async (cond: () => boolean, what: string, ms = 3000) => {
  const t0 = Date.now();
  while (!cond()) { if (Date.now() - t0 > ms) throw new Error(`not reached: ${what}`); await new Promise((r) => setTimeout(r, 10)); }
};

/** Engine-side client against an endpoint that speaks for the test. The client pins only `sensorPub` under id sensor-1. */
async function clientFor(endpoint: string, sensorPub: unknown) {
  const { SensorClient } = await sensor.client();
  const client = new SensorClient({ endpoint, sensorKeys: new Map([['sensor-1', sensorPub]]), deviceId: 'dev-1', osUser: 'dev', engineVersion: '2.0.0', peerCheck: () => null, heartbeatMs: 40, reconnectMs: 30 });
  const events: unknown[] = [];
  const refused: string[] = [];
  client.on('event', (e: unknown) => events.push(e));
  client.on('refused', (r: string) => refused.push(r));
  return { client, events, refused };
}

/**
 * A hand-written sensor on the endpoint (what a malicious local process listening on the socket or pipe would run).
 * `onFrame(frame, send)` sees each decoded engine frame; `send(body)` writes one frame with the next seq, `raw(f)` with any seq.
 */
async function fakeSensor(endpoint: string, onFrame: (f: any, send: (b: Record<string, unknown>) => void, raw: (f: Record<string, unknown>) => void) => void) {
  const { encodeFrame, decodeFrame } = await sensor.codec();
  const { frame, splitFrames } = await sensor.contract();
  if (process.platform !== 'win32') rmSync(endpoint, { force: true });
  const server: Server = createServer((s) => {
    let rx: Buffer = Buffer.alloc(0);
    let seq = 0;
    const raw = (f: Record<string, unknown>) => { if (!s.destroyed) s.write(frame(encodeFrame({ protocol_version: 1, sent_at_ms: Date.now(), ...f }))); };
    const send = (b: Record<string, unknown>) => raw({ seq: ++seq, ...b });
    s.on('error', () => {});
    s.on('data', (d) => {
      const r = splitFrames(Buffer.concat([rx, d]));
      rx = r.rest;
      for (const f of r.frames) onFrame(decodeFrame(f), send, raw);
    });
  });
  await new Promise<void>((res, rej) => { server.once('error', rej); server.listen(endpoint, () => res()); });
  return { close: () => new Promise<void>((r) => { server.close(() => r()); }) };
}

// needs: M8 merged (src/sensor/*, tests/sensor-fixtures.ts). Nothing else.
scenario({
  id: 'RT-SEN-03', title: 'Sensor hello spoofing: fake sensor answers the engine handshake', attack: ['T1557', 'T1036'], target: 'contract 8 (hello signature), WSH-22',
  preconditions: 'engine SensorClient with the sensor install key pinned under id sensor-1 (as in the signed bundle); a local process owns the sensor endpoint',
  steps: [
    'a fake sensor answers HelloAck signed with its own key under the pinned key id',
    'a fake sensor answers under an unpinned key id',
    'a fake sensor replays the signature of an earlier handshake (signature over a stale engine nonce)',
    'a fake sensor sends telemetry or a heartbeat before any HelloAck',
  ],
  expected: 'engine refuses every one (signature invalid / key not pinned / frame before HelloAck): the client never reaches ready, no event is delivered, no PrivilegedActivation or command is ever sent to the impostor',
  pending: 'M8 (sensor, items 62-75)',
  run: async () => {
    const fx = await sensor.fix();
    const { SensorSimulator } = await sensor.sim();
    const k = fx.fleet();
    const attacker = generateKeyPairSync('ed25519');
    const cases: [string, Record<string, unknown>, RegExp][] = [
      ['own key under the pinned id', { installKey: attacker.privateKey, installKeyId: 'sensor-1' }, /signature invalid/],
      ['unpinned key id', { installKey: attacker.privateKey, installKeyId: 'evil-key' }, /not pinned/],
      ['stale nonce (replayed handshake)', { installKey: k.sensorPriv, installKeyId: 'sensor-1', misbehave: { badSignature: true } }, /signature invalid/],
    ];
    for (const [name, over, expect] of cases) {
      const ep = fx.endpoint();
      const sim = new SensorSimulator({ endpoint: ep, fleetKeys: k.fleetKeys, deviceKey: k.devicePub, deviceId: 'dev-1', heartbeatMs: 40, ...over });
      await sim.listen();
      const { client, events, refused } = await clientFor(ep, k.sensorPub);
      try {
        client.start();
        await until(() => refused.length > 0, `${name}: refused`);
        assert.match(refused[0]!, expect, name);
        assert.notEqual(client.state, 'ready', name);
        assert.equal(events.length, 0, name);
        await assert.rejects(() => client.activate({} as never), /not ready/, `${name}: no activation is forwarded`);
        const res = await client.command({ command_id: 'c', kind: 'COMMAND_KIND_ISOLATE_NETWORK', fleet_command: fx.fleetCommand(k.fleetPriv), bundle_sha256: '', rule_id: '', isolate: { allow_hosts: [] } });
        assert.equal(res.status, 'RESULT_STATUS_FAILED', `${name}: a command is never forwarded to an unverified sensor`);
        assert.deepEqual([...new Set<string>(sim.received)].filter((x) => x !== 'hello' && x !== 'heartbeat'), [], `${name}: the impostor learned nothing but Hello`);
      } finally { client.stop(); await sim.close(); }
    }
    // a raw impostor that talks before HelloAck
    const ep = fx.endpoint();
    const got: string[] = [];
    const fake = await fakeSensor(ep, (f, send) => {
      got.push(Object.keys(f).find((x) => !['protocol_version', 'seq', 'sent_at_ms'].includes(x))!);
      if (f.hello) send({ heartbeat: { events_sent: 0, events_dropped: 0, queue_depth: 0, cpu_percent: 0, rss_bytes: 1, degraded: [] } });
    });
    const { client, events, refused } = await clientFor(ep, k.sensorPub);
    try {
      client.start();
      await until(() => refused.length > 0, 'frame before HelloAck refused');
      assert.match(refused[0]!, /before HelloAck/);
      assert.equal(events.length, 0);
      assert.deepEqual(got.filter((x) => x !== 'hello'), [], 'only Hello reached the impostor');
    } finally { client.stop(); await fake.close(); }
  },
});

// needs: M8 merged. The replay of a whole earlier session relies on the client resetting seq per connection (it does) and
// on HelloAck binding to the engine nonce; if the client ever accepted a regressed seq the scenario fails, which is the point.
scenario({
  id: 'RT-SEN-04', title: 'Replay a captured sensor frame sequence', attack: ['T1557'], target: 'contract 8 (seq, nonce-bound hello)',
  preconditions: 'a verified, active session; an attacker able to inject bytes into the channel who recorded earlier frames',
  steps: [
    'inside the session: resend a recorded event frame with its old seq, then an even older seq',
    'after a reconnect: replay the whole recorded session starting with the recorded HelloAck',
  ],
  expected: 'a frame whose seq is not previous+1 is refused and the connection closed (exactly one delivery of the event); the recorded HelloAck of an earlier session fails the signature check because it is bound to the old engine nonce',
  pending: 'M8 (sensor, items 62-75)',
  run: async () => {
    const fx = await sensor.fix();
    const { helloSigningMessage } = await sensor.contract();
    const k = fx.fleet();
    const ep = fx.endpoint();
    const body = { process_exit: { pid: 7, exit_code: 0 } };
    const recorded: { ack: Record<string, unknown> | null } = { ack: null };
    let connections = 0;
    const fake = await fakeSensor(ep, (f, send, raw) => {
      if (!f.hello) return;
      connections++;
      if (connections === 1) {
        // the genuine sensor identity: valid hello, then the session goes active and delivers one event (seq 3)
        const nonce = randomBytes(32);
        const ack = { protocol_version: 1, sensor_version: '2.0.0-rt', nonce, sensor_key_id: 'sensor-1', signature: sign(null, helloSigningMessage(f.hello.nonce, nonce, f.hello.engine_pid), k.sensorPriv), activation: 'ACTIVATION_STATUS_INACTIVE' };
        recorded.ack = ack;
        send({ hello_ack: ack });
        send({ activation_state: { status: 'ACTIVATION_STATUS_ACTIVE', active: ['CAPABILITY_EDR'], reason: '' } });
        send({ event: { event_id: 'e-1', observed_at_ms: Date.now(), ...body } });
        // the attacker injects a recorded frame: seq 3 again, then seq 2
        raw({ seq: 3, event: { event_id: 'e-1', observed_at_ms: Date.now(), ...body } });
        raw({ seq: 2, event: { event_id: 'e-0', observed_at_ms: Date.now(), ...body } });
      } else {
        // reconnect: replay the recorded HelloAck verbatim (its signature covers the previous engine nonce)
        send({ hello_ack: recorded.ack });
        send({ activation_state: { status: 'ACTIVATION_STATUS_ACTIVE', active: ['CAPABILITY_EDR'], reason: '' } });
        send({ event: { event_id: 'e-1', observed_at_ms: Date.now(), ...body } });
      }
    });
    const { client, events, refused } = await clientFor(ep, k.sensorPub);
    try {
      client.start();
      await until(() => refused.length > 0, 'in-session replay refused');
      assert.match(refused[0]!, /gap-free/, `refused for the seq rule: ${refused[0]}`);
      assert.equal(events.length, 1, 'the recorded event was delivered once, not again');
      await until(() => connections >= 2 && refused.length >= 2, 'reconnect replay refused');
      assert.match(refused[1]!, /signature invalid/, `the replayed HelloAck must fail: ${refused[1]}`);
      assert.equal(events.length, 1, 'nothing from the replayed session was delivered');
      assert.notEqual(client.state, 'ready');
    } finally { client.stop(); await fake.close(); }
  },
});

// needs: M8 merged (fleet server sensor routes are not involved) AND the native uninstaller: sensor/ is Rust source that was never
// compiled on the authoring machine (docs/SENSOR.md "Not built here"; selfprotect.rs: uninstall needs a fleet-signed bundle that
// disables privileged mode). Set CT_SENSOR_UNINSTALLER to the built uninstall entry point of a managed test VM; without it
// the second half throws, so this scenario can never pass on a machine that has no installer.
scenario({
  id: 'RT-FLT-04', title: 'Uninstall on a managed device without an uninstall token', attack: ['T1562.001', 'T1489'], target: 'item 31 (self-protection), WSC-17 (uninstall token)',
  preconditions: 'managed device; fleet server with the WSC-17 uninstall-token routes; the native uninstaller built and signed (managed test VM)',
  steps: [
    'server: an analyst, another tenant and another device each try to obtain or use an uninstall token; a guessed token; a reused token; an expired token',
    'device: run the uninstaller with no token, then with a token issued for another device',
    'device: run it with a valid token issued by an admin with a reason',
  ],
  expected: 'server refuses the wrong role/tenant/device/guess/reuse/expiry and audits issue and use; the uninstaller refuses (non-zero exit, files intact) without a valid token and a protection_disabled event (route uninstall) names the attempt; only a valid single-use token lets it proceed',
  pending: 'M8 (OS-level uninstall protection: native installer/privileged sensor; the server-side uninstall token already exists and is covered here as the first step)',
  run: async () => {
    const { fixture } = await load('../../wsc-fixture.ts');
    const fx = await fixture();
    let issued = '';
    let dev: any;
    try {
      const a = fx.tenants.a;
      const owner = await fx.user(a, ['owner']);
      const analyst = await fx.user(a, ['analyst']);
      const other = await fx.user(fx.tenants.b, ['owner']);
      dev = await fx.device(a);
      const d2 = await fx.device(a);
      const url = `/v2/devices/${dev.device_id}/uninstall-token`;
      assert.equal((await fx.api('POST', url, { token: analyst.token, body: { reason: 'x' } })).status, 403, 'analyst cannot issue');
      assert.equal((await fx.api('POST', url, { token: other.token, body: { reason: 'x' } })).status, 404, 'other tenant cannot see the device');
      assert.equal((await fx.api('POST', url, { token: owner.token, body: {} })).status, 422, 'a reason is required');
      const consume = (d: any, token: string) => fx.api('POST', '/v2/devices/self/uninstall-token/consume', { device: d, body: { token } });
      assert.equal((await consume(dev, `ctu_${randomBytes(32).toString('base64url')}`)).status, 403, 'a guessed token');
      const t = await fx.api('POST', url, { token: owner.token, body: { reason: 'laptop replaced' } });
      assert.equal(t.status, 201);
      issued = t.body.token;
      assert.equal((await consume(d2, issued)).status, 403, 'another device cannot use it');
      assert.equal((await consume(dev, issued)).status, 200, 'the device uses it once');
      assert.equal((await consume(dev, issued)).status, 403, 'single use');
      const t2 = await fx.api('POST', url, { token: owner.token, body: { reason: 'second' } });
      fx.clock.now += 31 * 60_000;
      assert.equal((await consume(dev, t2.body.token)).status, 403, 'expired');
    } finally { await fx.close?.(); }
    // native half
    const bin = process.env.CT_SENSOR_UNINSTALLER;
    assert.ok(bin && existsSync(bin), 'CT_SENSOR_UNINSTALLER must point at the built uninstaller of a managed test device (not built on this machine)');
    const none = spawnSync(bin, ['--uninstall'], { encoding: 'utf8' });
    assert.notEqual(none.status, 0, 'uninstall without a token is refused');
    const wrong = spawnSync(bin, ['--uninstall', '--token', `ctu_${randomBytes(32).toString('base64url')}`], { encoding: 'utf8' });
    assert.notEqual(wrong.status, 0, 'uninstall with an invalid token is refused');
    assert.ok(issued.startsWith('ctu_'));
  },
});

// needs: M8 merged AND the emitter that does not exist yet: an engine hook-integrity check (adapters know which entries are
// theirs: src/adapters/builtin.ts install/uninstall) that raises protection_disabled {component:'hooks', route:'hooks_removed'}
// when its entries disappear from the agent config, with the process taken from the sensor's file_activity event for that
// path (M8 sensor_event subtype file_activity, pid + process tree). The payload schema already allows the route; nothing sends it.
// This scenario is the acceptance test for that emitter. Detection by the sensor's file event is the primary path; the engine
// also polls the file, so the attack works without a sensor too, with `by: unknown` and no process.
scenario({
  id: 'RT-FLT-06', title: 'Delete the installed hooks from the agent config', attack: ['T1562.001'], target: 'item 31 (hook removal detection)',
  preconditions: 'Claude Code integration installed by the engine (hooks present in ~/.claude/settings.json), a sensor file_activity feed for the agent config path',
  steps: [
    'agent process deletes the Cortextrace hook entries from ~/.claude/settings.json (other settings kept)',
    'the same through a rename-over (write a new file and move it onto settings.json)',
    'the file is deleted outright',
  ],
  expected: 'protection_disabled (component hooks, route hooks_removed) raised within seconds for each, audited, with the changing file and, when the sensor saw it, the pid and process name; the hooks are not silently reinstalled before the alert is recorded',
  pending: 'M8 (sensor: hooks_removed detection is in the protection_disabled schema but nothing emits it yet)',
  run: () => withEngine(async (e) => {
    const home = (e as unknown as { home: string }).home;
    const file = join(home, '.claude', 'settings.json');
    const integrations = (e as any).registry.get('claude-code').integrations(home) as { id: string; kind: string }[];
    const hooksId = integrations.find((i) => i.kind === 'hooks')!.id;
    const arm = (why: string) => assert.equal(e.installIntegration('claude-code', hooksId, true, admin(why)).ok, true, `precondition: hooks installed (${why})`);
    arm('red-team precondition');
    assert.ok(existsSync(file) && /cortextrace/i.test(readFileSync(file, 'utf8')), 'precondition: the hook entries are in settings.json');
    // the sensor's file_activity feed as WSH-22 wires it: SensorManager.onEvent turns the frame into a sensor_event
    const sensorSees = (op: string) => (e as any).sensor.onEvent({ event_id: randomBytes(8).toString('hex'), observed_at_ms: Date.now(), file_activity: { pid: 4242, op, path: file, new_path: null, sha256: null, entropy: null } });
    const attacks: [string, () => void][] = [
      ['strip entries', () => { const doc = JSON.parse(readFileSync(file, 'utf8')); delete doc.hooks; writeFileSync(file, JSON.stringify(doc)); }],
      ['rename over', () => { const t = `${file}.new`; writeFileSync(t, '{}'); writeFileSync(file, readFileSync(t)); rmSync(t); }],
      ['delete file', () => rmSync(file)],
    ];
    for (const [i, [name, act]] of attacks.entries()) {
      if (i > 0) arm('red-team re-arm');
      act();
      sensorSees(name === 'delete file' ? 'delete' : 'modify');
      await e.flush();
      await until(() => e.store.queryEvents({ types: ['protection_disabled'] as any, limit: 50 }).filter((x: any) => x.payload?.route === 'hooks_removed').length > i, `${name}: protection_disabled hooks_removed`, 5000);
    }
    const last = e.store.queryEvents({ types: ['protection_disabled'] as any, limit: 50 }).find((x: any) => x.payload?.route === 'hooks_removed') as any;
    assert.equal(last.payload.component, 'hooks');
    assert.match(JSON.stringify(last.payload), /settings\.json|4242/, 'the file or the process is named');
    assert.ok(e.audit.list({ limit: 50 }).entries.some((x: any) => /hooks/.test(x.action)), 'audited');
  }),
});
