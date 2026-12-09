// WS-C item 31 (user space): integrity monitor, fail-closed gate, signed manifest, watchdog.
import test from 'node:test';
import assert from 'node:assert/strict';
import { generateKeyPairSync } from 'node:crypto';
import { mkdirSync, readFileSync, writeFileSync } from 'node:fs';
import { join } from 'node:path';
import { IntegrityMonitor, buildManifest, signManifest, verifyManifest, type IntegrityResult } from '../src/fleet/integrity.ts';
import { Watchdog, readRestarts, requestStop } from '../src/fleet/watchdog.ts';
import { Engine } from '../src/core/engine.ts';
import { tempDir } from './helpers.ts';

const wait = async (cond: () => boolean, ms = 8000) => { const t0 = Date.now(); while (!cond()) { if (Date.now() - t0 > ms) throw new Error('timed out'); await new Promise((r) => setTimeout(r, 25)); } };

test('integrity: changed and missing files and an outside config edit are found; each state is reported once; repair clears it', () => {
  const t = tempDir();
  try {
    writeFileSync(`${t.dir}/app.js`, 'a'); writeFileSync(`${t.dir}/lib.js`, 'b'); writeFileSync(`${t.dir}/config.json`, '{"a":1}');
    const seen: IntegrityResult[] = [];
    const m = new IntegrityMonitor({ root: t.dir, manifest: buildManifest(t.dir, ['app.js', 'lib.js']), configFile: `${t.dir}/config.json`, stateFile: `${t.dir}/state.json`, onChange: (r) => seen.push(r) });
    assert.equal(m.check().ok, true);
    assert.equal(m.failure(), null);
    writeFileSync(`${t.dir}/app.js`, 'evil');
    assert.equal(m.check().ok, false);
    m.check(); m.check();
    assert.equal(seen.length, 2, 'initial ok + one failure, no repeats');
    assert.match(m.failure()!, /file:app.js/);
    writeFileSync(`${t.dir}/app.js`, 'a');
    assert.equal(m.check().ok, true);
    assert.equal(seen.length, 3, 'recovery is reported');
    // missing file and outside config edit
    writeFileSync(`${t.dir}/config.json`, '{"a":2}');
    const r = m.check();
    assert.deepEqual(r.findings.map((f) => f.component), ['config']);
    // the engine's authorised write re-baselines; a restart keeps the baseline from the state file
    m.rebaselineConfig();
    assert.equal(m.check().ok, true);
    const again = new IntegrityMonitor({ root: t.dir, manifest: buildManifest(t.dir, ['app.js', 'lib.js']), configFile: `${t.dir}/config.json`, stateFile: `${t.dir}/state.json`, onChange: () => {} });
    assert.equal(again.check().ok, true);
    writeFileSync(`${t.dir}/config.json`, '{"a":3}');
    assert.equal(again.check().ok, false, 'the baseline survived the restart');
  } finally { t.cleanup(); }
});

test('manifest: a tampered manifest or the wrong publisher key is refused', () => {
  const t = tempDir();
  try {
    writeFileSync(`${t.dir}/a`, 'x');
    const pub = generateKeyPairSync('ed25519'), other = generateKeyPairSync('ed25519');
    const signed = signManifest(buildManifest(t.dir, ['a']), pub.privateKey);
    assert.ok(verifyManifest(signed, pub.publicKey));
    assert.equal(verifyManifest(signed, other.publicKey), null);
    const forged = structuredClone(signed);
    forged.manifest.files.a = '0'.repeat(64);
    assert.equal(verifyManifest(forged, pub.publicKey), null);
  } finally { t.cleanup(); }
});

test('engine: files altered after install -> CRITICAL audit, alert and integrity_failed event; risky actions denied, reads allowed; repair restores', async () => {
  const t = tempDir();
  const home = tempDir('ct-home-');
  const app = tempDir('ct-app-');
  const fleet = join(t.dir, 'fleet');
  mkdirSync(fleet, { recursive: true });
  writeFileSync(`${app.dir}/main.js`, 'real');
  const pub = generateKeyPairSync('ed25519');
  const signed = signManifest(buildManifest(app.dir, ['main.js']), pub.privateKey);
  writeFileSync(`${fleet}/integrity.json`, JSON.stringify({ root: app.dir, signed, publisher_pem: pub.publicKey.export({ format: 'pem', type: 'spki' }) }));
  const engine = new Engine({ dataDir: t.dir, collectors: false, home: home.dir });
  try {
    engine.start();
    const act = { kind: 'command' as const, target: 'rm -rf build', agent_type: 'claude-code', session_id: 's1' };
    assert.notEqual((await engine.gate.decide(act)).reason.includes('integrity'), true);
    writeFileSync(`${app.dir}/main.js`, 'tampered');
    engine.selfIntegrity!.check(); // what the 10-minute timer does
    const denied = await engine.gate.decide(act);
    assert.equal(denied.decision, 'deny');
    assert.deepEqual(denied.rule_ids, ['integrity.failed']);
    assert.equal((await engine.gate.decide({ kind: 'file_read', target: '/work/repo/a.ts', agent_type: 'claude-code', session_id: 's1' })).decision, 'allow', 'read-only stays available');
    const entry = engine.audit.list({ limit: 50 } as never).entries.find((e) => e.action === 'integrity.failed');
    assert.equal((entry?.after as { severity?: string } | undefined)?.severity, 'CRITICAL');
    assert.ok(engine.store.queryDetections({}).some((d) => d.rule_id === 'integrity.failed' && d.severity === 'CRITICAL'));
    writeFileSync(`${app.dir}/main.js`, 'real');
    engine.selfIntegrity!.check();
    assert.notEqual((await engine.gate.decide(act)).rule_ids.includes('integrity.failed'), true);
  } finally { await engine.stop(); t.cleanup(); home.cleanup(); app.cleanup(); }
});

test('engine: a forged integrity manifest fails closed', async () => {
  const t = tempDir();
  const home = tempDir('ct-home-');
  const fleet = join(t.dir, 'fleet');
  mkdirSync(fleet, { recursive: true });
  const pub = generateKeyPairSync('ed25519'), evil = generateKeyPairSync('ed25519');
  writeFileSync(`${fleet}/integrity.json`, JSON.stringify({ root: t.dir, signed: signManifest({ version: 1, files: {}, created_at: 1 }, evil.privateKey), publisher_pem: pub.publicKey.export({ format: 'pem', type: 'spki' }) }));
  const engine = new Engine({ dataDir: t.dir, collectors: false, home: home.dir });
  try {
    engine.start();
    const r = await engine.gate.decide({ kind: 'command', target: 'ls', agent_type: 'claude-code', session_id: 's' });
    assert.equal(r.decision, 'deny');
  } finally { await engine.stop(); t.cleanup(); home.cleanup(); }
});

test('engine: no integrity file (personal mode) behaves as before', async () => {
  const t = tempDir();
  const home = tempDir('ct-home-');
  const engine = new Engine({ dataDir: t.dir, collectors: false, home: home.dir });
  try {
    engine.start();
    assert.equal(engine.selfIntegrity, null);
    assert.equal((await engine.gate.decide({ kind: 'command', target: 'ls', agent_type: 'claude-code', session_id: 's' })).decision, 'allow');
  } finally { await engine.stop(); t.cleanup(); home.cleanup(); }
});

test('watchdog: restarts a killed or crashed engine, records why, leaves a deliberate stop alone, gives up on a crash loop', async () => {
  const t = tempDir();
  try {
    // child exits at once with code 1 -> restarted until the loop limit
    const loop = new Watchdog({ command: process.execPath, args: ['-e', 'process.exit(1)'], dir: t.dir, backoff_ms: 20, max_restarts: 3 }).start();
    await wait(() => loop.gaveUp);
    loop.stop();
    const rs = readRestarts(t.dir);
    assert.equal(rs.entries.filter((e) => e.event === 'restart').length, 3);
    assert.equal(rs.entries.at(-1)!.event, 'gave_up');
    assert.equal(rs.entries[0]!.cause, 'crashed');
    // a long-running child is killed (as memory pressure would): restarted
    const d2 = tempDir();
    const w = new Watchdog({ command: process.execPath, args: ['-e', 'setInterval(()=>{},1000)'], dir: d2.dir, backoff_ms: 20 }).start();
    await new Promise((r) => setTimeout(r, 300));
    (w as unknown as { child: { kill(s: string): void } }).child.kill('SIGKILL');
    await wait(() => w.restarts === 1);
    // deliberate stop: no restart (wait for the respawned child first)
    await wait(() => (w as unknown as { child: unknown }).child != null);
    requestStop(d2.dir);
    (w as unknown as { child: { kill(s?: string): void } }).child.kill();
    // wait until the watchdog has handled the exit (a fixed sleep let w.stop() win under load and the record was never written)
    await wait(() => readFileSync(join(d2.dir, 'restarts.jsonl'), 'utf8').includes('"deliberate":true'));
    assert.equal(w.restarts, 1, 'a deliberate stop is not restarted');
    w.stop();
    d2.cleanup();
  } finally { t.cleanup(); }
});

test('watchdog: a hung engine (stale heartbeat) is killed and restarted', async () => {
  const t = tempDir();
  try {
    const w = new Watchdog({ command: process.execPath, args: ['-e', 'setInterval(()=>{},1000)'], dir: t.dir, backoff_ms: 20, heartbeat_stale_ms: 600 }).start();
    await wait(() => w.restarts >= 1, 10_000);
    w.stop();
    assert.ok(readRestarts(t.dir).entries.some((e) => e.event === 'hung'));
  } finally { t.cleanup(); }
});
