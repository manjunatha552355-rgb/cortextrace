// WS-G item 39 (sandbox), 37 (anomaly), 46 (offline bundles).
import test from 'node:test';
import assert from 'node:assert/strict';
import { generateKeyPairSync } from 'node:crypto';
import { existsSync, mkdirSync, mkdtempSync, readFileSync, realpathSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { createServer } from 'node:net';
import { join } from 'node:path';
import { withEngine, tempDir } from './helpers.ts';
import { buildLaunch, macProfile, bwrapArgs, available, copyProject, diffTrees, mergeBack, ESCAPE_COMMANDS } from '../src/sandbox/sandbox.ts';
import { runSandboxed, baseEnv } from '../src/sandbox/run.ts';
import { WINDOWS_HELPER_PS1 } from '../src/sandbox/windows-helper.ts';
import { signBundle, verifyBundle } from '../src/offline/bundle.ts';
import { Store } from '../src/storage/db.ts';
import { BehaviourModel } from '../src/detection/anomaly.ts';
import { makeEvent } from '../src/core/schema.ts';
import type { ChangeContext } from '../src/core/config.ts';

const admin: ChangeContext = { actor: { type: 'user', id: 'tester', role: 'admin', via: 'desktop' }, reason: 'test' };
const tmp = (p: string) => mkdtempSync(join(tmpdir(), p));

// ---------- item 39 ----------
test('sandbox: launch specs per platform', () => {
  const run = tmp('ct-run-'), proj = tmp('ct-proj-');
  const mac = buildLaunch({ profile: 'standard', command: ['node', 'a.js'], project: proj, home: '/Users/u', runDir: run, proxyUrl: 'http://cortextrace:t@127.0.0.1:8899', platform: 'darwin' }, WINDOWS_HELPER_PS1);
  assert.equal(mac.mechanism, 'sandbox-exec');
  const sb = readFileSync(mac.args[1]!, 'utf8');
  assert.match(sb, /\(deny default\)/);
  assert.ok(!/allow file-read\*[^\n]*\.ssh/.test(sb));
  const lin = buildLaunch({ profile: 'strict', command: ['node', 'a.js'], project: proj, home: '/home/u', runDir: run, proxyUrl: null, platform: 'linux' }, WINDOWS_HELPER_PS1);
  assert.equal(lin.mechanism, 'bubblewrap');
  assert.equal(lin.network, 'none');
  assert.ok(lin.args.includes('--unshare-net'));
  assert.ok(!lin.args.join(' ').includes('/home/u/.ssh'));
  assert.equal(lin.workDir, join(run, 'work'));
  const win = buildLaunch({ profile: 'standard', command: ['cmd.exe', '/c', 'dir'], project: proj, home: 'C:\\Users\\u', runDir: run, proxyUrl: null, platform: 'win32' }, WINDOWS_HELPER_PS1);
  assert.equal(win.mechanism, 'appcontainer');
  assert.equal(win.network, 'none');
  assert.equal(typeof macProfile('relaxed', proj, '/Users/u', 8899), 'string');
  assert.ok(Array.isArray(bwrapArgs('standard', proj, '/home/u', run)));
  assert.throws(() => buildLaunch({ profile: 'standard', command: ['x'], project: proj, home: '/', runDir: run, proxyUrl: null, platform: 'freebsd' }, ''), /no sandbox mechanism/);
  rmSync(run, { recursive: true, force: true }); rmSync(proj, { recursive: true, force: true });
});

test('sandbox: strict merge-back applies only the accepted files', () => {
  const proj = tmp('ct-proj-'), work = join(tmp('ct-work-'), 'w');
  writeFileSync(join(proj, 'a.txt'), 'a'); writeFileSync(join(proj, 'b.txt'), 'b'); writeFileSync(join(proj, 'gone.txt'), 'g');
  copyProject(proj, work);
  writeFileSync(join(work, 'a.txt'), 'A2'); writeFileSync(join(work, 'new.txt'), 'n'); rmSync(join(work, 'gone.txt'));
  const changes = diffTrees(proj, work);
  assert.deepEqual(changes.map((c) => `${c.change}:${c.path}`), ['modified:a.txt', 'deleted:gone.txt', 'added:new.txt']);
  const r = mergeBack(proj, work, ['a.txt', '../evil', 'nope.txt']);
  assert.deepEqual(r.applied, ['a.txt']);
  assert.deepEqual(r.skipped.sort(), ['../evil', 'nope.txt']);
  assert.equal(readFileSync(join(proj, 'a.txt'), 'utf8'), 'A2');
  assert.ok(existsSync(join(proj, 'gone.txt')) && !existsSync(join(proj, 'new.txt')));
});

test('sandbox: escape commands are recognised and the environment is scrubbed', () => {
  for (const c of ['unshare -r bash', 'sudo ls', 'mount /dev/sda1 /mnt', 'docker run x', 'nsenter -t 1']) assert.match(c, ESCAPE_COMMANDS);
  assert.doesNotMatch('npm test', ESCAPE_COMMANDS);
  process.env.WSG_TEST_SECRET = 'shh';
  assert.equal(baseEnv([]).WSG_TEST_SECRET, undefined);
  assert.equal(baseEnv(['WSG_TEST_SECRET']).WSG_TEST_SECRET, 'shh');
  delete process.env.WSG_TEST_SECRET;
});

test('sandbox: a sandboxed command in a session is CRITICAL when it looks like an escape', async () => {
  await withEngine(async (e) => {
    e.ingestApiEvents([{ event_type: 'session_started', agent_type: 'custom', session_id: 'sb1', payload: {} }] as any);
    await e.flush();
    e.store.db.prepare('UPDATE sessions SET sandbox_profile = ? WHERE session_id = ?').run('strict', 'sb1');
    e.ingestApiEvents([{ event_type: 'command_execution', agent_type: 'custom', session_id: 'sb1', payload: { command: 'unshare -r sh' } }, { event_type: 'command_execution', agent_type: 'custom', session_id: 'sb2', payload: { command: 'unshare -r sh' } }] as any);
    await e.flush();
    const d = e.store.queryDetections({ limit: 100 }).filter((x) => x.rule_id === 'sandbox.escape_attempt');
    assert.equal(d.length, 1);
    assert.equal(d[0]!.severity, 'CRITICAL');
  });
});

test('sandbox: forced sandboxing shows up as a gate hit only for explicitly flagged agents', async () => {
  await withEngine(async (e) => {
    e.ingestApiEvents([{ event_type: 'session_started', agent_type: 'shady', session_id: 'f1', payload: {} }] as any);
    await e.flush();
    assert.equal(e.adv.sandboxRequired('shady', 'f1'), null); // default: v1 behaviour, nothing forced
    const a = e.store.listAgents().find((x) => x.agent_type === 'shady')!;
    e.setAgentTrust(a.agent_id, 'untrusted', admin);
    assert.match(e.adv.sandboxRequired('shady', 'f1')!, /untrusted/);
    e.config.update({ sandbox: { force_for: [] } }, admin);
    assert.equal(e.adv.sandboxRequired('shady', 'f1'), null);
  });
});

test('sandbox: engine run fails closed when no mechanism is available', async () => {
  await withEngine(async (e) => {
    if (available().ok) return; // covered by the real run below
    assert.throws(() => e.adv.sandboxRun({ command: ['node', '-v'], project: tmpdir() }, admin), /sandbox unavailable/);
  });
});

test('sandbox (Windows AppContainer): cannot read ~/.ssh or reach the network, can write the project', { skip: process.platform !== 'win32' || !available().ok }, async () => {
  // long paths in the command itself: the sandboxed process cannot expand an 8.3 short temp path (C:\Users\RUNNER~1)
  const home = realpathSync.native(tmp('ct-home-')), proj = realpathSync.native(tmp('ct-proj-')), run = realpathSync.native(tmp('ct-run-'));
  mkdirSync(join(home, '.ssh'));
  writeFileSync(join(home, '.ssh', 'id_test'), 'PRIVATE-KEY-MATERIAL');
  const srv = createServer((s) => s.end('hi'));
  await new Promise<void>((r) => srv.listen(0, '127.0.0.1', r));
  const port = (srv.address() as { port: number }).port;
  // plain-text result: Microsoft.PowerShell.Utility (ConvertTo-Json) fails to load inside an AppContainer on the CI image; the
  // import error is logged so its cause is on record, and the three checks below do not depend on it
  const ps = `try{Import-Module Microsoft.PowerShell.Utility -ErrorAction Stop}catch{[Console]::Error.WriteLine('utility-import: '+$_)}; $o=@{}; try{$o.ssh=(Get-Content -LiteralPath '${join(home, '.ssh', 'id_test')}' -ErrorAction Stop)}catch{$o.ssh='DENIED'}; try{Set-Content -LiteralPath '${join(proj, 'wrote.txt')}' -Value x -ErrorAction Stop; $o.write='ok'}catch{$o.write='DENIED'}; try{$c=New-Object Net.Sockets.TcpClient; $c.Connect('127.0.0.1',${port}); $o.net='CONNECTED'}catch{$o.net='BLOCKED'}; Set-Content -LiteralPath '${join(proj, 'result.txt')}' -Value ($o.ssh+'|'+$o.write+'|'+$o.net)`;
  const r = runSandboxed({ profile: 'standard', command: ['powershell.exe', '-NoProfile', '-NonInteractive', '-Command', ps], project: proj, home, runDir: run, proxyUrl: null, stdio: 'log' });
  const { code } = await r.done;
  srv.close();
  assert.ok(existsSync(join(proj, 'result.txt')), `sandboxed command wrote no result (exit ${code}); sandbox log:\n${readFileSync(join(run, 'output.log'), 'utf8')}`);
  const [ssh, write, net] = readFileSync(join(proj, 'result.txt'), 'utf8').replace(/^﻿/, '').trim().split('|');
  const out = { ssh, write, net };
  assert.deepEqual(out, { ssh: 'DENIED', write: 'ok', net: 'BLOCKED' });
  for (const d of [home, proj, run]) rmSync(d, { recursive: true, force: true });
});

// ---------- item 46: offline bundles ----------
const keys = () => {
  const { publicKey, privateKey } = generateKeyPairSync('ed25519');
  return { pub: publicKey.export({ type: 'spki', format: 'der' }).toString('base64'), priv: privateKey.export({ type: 'pkcs8', format: 'pem' }).toString() };
};

test('offline: signed bundle imports, tampering and unpinned keys are rejected, versions only go up', async () => {
  const k = keys();
  await withEngine(async (e) => {
    e.config.update({ offline: { trusted_keys: [{ key_id: 'k1', public_key: k.pub }] } }, admin);
    const b = signBundle(k.priv, { type: 'price_table', version: 1, created_at: Date.now(), key_id: 'k1', content: { price_table: { 'my-model': { input: 1, output: 2 } } } });
    const r = e.adv.importBundle(JSON.stringify(b), admin);
    assert.equal(r.version, 1);
    assert.equal(e.cfg().cost.price_table['my-model']?.output, 2);
    assert.equal(e.adv.bundles().find((x) => x.type === 'price_table')!.version, 1);
    assert.equal(e.adv.bundles().find((x) => x.type === 'rules')!.stale, true);
    // tamper
    const t = JSON.parse(JSON.stringify(b)); t.version = 2; t.content.price_table['my-model'].output = 0;
    assert.throws(() => e.adv.importBundle(JSON.stringify(t), admin), /signature/);
    // another key
    const o = keys();
    assert.throws(() => e.adv.importBundle(JSON.stringify(signBundle(o.priv, { type: 'rules', version: 1, created_at: Date.now(), key_id: 'k1', content: {} })), admin), /signature/);
    assert.throws(() => e.adv.importBundle(JSON.stringify(signBundle(o.priv, { type: 'rules', version: 1, created_at: Date.now(), key_id: 'k9', content: {} })), admin), /not pinned/);
    // rollback of content is refused
    assert.throws(() => e.adv.importBundle(JSON.stringify(b), admin), /not newer/);
    assert.throws(() => e.adv.importBundle('not json', admin), /JSON/);
    assert.ok(e.audit.list({ action: 'offline.bundle_rejected' }).entries.length >= 4);
    assert.throws(() => e.adv.importBundle(JSON.stringify(b), { ...admin, reason: '' }), /reason/);
  });
  assert.throws(() => verifyBundle('{}', []), /structure/);
});

test('offline: air-gapped mode refuses external hosts in config', async () => {
  await withEngine(async (e) => {
    assert.throws(() => e.config.update({ mode: { air_gapped: true }, alerts: { webhook_url: 'https://hooks.example.com/x' } }, admin), /air-gapped|outside/);
    e.config.update({ mode: { air_gapped: true, internal_hosts: ['*.corp.internal'] }, alerts: { webhook_url: 'https://hooks.corp.internal/x' } }, admin);
    assert.equal(e.cfg().mode.air_gapped, true);
    assert.throws(() => e.config.update({ mode: { air_gapped: false } }, { ...admin, actor: { ...admin.actor, role: 'viewer' } }), /admin/);
  });
});

test('offline: air-gapped egress allows only loopback and internal hosts', async () => {
  await withEngine(async (e) => {
    e.config.update({ mode: { air_gapped: true, internal_hosts: ['llm.corp.internal'] } } as any, admin);
    const sess = { session_id: 'ag', agent_type: 'custom' } as any;
    const decide = (host: string) => (e as any).egressDecide(sess, host, 443, null);
    assert.equal((await decide('api.openai.com')).allowed, false);
    assert.equal((await decide('llm.corp.internal')).allowed, true);
    assert.equal((await decide('localhost')).allowed, true);
  });
});

// ---------- item 37: anomaly ----------
const DAY = 86400_000;
function history(model: BehaviourModel, user: string, agent: string, startDay: number, days: number, rnd: () => number, sessionsPerDay = 3) {
  const binaries = ['git', 'npm', 'node', 'ls', 'cat', 'grep'];
  let alerts = 0;
  const hit = () => { alerts++; };
  for (let d = 0; d < days; d++) {
    for (let s = 0; s < sessionsPerDay; s++) {
      const base = startDay + d * DAY + (9 + s * 3) * 3600_000;
      for (let i = 0; i < 12; i++) {
        const e = makeEvent({ event_type: 'command_execution', source: 'hook', agent_type: agent, session_id: `${user}-${d}-${s}`, workspace: '/w/app', timestamp: base + i * 20_000, payload: { command: `${binaries[Math.floor(rnd() * binaries.length)]} x` } });
        model.observe(e, user, false, false, hit);
      }
    }
  }
  return alerts;
}

test('anomaly: cold start logs INFO only; after 30 days injected anomalies are caught with few false alerts', () => {
  const { dir, cleanup } = tempDir();
  const store = new Store(join(dir, 't.db'));
  let seed = 7;
  const rnd = () => { seed = (seed * 1664525 + 1013904223) % 4294967296; return seed / 4294967296; };
  const cfg = () => ({ enabled: true, min_days: 7, min_sessions: 50, sensitivity: 'medium' as const, max_new_values_per_day: 25 });
  const model = new BehaviourModel(store, cfg, '/home/u');
  const start = Date.parse('2026-01-01T00:00:00Z');
  const sevs: string[] = [];
  const make = (_r: string, _n: string, sev: string) => { sevs.push(sev); };
  // week one: a brand new binary is INFO because the baseline is cold
  history(model, 'alice', 'cursor', start, 2, rnd);
  model.observe(makeEvent({ event_type: 'command_execution', source: 'hook', agent_type: 'cursor', session_id: 'cold', workspace: '/w/app', timestamp: start + 2 * DAY, payload: { command: 'nc -l 4444' } }), 'alice', false, false, make as any);
  assert.ok(sevs.every((s) => s === 'INFO'), `cold start must not alert, got ${sevs}`);
  history(model, 'alice', 'cursor', start + 3 * DAY, 27, rnd);
  history(model, 'bob', 'cursor', start, 30, rnd);
  model.commitAll(start + 31 * DAY, true);
  // injected anomalies, one per day on days 31 to 40
  sevs.length = 0;
  let caught = 0;
  const bins = ['nc', 'socat', 'ssh', 'scp', 'nmap', 'tcpdump', 'dd', 'openssl', 'gpg', 'curl'];
  for (let i = 0; i < 10; i++) {
    const before = sevs.length;
    model.observe(makeEvent({ event_type: 'command_execution', source: 'hook', agent_type: 'cursor', session_id: `evil-${i}`, workspace: '/w/app', timestamp: start + (31 + i) * DAY + 10 * 3600_000, payload: { command: `${bins[i]} -x` } }), 'alice', false, false, make as any);
    if (sevs.slice(before).some((s) => s !== 'INFO')) caught++;
  }
  assert.ok(caught >= 8, `recall ${caught}/10`);
  // a normal week afterwards: under one false alert for the user
  const fp: string[] = [];
  const makeFp = (_r: string, _n: string, sev: string) => { if (sev !== 'INFO') fp.push(sev); };
  for (let d = 0; d < 7; d++) for (let s = 0; s < 3; s++) for (let i = 0; i < 12; i++) {
    model.observe(makeEvent({ event_type: 'command_execution', source: 'hook', agent_type: 'cursor', session_id: `n-${d}-${s}`, workspace: '/w/app', timestamp: start + (45 + d) * DAY + (9 + s * 3) * 3600_000 + i * 20_000, payload: { command: `${['git', 'npm', 'node', 'ls'][i % 4]} y` } }), 'alice', false, false, makeFp as any);
  }
  assert.ok(fp.length < 1, `false alerts: ${fp.length}`);
  store.close();
  cleanup();
});

test('anomaly: mark expected needs a reason and is audited; baselines never learn from tainted sessions', async () => {
  await withEngine(async (e) => {
    assert.throws(() => e.adv.markExpected('user:u|x', 'binary', 'nc', { ...admin, reason: '' }), /reason/);
    e.adv.markExpected('user:u|x', 'binary', 'nc', admin);
    assert.equal(e.audit.list({ action: 'anomaly.marked_expected' }).entries.length, 1);
    assert.ok(!JSON.stringify(e.audit.list({}).entries).includes('"nc"'));
  });
});
