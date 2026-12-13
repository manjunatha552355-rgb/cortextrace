// WS-C: the entry points of governance key rotation (WSC-34): the headless CLI over the control socket, and the rules around it.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { execFile } from 'node:child_process';
import { mkdtempSync, rmSync, writeFileSync, mkdirSync, readFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { request } from 'node:http';
import { startRuntime } from '../src/runtime.ts';
import { socketPath } from '../src/core/engine.ts';
import { tempDir, withEngine } from './helpers.ts';

const CLI = join(import.meta.dirname, '..', 'src', 'cli.ts');
const run = (...args: string[]) => new Promise<{ code: number; out: string; err: string }>((resolve) => {
  execFile(process.execPath, [CLI, ...args], { encoding: 'utf8' }, (e, out, err) => resolve({ code: e ? ((e as { code?: number }).code ?? 1) : 0, out, err }));
});
const post = (sock: string, path: string, token: string | null, body: unknown) => new Promise<{ status: number; body: any }>((resolve, reject) => {
  const data = JSON.stringify(body);
  const req = request({ socketPath: sock, path, method: 'POST', headers: { 'content-type': 'application/json', ...(token ? { authorization: `Bearer ${token}` } : {}) } }, (res) => { let s = ''; res.on('data', (c) => (s += c)); res.on('end', () => resolve({ status: res.statusCode!, body: s ? JSON.parse(s) : null })); });
  req.on('error', reject); req.end(data);
});

test('CLI "governance rotate-key": reason required, needs a running headless engine, rotates and audits', async () => {
  const home = mkdtempSync(join(tmpdir(), 'ct-home-'));
  const head = tempDir('ct-head-');
  const desk = tempDir('ct-desk-');
  mkdirSync(head.dir, { recursive: true });
  writeFileSync(join(head.dir, 'config.json'), JSON.stringify({ api: { port: 20000 + Math.floor(Math.random() * 20000) }, monitoring: { otlp: { enabled: false } } }));
  const rt = await startRuntime({ dataDir: head.dir, collectors: false, home, headless: true });
  try {
    // no reason: refused before anything happens
    const noReason = await run('governance', 'rotate-key', '--data-dir', head.dir);
    assert.equal(noReason.code, 1);
    assert.match(noReason.err, /--reason is required/);
    // no headless engine for this data directory
    const none = await run('governance', 'rotate-key', '--reason', 'x', '--data-dir', desk.dir);
    assert.equal(none.code, 1);
    assert.match(none.err, /No headless engine is running/);

    const before = rt.engine.gov.keys.fingerprint();
    const ok = await run('governance', 'rotate-key', '--reason', 'laptop was reimaged', '--data-dir', head.dir);
    assert.equal(ok.code, 0, ok.err);
    const after = rt.engine.gov.keys.fingerprint();
    assert.notEqual(after, before);
    assert.ok(ok.out.includes(after), 'the new fingerprint is printed');
    const entry = rt.engine.audit.list({ action: 'governance_key.rotated' }).entries[0]!;
    assert.equal(entry.actor.via, 'cli');
    assert.equal(entry.reason, 'laptop was reimaged');
    assert.deepEqual(entry.after, { from: before, to: after });
    assert.ok(rt.engine.gov.keys.pendingRotation(), 'the proof waits for the fleet server');

    // the control token is required, an empty reason is refused by the engine too
    const sock = socketPath(head.dir);
    const token = readFileSync(join(head.dir, 'control.token'), 'utf8').trim();
    assert.equal((await post(sock, '/api/v2/control/governance/rotate-key', null, { reason: 'x' })).status, 401);
    assert.equal((await post(sock, '/api/v2/control/governance/rotate-key', token, { reason: '   ' })).status, 422);
    assert.equal(rt.engine.gov.keys.fingerprint(), after, 'a refused request changes nothing');
  } finally { await rt.stop(); head.cleanup(); desk.cleanup(); rmSync(home, { recursive: true, force: true }); }
});

test('rotateKey: owner or admin only, the audit entry carries both fingerprints', async () => {
  await withEngine(async (e) => {
    const who = (role: string) => ({ actor: { type: 'user' as const, id: 'os:alice', role, via: 'desktop' }, reason: 'rotation drill' });
    const before = e.gov.keys.fingerprint();
    for (const role of ['analyst', 'responder', 'auditor', 'executive', 'developer']) assert.throws(() => e.gov.rotateKey(who(role)), /owner or admin/, role);
    assert.equal(e.gov.keys.fingerprint(), before);
    const r = e.gov.rotateKey(who('admin'));
    assert.notEqual(r.fingerprint, before);
    assert.equal(e.audit.list({ action: 'governance_key.rotated' }).entries[0]!.reason, 'rotation drill');
  });
});

test('desktop Settings: the rotation action is wired through IPC with a typed phrase and a reason (WS-F confirmation rule)', () => {
  const page = readFileSync(join(import.meta.dirname, '..', 'src', 'renderer', 'pages', 'governance.tsx'), 'utf8');
  assert.match(page, /confirm\.ask\(\{[^}]*typedConfirmation: 'ROTATE KEY', reasonRequired: true, destructive: true/);
  assert.match(page, /invoke\('governance\.rotate_key', \{ reason \}\)/);
  assert.match(readFileSync(join(import.meta.dirname, '..', 'src', 'main', 'channels.ts'), 'utf8'), /'governance\.rotate_key'/);
  const main = readFileSync(join(import.meta.dirname, '..', 'src', 'main', 'main.ts'), 'utf8');
  assert.match(main, /'governance\.rotate_key': z\.object\(\{ reason: z\.string\(\)\.min\(1\)/, 'a reason is required by the IPC schema too');
  assert.match(main, /'governance\.rotate_key': \(\{ reason: r \}\) => e\(\)\.gov\.rotateKey\(asUser\(r\)\)/);
});
