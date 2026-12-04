// WS-G API surface: read routes, ingest route, control routes (socket only), no control over TCP.
import { test, before, after } from 'node:test';
import assert from 'node:assert/strict';
import { request } from 'node:http';
import { mkdtempSync, rmSync, writeFileSync, mkdirSync, readFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { startRuntime, type Runtime } from '../src/runtime.ts';
import { socketPath } from '../src/core/engine.ts';
import { tempDir } from './helpers.ts';

type Res = { status: number; body: any };
function call(target: { port?: number; socket?: string }, path: string, opts: { method?: string; token?: string; body?: unknown } = {}) {
  return new Promise<Res>((resolve, reject) => {
    const data = opts.body === undefined ? undefined : JSON.stringify(opts.body);
    const req = request({
      ...(target.socket ? { socketPath: target.socket } : { host: '127.0.0.1', port: target.port }), path, method: opts.method ?? 'GET',
      headers: { ...(opts.token ? { authorization: `Bearer ${opts.token}` } : {}), ...(data ? { 'content-type': 'application/json' } : {}) },
    }, (res) => { let s = ''; res.on('data', (c) => (s += c)); res.on('end', () => resolve({ status: res.statusCode!, body: s ? JSON.parse(s) : null })); });
    req.on('error', reject);
    if (data) req.write(data);
    req.end();
  });
}

const home = mkdtempSync(join(tmpdir(), 'ct-home-'));
const head = tempDir('ct-head-');
let rt: Runtime;
let port: number;

before(async () => {
  port = 20000 + Math.floor(Math.random() * 20000);
  mkdirSync(head.dir, { recursive: true });
  writeFileSync(join(head.dir, 'config.json'), JSON.stringify({ api: { port }, monitoring: { otlp: { enabled: false } }, canaries: { locations: [join(home, 'decoys')] } }));
  rt = await startRuntime({ dataDir: head.dir, collectors: false, home, headless: true });
});
after(async () => { await rt.stop(); head.cleanup(); rmSync(home, { recursive: true, force: true }); });

const ctl = () => ({ socket: socketPath(head.dir), token: readFileSync(join(head.dir, 'control.token'), 'utf8').trim() });

test('read routes answer with the API token', async () => {
  const token = rt.engine.tokens.api;
  for (const p of ['/api/v2/usage?group_by=model', '/api/v2/budgets', '/api/v2/canaries', '/api/v2/baselines', '/api/v2/sandbox/status', '/api/v2/offline/bundles']) {
    const r = await call({ port }, p, { token });
    assert.equal(r.status, 200, p);
  }
  assert.equal((await call({ port }, '/api/v2/usage?group_by=nope', { token })).status, 400);
  assert.equal((await call({ port }, '/api/v2/baselines?scope=user:x', { token })).status, 404);
  assert.equal((await call({ port }, '/api/v2/sessions/none/replay', { token })).status, 404);
  assert.equal((await call({ port }, '/api/v2/canaries')).status, 401);
});

test('rollback, canary deploy, budgets and bundle import are refused over TCP, even with the control token', async () => {
  const { token } = ctl();
  for (const [m, p] of [['POST', '/api/v2/control/sessions/x/rollback'], ['POST', '/api/v2/control/canaries/deploy'], ['POST', '/api/v2/control/budgets'], ['POST', '/api/v2/control/offline/import'], ['POST', '/api/v2/control/sandbox/merge']] as const) {
    assert.equal((await call({ port }, p, { method: m, token, body: { reason: 'x' } })).status, 403, p);
  }
});

test('control socket: deploy canaries, budgets, feedback; reasons are required', async () => {
  const c = ctl();
  const sock = { socket: c.socket };
  assert.equal((await call(sock, '/api/v2/control/canaries/deploy', { method: 'POST', token: c.token, body: {} })).status, 422);
  const dep = await call(sock, '/api/v2/control/canaries/deploy', { method: 'POST', token: c.token, body: { reason: 'test', kinds: ['honey_file', 'cloud_key'] } });
  assert.equal(dep.status, 200);
  assert.ok(dep.body.length >= 2 && dep.body.every((x: any) => x.match === undefined), 'match values are never returned');
  const list = await call({ port }, '/api/v2/canaries', { token: rt.engine.tokens.api });
  assert.equal(list.body.length, dep.body.length);
  const b = await call(sock, '/api/v2/control/budgets', { method: 'POST', token: c.token, body: { scope_type: 'agent', scope_id: 'claude-code', period: 'daily', limit_usd: 5, hard_stop: true } });
  assert.equal(b.status, 200);
  assert.equal((await call({ port }, '/api/v2/budgets', { token: rt.engine.tokens.api })).body[0].limit_usd, 5);
  const fb = await call(sock, '/api/v2/control/detections/feedback', { method: 'POST', token: c.token, body: { scope: 'user:a|x', feature: 'binary', value: 'nc', reason: 'expected for ops' } });
  assert.equal(fb.status, 200);
  const rb = await call(sock, '/api/v2/control/sessions/none/rollback', { method: 'POST', token: c.token, body: { reason: 'oops', dry_run: true } });
  assert.equal(rb.status, 404);
  const bad = await call(sock, '/api/v2/control/offline/import', { method: 'POST', token: c.token, body: { bundle: '{}', reason: 'x' } });
  assert.equal(bad.status, 422);
});

test('browser extension report: sensitive domain is blocked, others pass; the route is ingest-only', async () => {
  rt.engine.config.update({ browser: { sensitive_domains: ['bank.example'] } });
  const ing = rt.engine.tokens.ingest;
  const r = await call({ port }, '/api/v2/browser/actions', { method: 'POST', token: ing, body: { url_host: 'login.bank.example', action: 'submit_form', field_types: ['password'] } });
  assert.equal(r.status, 200);
  assert.equal(r.body.allow, false);
  const ok = await call({ port }, '/api/v2/browser/actions', { method: 'POST', token: ing, body: { url_host: 'docs.example.org', action: 'navigate' } });
  assert.equal(ok.body.allow, true);
  assert.equal((await call({ port }, '/api/v2/browser/actions', { method: 'POST', body: { url_host: 'a.b', action: 'navigate' } })).status, 401);
  assert.equal((await call({ port }, '/api/v2/browser/actions', { method: 'POST', token: ing, body: { url_host: 'a.b', action: 'navigate', extra: 1 } })).status, 422);
});
