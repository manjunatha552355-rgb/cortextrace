import { test, before, after } from 'node:test';
import assert from 'node:assert/strict';
import { request } from 'node:http';
import { gzipSync, deflateSync } from 'node:zlib';
import { mkdtempSync, rmSync, writeFileSync, mkdirSync, existsSync, readFileSync, statSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { startRuntime, type Runtime } from '../src/runtime.ts';
import { socketPath } from '../src/core/engine.ts';
import { tempDir } from './helpers.ts';

type Res = { status: number; body: any };
function call(target: { port?: number; socket?: string }, path: string, opts: { method?: string; token?: string; body?: unknown; headers?: Record<string, string> } = {}) {
  return new Promise<Res>((resolve, reject) => {
    const data = opts.body === undefined ? undefined : JSON.stringify(opts.body);
    const req = request({
      ...(target.socket ? { socketPath: target.socket } : { host: '127.0.0.1', port: target.port }), path, method: opts.method ?? 'GET',
      headers: { ...(opts.token ? { authorization: `Bearer ${opts.token}` } : {}), ...(data ? { 'content-type': 'application/json' } : {}), ...opts.headers },
    }, (res) => {
      let s = '';
      res.on('data', (c) => (s += c));
      res.on('end', () => resolve({ status: res.statusCode!, body: s ? JSON.parse(s) : null }));
    });
    req.on('error', reject);
    if (data) req.write(data);
    req.end();
  });
}

const home = mkdtempSync(join(tmpdir(), 'ct-home-'));
const desk = tempDir('ct-desk-');
const head = tempDir('ct-head-');
let desktop: Runtime;
let headless: Runtime;
let dPort: number;
let hPort: number;
const ALERT = '00000000-0000-4000-8000-0000000000aa';

async function boot(dir: string, port: number, isHeadless: boolean) {
  mkdirSync(dir, { recursive: true });
  writeFileSync(join(dir, 'config.json'), JSON.stringify({ api: { port }, monitoring: { otlp: { enabled: false } } }));
  return startRuntime({ dataDir: dir, collectors: false, home, headless: isHeadless });
}

/**
 * Test files run in parallel processes that also pick random ports. A port another file already holds leaves the API
 * unbound (startRuntime degrades instead of failing) and requests then reach the other process: retry on a new port.
 */
async function bootListening(dir: string, isHeadless: boolean, avoid: number[] = []): Promise<[Runtime, number]> {
  for (let attempt = 0; ; attempt++) {
    const port = 20000 + Math.floor(Math.random() * 20000);
    if (avoid.includes(port)) continue;
    const rt = await boot(dir, port, isHeadless);
    if (rt.engine.interfaces.tcp.listening || attempt >= 5) return [rt, port];
    await rt.stop();
  }
}

before(async () => {
  [desktop, dPort] = await bootListening(desk.dir, false);
  [headless, hPort] = await bootListening(head.dir, true, [dPort]);
  assert.ok(desktop.engine.interfaces.tcp.listening && headless.engine.interfaces.tcp.listening, 'both test APIs listen');
  headless.engine.store.insertAlert({ alert_id: ALERT, dedup_key: 'k', incident_id: 'inc-9', first_ts: 1, last_ts: 1, count: 1, rule_id: 'r', title: 't', severity: 'HIGH', agent_id: 'a', agent_type: 'claude-code', session_id: null, detection_id: 'd', status: 'open', acked_at: null });
});

after(async () => {
  await desktop.stop();
  await headless.stop();
  desk.cleanup();
  head.cleanup();
  rmSync(home, { recursive: true, force: true });
});

test('/api/v2 routes and /v1 aliases both work; v2 errors carry code, message and request_id', async () => {
  const tok = desktop.engine.tokens.api;
  assert.equal((await call({ port: dPort }, '/api/v2/health')).status, 200);
  assert.equal((await call({ port: dPort }, '/api/v2/agents', { token: tok })).status, 200);
  assert.equal((await call({ port: dPort }, '/v1/agents', { token: tok })).status, 200);
  const e2 = await call({ port: dPort }, '/api/v2/agents');
  assert.equal(e2.status, 401);
  assert.equal(e2.body.error.code, 'unauthorized');
  assert.match(e2.body.error.request_id, /^[0-9a-f-]{36}$/);
  assert.equal(typeof (await call({ port: dPort }, '/v1/agents')).body.error, 'string', 'v1 alias keeps the v1 error shape');
  const spec = (await call({ port: dPort }, '/api/v2/openapi.json')).body;
  assert.ok(spec.paths['/api/v2/events'].post && spec.paths['/v1/events'].get.deprecated);
});

test('tokens are fresh per launch; hooks read ingest.header, never a literal token', () => {
  assert.equal(desktop.engine.tokens.api.length, 64);
  assert.equal(desktop.engine.tokens.ingest.length, 64);
  assert.equal(readFileSync(join(desk.dir, 'ingest.header'), 'utf8'), `Authorization: Bearer ${desktop.engine.tokens.ingest}\n`);
  assert.notEqual(desktop.engine.tokens.ingest, headless.engine.tokens.ingest);
});

test('a test agent calling a control route over HTTP is refused, and the refusal is recorded', async () => {
  const tok = desktop.engine.tokens.api;
  const r = await call({ port: dPort }, `/api/v2/control/alerts/${ALERT}/acknowledge`, { method: 'POST', token: tok, body: {} });
  assert.equal(r.status, 403);
  assert.equal(r.body.error.code, 'control_not_available');
  const old = await call({ port: dPort }, `/v1/alerts/${ALERT}/acknowledge`, { method: 'POST', token: tok, body: {} });
  assert.equal(old.status, 410, 'v0.1 control route is gone from HTTP');
  // also refused over TCP on the headless engine, even with its control token
  const ht = readFileSync(join(head.dir, 'control.token'), 'utf8');
  assert.equal((await call({ port: hPort }, `/api/v2/control/alerts/${ALERT}/acknowledge`, { method: 'POST', token: ht, body: {} })).status, 403);
  const rejected = desktop.engine.securityStatus().rejected;
  assert.ok(rejected.some((x) => x.status === 403 && x.path.includes('/control/')));
  assert.ok(rejected.every((x) => !JSON.stringify(x).includes(tok)), 'tokens never recorded');
});

test('a browser page attempting to POST to the local API is refused', async () => {
  const r = await call({ port: dPort }, '/api/v2/events', { method: 'POST', token: desktop.engine.tokens.ingest, body: [{ event_type: 'tool_call', agent_type: 'x' }], headers: { origin: 'https://evil.example' } });
  assert.equal(r.status, 403);
  const rebind = await call({ port: dPort }, '/api/v2/agents', { token: desktop.engine.tokens.api, headers: { host: `attacker.example:${dPort}` } });
  assert.equal(rebind.status, 421);
});

test('v2 ingest accepts v1 and v2 shapes, but decision, tenant and attack are engine-assigned', async () => {
  const ing = desktop.engine.tokens.ingest;
  const r = await call({ port: dPort }, '/api/v2/events', {
    method: 'POST', token: ing,
    body: [
      { event_version: 2, event_type: 'command_execution', agent_type: 'sdk-agent', session_id: 'v2s', payload: { command: 'ls' }, decision: 'allow', tenant_id: 'other-tenant', attack: ['T1059'], classification: 'public' },
      { event_type: 'tool_call', agent_type: 'sdk-agent', session_id: 'v1s', payload: { tool_name: 'x' } },
    ],
  });
  assert.equal(r.status, 200);
  assert.equal(r.body.accepted, 2);
  await desktop.engine.flush();
  const [e] = desktop.engine.store.queryEvents({ session_id: 'v2s' });
  assert.equal(e!.event_version, 2);
  assert.equal(e!.decision, 'none');
  assert.equal(e!.tenant_id, null);
  assert.deepEqual(e!.attack, []);
  assert.equal(e!.classification, null);
  assert.equal((await call({ port: dPort }, '/api/v2/events', { method: 'POST', token: ing, body: { event_version: 3, event_type: 'tool_call', agent_type: 'x' } })).status, 422);
});

test('api.read_enabled=false turns the read router off; ingest keeps working', async () => {
  const e = desktop.engine;
  e.config.update({ api: { read_enabled: false } });
  try {
    const r = await call({ port: dPort }, '/api/v2/events', { token: e.tokens.api });
    assert.equal(r.status, 403);
    assert.equal(r.body.error.code, 'read_api_disabled');
    assert.equal((await call({ port: dPort }, '/api/v2/events', { method: 'POST', token: e.tokens.ingest, body: [{ event_type: 'tool_call', agent_type: 'x' }] })).status, 200);
  } finally {
    e.config.update({ api: { read_enabled: true } });
  }
});

test('user-only socket serves ingest and read with tokens; the desktop engine has no control path on it', async () => {
  const sock = socketPath(desk.dir);
  assert.equal((await call({ socket: sock }, '/api/v2/agents', { token: desktop.engine.tokens.api })).status, 200);
  assert.equal((await call({ socket: sock }, '/api/v2/agents')).status, 401, 'socket access still needs a token');
  const r = await call({ socket: sock }, `/api/v2/control/alerts/${ALERT}/acknowledge`, { method: 'POST', token: desktop.engine.tokens.api, body: {} });
  assert.equal(r.status, 403);
  assert.equal(existsSync(join(desk.dir, 'control.token')), false, 'desktop mode never writes a control token');
});

test('headless: "alerts ack" over the socket with the control token works and is audited', async () => {
  const sock = socketPath(head.dir);
  const ctl = readFileSync(join(head.dir, 'control.token'), 'utf8');
  assert.equal((await call({ socket: sock }, `/api/v2/control/alerts/${ALERT}/acknowledge`, { method: 'POST', token: headless.engine.tokens.api, body: {} })).status, 401, 'api token is not the control token');
  const r = await call({ socket: sock }, `/api/v2/control/alerts/${ALERT}/acknowledge`, { method: 'POST', token: ctl, body: { reason: 'triaged from CI box' } });
  assert.equal(r.status, 200, JSON.stringify(r.body));
  assert.equal(headless.engine.store.getAlert(ALERT)!.status, 'acknowledged');
  const entry = headless.engine.audit.list({ action: 'alert.acknowledged' }).entries[0]!;
  assert.equal(entry.actor.via, 'cli');
  assert.equal(entry.reason, 'triaged from CI box');
  assert.deepEqual(entry.links, { alert_id: ALERT, incident_id: 'inc-9' });
});

function raw(path: string, body: Buffer, headers: Record<string, string>) {
  return new Promise<number>((resolve) => {
    const req = request({ host: '127.0.0.1', port: dPort, path, method: 'POST', headers: { 'content-type': 'application/json', authorization: `Bearer ${desktop.engine.tokens.ingest}`, ...headers } }, (res) => { res.resume(); res.on('end', () => resolve(res.statusCode!)); });
    req.on('error', () => resolve(413)); // server may reset the socket once the wire cap is hit
    req.end(body);
  });
}

test('OTLP: gzip accepted; 8 MB wire cap and 32 MB decompressed cap (zip bomb) return 413; other routes refuse compression', async () => {
  const logs = Buffer.from(JSON.stringify({ resourceLogs: [] }));
  assert.equal(await raw('/otlp/v1/logs', gzipSync(logs), { 'content-encoding': 'gzip' }), 200);
  assert.equal(await raw('/otlp/v1/logs', deflateSync(logs), { 'content-encoding': 'deflate' }), 200);
  // 40 MB of whitespace compresses to ~40 KB: under the wire cap, over the decompressed cap.
  const bomb = gzipSync(Buffer.concat([Buffer.from('{"resourceLogs":[]'), Buffer.alloc(40 * 1024 * 1024, 0x20), Buffer.from('}')]));
  assert.ok(bomb.length < 1024 * 1024);
  assert.equal(await raw('/otlp/v1/logs', bomb, { 'content-encoding': 'gzip' }), 413);
  assert.equal(await raw('/otlp/v1/logs', Buffer.alloc(9 * 1024 * 1024, 0x20), {}), 413);
  assert.equal(await raw('/otlp/v1/logs', logs, { 'content-encoding': 'br' }), 415);
  assert.equal(await raw('/api/v2/events', gzipSync(Buffer.from('[]')), { 'content-encoding': 'gzip' }), 415);
});

test('control token: new each run, user-only, deleted on exit', async () => {
  const t = tempDir('ct-ctl-');
  try {
    const p = hPort + 20;
    const tokens: string[] = [];
    for (let run = 0; run < 2; run++) {
      const rt = await boot(t.dir, p, true);
      const file = join(t.dir, 'control.token');
      tokens.push(readFileSync(file, 'utf8'));
      if (process.platform !== 'win32') assert.equal(statSync(file).mode & 0o777, 0o600);
      assert.equal(tokens.at(-1)!.length, 64);
      await rt.stop();
      assert.equal(existsSync(file), false, 'removed on stop');
    }
    assert.notEqual(tokens[0], tokens[1]);
  } finally { t.cleanup(); }
});

test('a second engine on a data directory that is already served refuses to start', async () => {
  await assert.rejects(() => startRuntime({ dataDir: desk.dir, collectors: false, home, headless: true }), /already running/);
});

test('WS-H: sensor status is read-only over HTTP, off by default, and no device action is reachable over HTTP', async () => {
  const tok = desktop.engine.tokens.api;
  const st = await call({ port: dPort }, '/api/v2/sensor/status', { token: tok });
  assert.equal(st.status, 200);
  assert.equal(st.body.enabled, false);
  assert.equal(st.body.state, 'off');
  assert.deepEqual((await call({ port: dPort }, '/api/v2/sensor/commands', { token: tok })).body, []);
  for (const path of ['/api/v2/sensor/status', '/api/v2/devices/x/actions', '/api/v2/sensor/isolate']) {
    const r = await call({ port: dPort }, path, { method: 'POST', token: tok, body: { type: 'isolate' } });
    assert.ok([403, 404, 405].includes(r.status), `${path} -> ${r.status}`);
  }
  const spec = (await call({ port: dPort }, '/api/v2/openapi.json')).body;
  assert.ok(spec.paths['/api/v2/sensor/status'].get);
});

test('WS-D: governance read routes work with the API token; consent cannot be withdrawn or given over HTTP', async () => {
  const e = desktop.engine;
  const tok = e.tokens.api;
  for (const p of ['/api/v2/consent/notice', '/api/v2/consent/history', '/api/v2/consents', '/api/v2/escalations', '/api/v2/backups', '/api/v2/legal-holds', '/api/v2/audit?category=consent']) {
    const r = await call({ port: dPort }, p, { token: tok });
    assert.equal(r.status, 200, p);
    assert.equal((await call({ port: dPort }, p)).status, 401, `${p} needs a token`);
  }
  assert.ok(Array.isArray((await call({ port: dPort }, '/api/v2/backups', { token: tok })).body.retention));
  // withdrawal and acknowledgement are not HTTP actions: no route on the TCP listener, refused on the socket
  for (const p of ['/api/v2/consent/withdraw', '/api/v2/consent']) assert.ok([403, 404].includes((await call({ port: dPort }, p, { method: 'POST', token: tok, body: {} })).status), p);
  assert.ok([403, 404].includes((await call({ port: dPort }, '/api/v2/escalations/x/acknowledge', { method: 'POST', token: tok, body: {} })).status));
});
