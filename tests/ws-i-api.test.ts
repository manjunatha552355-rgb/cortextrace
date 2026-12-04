// WS-I items 29 and 36 over the local API: read views over HTTP, control actions only on the headless socket.
import { test, before, after } from 'node:test';
import assert from 'node:assert/strict';
import { request } from 'node:http';
import { mkdtempSync, rmSync, writeFileSync, mkdirSync, readFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { startRuntime, type Runtime } from '../src/runtime.ts';
import { socketPath } from '../src/core/engine.ts';
import { tempDir } from './helpers.ts';
import { generateSigningKey } from '../src/core/signed-docs.ts';
import { signPackFile } from '../src/marketplace/tool.ts';
import type { RulePack } from '../src/marketplace/pack.ts';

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
let sock: string;
let ctl: string;
const KEY = generateSigningKey();

const PACK: RulePack = {
  apiVersion: 'cortextrace.io/v2', kind: 'RulePack', pack_id: 'api-pack', version: '1.0.0', name: 'API pack', description: '', publisher: 'T', license: 'Apache-2.0', created_at: 1,
  items: [{
    id: 'det', type: 'detection_rule', name: 'Det', description: '', tests: { positive: [{ event_type: 'command_execution', payload: { command: 'nc -e sh' } }], negative: [{ event_type: 'command_execution', payload: { command: 'ls' } }] },
    content: 'title: nc exec\nlevel: high\nlogsource: { product: cortextrace, category: command_execution }\ndetection:\n  s:\n    payload.command|contains: "nc -e"\n  condition: s\n',
  }],
};

before(async () => {
  port = 20000 + Math.floor(Math.random() * 20000);
  mkdirSync(head.dir, { recursive: true });
  writeFileSync(join(head.dir, 'config.json'), JSON.stringify({ api: { port }, monitoring: { otlp: { enabled: false } }, marketplace: { trusted_keys: [{ ...KEY.publicKey, label: 'test' }] } }));
  rt = await startRuntime({ dataDir: head.dir, collectors: false, home, headless: true });
  sock = socketPath(head.dir);
  ctl = readFileSync(join(head.dir, 'control.token'), 'utf8').trim();
});
after(async () => { await rt.stop(); head.cleanup(); rmSync(home, { recursive: true, force: true }); });

test('read routes need the api token and return framework status, packs and the catalog', async () => {
  const tok = rt.engine.tokens.api;
  assert.equal((await call({ port }, '/api/v2/compliance/frameworks')).status, 401);
  const fw = await call({ port }, '/api/v2/compliance/frameworks', { token: tok });
  assert.equal(fw.status, 200);
  assert.deepEqual(fw.body.items.map((f: { framework: string }) => f.framework).sort(), ['dpdp', 'eu_ai_act', 'iso27001', 'nist_ai_rmf', 'soc2']);
  assert.match(fw.body.items[0].disclaimer, /not legal advice/);
  const st = await call({ port }, '/api/v2/compliance/iso27001/status', { token: tok });
  assert.equal(st.status, 200);
  assert.ok(st.body.controls.length > 5 && st.body.summary.controls === st.body.controls.length);
  assert.equal((await call({ port }, '/api/v2/compliance/nope/status', { token: tok })).status, 404);
  assert.equal((await call({ port }, '/api/v2/compliance/packs', { token: tok })).body.items.length, 0);
  assert.equal((await call({ port }, '/api/v2/compliance/packs/ep-00000000-0000-4000-8000-000000000000', { token: tok })).status, 404);
  const cat = await call({ port }, '/api/v2/marketplace/items', { token: tok });
  assert.equal(cat.status, 200);
  assert.equal(cat.body.trusted_keys[0].key_id, KEY.publicKey.key_id);
});

test('control actions are refused over TCP, work on the socket, and honour roles and reasons', async () => {
  const tok = rt.engine.tokens.api;
  const file = JSON.stringify(signPackFile(PACK, KEY.privatePem).file);
  const tcp = await call({ port }, '/api/v2/control/marketplace/items/api-pack/install', { method: 'POST', token: ctl, body: { pack_file: file } });
  assert.equal(tcp.status, 403);
  assert.equal(rt.engine.marketplace.items().length, 0);
  // tampered pack over the socket: refused, nothing loaded
  const t = JSON.parse(file); t.envelope.payload = Buffer.from(Buffer.from(t.envelope.payload, 'base64').toString().replace('nc -e', 'xx')).toString('base64');
  const bad = await call({ socket: sock }, '/api/v2/control/marketplace/items/api-pack/install', { method: 'POST', token: ctl, body: { pack_file: JSON.stringify(t) } });
  assert.equal(bad.status, 422);
  assert.equal(rt.engine.marketplace.items().length, 0);
  const ok = await call({ socket: sock }, '/api/v2/control/marketplace/items/api-pack/install', { method: 'POST', token: ctl, body: { pack_file: file } });
  assert.equal(ok.status, 200, JSON.stringify(ok.body));
  assert.equal(ok.body.items[0].mode, 'observe');
  const item = await call({ port }, '/api/v2/marketplace/items/mp.api-pack.det', { token: tok });
  assert.equal(item.status, 200);
  assert.equal(item.body.type, 'detection_rule');
  assert.equal((await call({ socket: sock }, '/api/v2/control/marketplace/items/mp.api-pack.det/promote', { method: 'POST', token: ctl, body: {} })).body.mode, 'alert');
  // removing an active rule needs a reason (cli actor is admin): 422 without, 200 with
  const noReason = await call({ socket: sock }, '/api/v2/control/marketplace/items/api-pack/uninstall', { method: 'POST', token: ctl, body: {} });
  assert.equal(noReason.status, 422);
  assert.match(noReason.body.error.message, /reason is required/);
  assert.equal((await call({ socket: sock }, '/api/v2/control/marketplace/items/api-pack/uninstall', { method: 'POST', token: ctl, body: { reason: 'cleanup' } })).status, 200);
});

test('pack generation over the control socket, then status, verification and download over read', async () => {
  const tok = rt.engine.tokens.api;
  const to = Date.now(), from = to - 86400_000;
  assert.equal((await call({ port }, '/api/v2/control/compliance/soc2/packs', { method: 'POST', token: ctl, body: { from, to } })).status, 403);
  const gen = await call({ socket: sock }, '/api/v2/control/compliance/soc2/packs', { method: 'POST', token: ctl, body: { from, to, mode: 'summary' } });
  assert.equal(gen.status, 200);
  await rt.engine.compliance.idle();
  const one = await call({ port }, `/api/v2/compliance/packs/${gen.body.pack_id}`, { token: tok });
  assert.equal(one.body.status, 'ready');
  assert.equal(one.body.verification.ok, true);
  const dl = await call({ port }, `/api/v2/compliance/packs/${gen.body.pack_id}/download`, { token: tok });
  assert.equal(dl.body.format, 'cortextrace-evidence-bundle/1');
  assert.ok(dl.body.files.some((f: { path: string }) => f.path === 'manifest.json'));
  // real names without a reason are refused with 422, not 500
  const id = await call({ socket: sock }, '/api/v2/control/compliance/soc2/packs', { method: 'POST', token: ctl, body: { from, to, identify_users: true } });
  assert.equal(id.status, 422);
  const bad = await call({ socket: sock }, '/api/v2/control/compliance/soc2/packs', { method: 'POST', token: ctl, body: { from: to, to: from } });
  assert.equal(bad.status, 422);
});

test('agents that report through the ingest API or an SDK are flagged for the SDK badge; native agents are not', async () => {
  const tok = rt.engine.tokens.ingest;
  const r = await call({ port }, '/api/v2/events', { method: 'POST', token: tok, body: [{ agent_type: 'my-sdk-agent', event_type: 'session_started', agent_version: '1.2.3' }] });
  assert.equal(r.status, 200);
  await rt.engine.flush();
  const a = rt.engine.store.listAgents().find((x) => x.agent_type === 'my-sdk-agent')!;
  assert.equal((a.meta as { sdk?: number }).sdk, 1);
  assert.equal(a.version, '1.2.3');
  assert.ok(!rt.engine.store.listAgents().some((x) => x.agent_type !== 'my-sdk-agent' && (x.meta as { sdk?: number }).sdk));
});
