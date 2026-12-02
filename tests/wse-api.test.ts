import { test, before, after } from 'node:test';
import assert from 'node:assert/strict';
import { request } from 'node:http';
import { mkdtempSync, rmSync, writeFileSync, mkdirSync, readFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { startRuntime, type Runtime } from '../src/runtime.ts';
import { socketPath } from '../src/core/engine.ts';
import { INTEGRATION_ROUTES } from '../src/api/integrations-routes.ts';
import { hmacHex } from '../src/integrations/net.ts';
import { tempDir } from './helpers.ts';
import { fakeVendor, creds } from './wse-helpers.ts';

type Res = { status: number; body: any };
function call(target: { port?: number; socket?: string }, path: string, opts: { method?: string; token?: string; body?: unknown } = {}) {
  return new Promise<Res>((resolve, reject) => {
    const data = opts.body === undefined ? undefined : JSON.stringify(opts.body);
    const req = request({ ...(target.socket ? { socketPath: target.socket } : { host: '127.0.0.1', port: target.port }), path, method: opts.method ?? 'GET',
      headers: { ...(opts.token ? { authorization: `Bearer ${opts.token}` } : {}), ...(data ? { 'content-type': 'application/json' } : {}) } }, (res) => {
      let s = ''; res.on('data', (c) => (s += c)); res.on('end', () => resolve({ status: res.statusCode!, body: s ? JSON.parse(s) : null }));
    });
    req.on('error', reject); if (data) req.write(data); req.end();
  });
}

const home = mkdtempSync(join(tmpdir(), 'ct-home-'));
const dir = tempDir('ct-wse-api-');
let rt: Runtime; let port: number;
before(async () => {
  port = 20000 + Math.floor(Math.random() * 20000);
  mkdirSync(dir.dir, { recursive: true });
  writeFileSync(join(dir.dir, 'config.json'), JSON.stringify({ api: { port }, monitoring: { otlp: { enabled: false } } }));
  rt = await startRuntime({ dataDir: dir.dir, collectors: false, home, headless: true, managedConfig: null });
});
after(async () => { await rt.stop(); dir.cleanup(); rmSync(home, { recursive: true, force: true }); });

test('WS-E read routes answer with the token, refuse without it, and never serve a control action over TCP', async () => {
  const tok = rt.engine.tokens.api;
  for (const r of INTEGRATION_ROUTES.filter((x) => x.router === 'read' && x.method === 'GET' && !/\(\[\^\/\]/.test(x.pattern.source) && !/deploy/.test(x.pattern.source))) {
    const path = r.doc.path;
    const ok = await call({ port }, `/api/v2${path}`, { token: tok });
    assert.equal(ok.status, 200, `${path}: ${JSON.stringify(ok.body)}`);
    assert.equal((await call({ port }, `/api/v2${path}`)).status, 401, `${path} needs the token`);
  }
  assert.equal((await call({ port }, '/api/v2/rules/cmd.destructive.rm_root/sigma', { token: tok })).body.yaml.includes('product: cortextrace'), true);
  assert.equal((await call({ port }, '/api/v2/rules/nope/sigma', { token: tok })).status, 404);
  assert.equal((await call({ port }, '/api/v2/deploy/packages?server_url=https://fleet.acme.test', { token: tok })).body.macos.mobileconfig.includes('io.cortextrace.agent'), true);
  assert.equal((await call({ port }, '/api/v2/deploy/packages?server_url=http://x', { token: tok })).status, 400);
  const control = await call({ port }, '/api/v2/control/rules/import-sigma', { method: 'POST', token: tok, body: { yaml: 'title: x' } });
  assert.equal(control.status, 403);
  const spec = (await call({ port }, '/api/v2/openapi.json')).body;
  for (const r of INTEGRATION_ROUTES) assert.ok(spec.paths[`/api/v2${r.doc.path}`]?.[r.method.toLowerCase()], `${r.doc.path} is documented`);
  const list = await call({ port }, '/api/v2/channels', { token: tok });
  assert.doesNotMatch(JSON.stringify(list.body), /xoxb|secret/i);
});

test('WS-E control routes work on the headless socket only: import a Sigma rule, verify a signed callback', async () => {
  const sock = socketPath(rt.engine.dataDir);
  const ctl = (path: string, body: unknown) => call({ socket: sock }, path, { method: 'POST', token: readFileSync(join(dir.dir, 'control.token'), 'utf8'), body });
  const imp = await ctl('/api/v2/control/rules/import-sigma', { yaml: 'title: Curl pipe\nlogsource:\n  category: process_creation\ndetection:\n  s:\n    CommandLine|contains: "| sh"\n  condition: s\nlevel: high\n', reason: 'test' });
  assert.equal(imp.status, 200, JSON.stringify(imp.body));
  assert.equal(imp.body.ok, true);
  assert.equal((await call({ port }, '/api/v2/rules', { token: rt.engine.tokens.api })).body.some((r: any) => r.source === 'sigma'), true);
  // a Slack button callback forwarded by the fleet server: bad signature is a 401 result, never an action
  const v = await fakeVendor(() => undefined);
  rt.engine.connectors.deps.fetch = v.fetch;
  rt.engine.connectors.deps.credentials = creds({ 'env:B': 'xoxb', 'env:S': 'signing' });
  const ch = rt.engine.connectors.store.save('channel', { name: 'S', config: { type: 'slack', team_id: 'T1', channel_id: 'C1', bot_token_ref: 'env:B', signing_secret_ref: 'env:S', interactive: true, rate_per_min: 30 } }, { actor: { type: 'system', id: 'x', role: null, via: 'engine' } });
  const raw = 'payload=' + encodeURIComponent(JSON.stringify({ type: 'block_actions', team: { id: 'T1' }, user: { id: 'U1' }, actions: [{ action_id: 'acknowledge', value: 'ack:nope' }] }));
  const ts = Math.floor(Date.now() / 1000);
  const bad = await ctl(`/api/v2/control/integrations/${ch.id}/callback`, { headers: { 'X-Slack-Request-Timestamp': String(ts), 'X-Slack-Signature': 'v0=00' }, body_b64: Buffer.from(raw).toString('base64') });
  assert.equal(bad.body.status, 401);
  const good = await ctl(`/api/v2/control/integrations/${ch.id}/callback`, { headers: { 'X-Slack-Request-Timestamp': String(ts), 'X-Slack-Signature': `v0=${hmacHex('signing', `v0:${ts}:${raw}`)}` }, body_b64: Buffer.from(raw).toString('base64') });
  assert.equal(good.body.status, 403); // verified, but nobody is a configured chat approver
  await v.close();
});

