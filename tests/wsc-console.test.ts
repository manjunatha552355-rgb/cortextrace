// WS-C: static serving of the web console under /console/, its CSP, and the auth guard that stays on every data route.
import test from 'node:test';
import assert from 'node:assert/strict';
import { mkdtempSync, mkdirSync, writeFileSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { CONSOLE_CSP } from '../server/console-static.ts';
import { fixture, type Fixture } from './wsc-fixture.ts';

const INDEX = '<!doctype html><html lang="en"><head><link rel="stylesheet" href="/console/assets/a-1.css"></head><body><div id="root"></div><script type="module" src="/console/assets/a-1.js"></script></body></html>';
async function setup(over: Record<string, unknown> = {}) {
  const dir = mkdtempSync(join(tmpdir(), 'ct-console-'));
  mkdirSync(join(dir, 'assets'));
  writeFileSync(join(dir, 'index.html'), INDEX);
  writeFileSync(join(dir, 'assets', 'a-1.js'), 'console.log(1)');
  writeFileSync(join(dir, 'assets', 'a-1.css'), 'body{margin:0}');
  writeFileSync(join(dir, 'secret.bin'), 'x');
  const fx = await fixture({ console: { dir }, ...over });
  return { fx, dir, done: async () => { await fx.close(); rmSync(dir, { recursive: true, force: true }); } };
}
const get = (fx: Fixture, path: string, method = 'GET') => fx.srv.app.handle({ method, url: path, headers: {}, body: Buffer.alloc(0), client_cert_fingerprint: null, client_cert_authorized: false, remote: '127.0.0.1' });

test('console: index, assets and SPA routes are served with the strict CSP and security headers', async () => {
  const { fx, done } = await setup();
  try {
    const idx = await get(fx, '/console/');
    assert.equal(idx.status, 200);
    assert.equal(idx.body, INDEX);
    assert.equal(idx.headers['content-type'], 'text/html; charset=utf-8');
    assert.equal(idx.headers['content-security-policy'], CONSOLE_CSP);
    assert.match(idx.headers['strict-transport-security']!, /max-age=\d+/);
    assert.equal(idx.headers['x-content-type-options'], 'nosniff');
    assert.equal(idx.headers['x-frame-options'], 'DENY');
    assert.equal(idx.headers['cache-control'], 'no-cache');
    assert.ok(idx.headers['x-request-id']);
    // strict CSP: no inline script or style, no eval, no wildcard, API calls to this origin only
    const csp = idx.headers['content-security-policy']!;
    assert.doesNotMatch(csp, /unsafe-inline|unsafe-eval|\*|http:/);
    assert.match(csp, /script-src 'self';/);
    assert.match(csp, /connect-src 'self';/);
    assert.match(csp, /frame-ancestors 'none'/);
    const js = await get(fx, '/console/assets/a-1.js');
    assert.equal(js.status, 200);
    assert.equal(js.headers['content-type'], 'text/javascript; charset=utf-8');
    assert.match(js.headers['cache-control']!, /immutable/);
    assert.equal((await get(fx, '/console/assets/a-1.css')).headers['content-type'], 'text/css; charset=utf-8');
    // client-side routes fall back to index.html
    const spa = await get(fx, '/console/devices/d_1');
    assert.equal(spa.status, 200);
    assert.equal(spa.body, INDEX);
    assert.equal((await get(fx, '/console')).headers.location, '/console/');
    const head = await get(fx, '/console/', 'HEAD');
    assert.equal(head.status, 200);
    assert.equal(head.body, '');
  } finally { await done(); }
});

test('console: traversal, unknown files, binary types and non-GET methods are refused', async () => {
  const { fx, done } = await setup();
  try {
    for (const p of ['/console/../server/app.ts', '/console/%2e%2e/package.json', '/console/assets/..%2f..%2fpackage.json', '/console/a%5cb.js', '/console/x%00.js']) {
      const r = await get(fx, p);
      assert.ok([400, 404].includes(r.status), `${p} -> ${r.status}`);
      assert.doesNotMatch(r.body, /"name"|import /);
    }
    assert.equal((await get(fx, '/console/assets/missing.js')).status, 404);
    assert.equal((await get(fx, '/console/secret.bin')).status, 404);
    const post = await get(fx, '/console/', 'POST');
    assert.equal(post.status, 405);
    assert.equal(post.headers.allow, 'GET, HEAD');
    // error pages carry the same headers
    assert.equal(post.headers['content-security-policy'], CONSOLE_CSP);
  } finally { await done(); }
});

test('console: not built answers 503 with instructions, disabled answers 404', async () => {
  const fx = await fixture({ console: { dir: join(tmpdir(), 'ct-no-such-console') } });
  try {
    const r = await get(fx, '/console/');
    assert.equal(r.status, 503);
    assert.match(r.body, /build:console/);
  } finally { await fx.close(); }
  const { fx: off, done } = await setup({ console: { enabled: false } });
  try { assert.equal((await get(off, '/console/')).status, 404); } finally { await done(); }
});

test('console: serving the page needs no sign-in, but every data route keeps its guard (no token, no data)', async () => {
  const { fx, done } = await setup();
  try {
    const a = await fx.user(fx.tenants.a, ['owner']);
    for (const p of ['/v2/me', '/v2/devices', '/v2/approvals', '/v2/audit', '/v2/tenants', '/v2/roles']) {
      assert.equal((await fx.api('GET', p)).status, 401, p);
      assert.equal((await fx.api('GET', p, { token: 'cts_nope' })).status, 401, p);
    }
    // the same path prefix trick does not reach the API through the static handler
    assert.equal((await get(fx, '/console/../v2/me')).status, 401); // URL normalisation lands on the guarded API route
    assert.equal((await fx.api('GET', '/v2/me', { token: a.token })).status, 200);
    // a console session is a bearer token (no cookie is ever set), so a cross-site page cannot ride it: state-changing calls need the Authorization header and an Idempotency-Key
    const r = await fx.api('POST', '/v2/enrolment-tokens', { token: a.token, body: { tags: [], mode: 'managed', max_uses: 1, expires_at: fx.clock.now + 3600_000 }, idem: false });
    assert.equal(r.status, 400, JSON.stringify(r.body));
    const idx = await get(fx, '/console/');
    assert.equal(idx.headers['set-cookie'], undefined);
    assert.equal((await fx.api('GET', '/v2/me', { headers: { cookie: `token=${a.token}` } })).status, 401);
  } finally { await done(); }
});
