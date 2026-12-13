// WS-C: what a device and a CI runner exchange with a real fleet server: held actions and console decisions (item 3),
// the device's own audit chain (items 28, 81) and the CI workload credential (item 22).
import test from 'node:test';
import assert from 'node:assert/strict';
import { createHmac, createSign, generateKeyPairSync } from 'node:crypto';
import { fixture, type Fixture } from './wsc-fixture.ts';
import { FleetClient } from '../src/fleet/client.ts';
import { startFleetLink } from '../src/fleet/link.ts';
import { signEnvelopeWith } from '../src/fleet/envelope.ts';
import { keyMap, verifyVerdict } from '../src/fleet/agent.ts';
import { runCi } from '../src/integrations/ci.ts';
import { b64url, type Fetch } from '../src/integrations/net.ts';
import type { Engine } from '../src/core/engine.ts';
import type { Approval } from '../src/gate/approvals.ts';
import { tempDir, withEngine } from './helpers.ts';

const DEV = { hostname: 'laptop', os: 'linux' as const, os_version: '6', arch: 'x64', hardware_serial_sha256: null, engine_version: '2.0.0', sensor_version: null };
const local = { actor: { type: 'user' as const, id: 'os:alice', role: 'admin', via: 'desktop' }, reason: 'setup' };

async function linked(fn: (o: { fx: Fixture; engine: Engine; link: NonNullable<ReturnType<typeof startFleetLink>>; client: FleetClient; owner: string; server: Awaited<ReturnType<Fixture['srv']['listen']>>['server'] }) => Promise<void>) {
  const fx = await fixture({ listen: { host: '127.0.0.1', port: 0 }, hostnames: ['localhost', '127.0.0.1'] });
  const l = await fx.srv.listen();
  const t = tempDir();
  try {
    const owner = (await fx.user(fx.tenants.a, ['owner', 'auditor'], 'u_owner')).token;
    const tok = await fx.api('POST', '/v2/enrolment-tokens', { token: owner, body: { tags: [], mode: 'managed', max_uses: 5, expires_at: fx.clock.now + 3600_000 } });
    const client = await FleetClient.enrol(t.dir, { server_url: `https://127.0.0.1:${l.port}`, token: tok.body.token, ca_pem: fx.srv.pki.root.pem, device: DEV });
    await withEngine(async (engine) => {
      engine.config.update({ gate: { mode: 'ask_on_risky' }, approvals: { self_approval: 'low_only' } }, local);
      const link = startFleetLink(engine, { dir: t.dir, version: '2.0.0', poll_ms: 3_600_000, approval_poll_ms: 100 })!;
      engine.fleetLink = link;
      try { await fn({ fx, engine, link, client, owner, server: l.server }); } finally { link.stop(); }
    });
  } finally { t.cleanup(); await l.close(); await fx.close(); }
}
const until = async <T>(what: string, f: () => Promise<T | undefined | false | null> | T | undefined | false | null): Promise<T> => {
  for (let i = 0; i < 400; i++) { const r = await f(); if (r) return r; await new Promise((x) => setTimeout(x, 25)); }
  throw new Error(`timed out waiting for ${what}`);
};
const push = (engine: Engine, n: number, session = 's1') => engine.decideAction({ kind: 'command', target: `git push --force origin b${n}`, agent_type: 'claude-code', session_id: session });

test('item 17: a device contacts the server as soon as the link starts, not after the first poll interval', async () => {
  await linked(async ({ link }) => { await until('the first contact (the interval is one hour here)', () => link.agent.online); });
});

test('item 3: an action held on a device without a desktop app reaches the console, and the approver decides what the agent does', async () => {
  await linked(async ({ fx, engine, link, owner }) => {
    // not connected yet and nobody at the device: the gate does not wait for an approver who cannot come
    engine.fleetLink = null;
    assert.equal((await push(engine, 0)).decided_by, 'no_approver');
    engine.fleetLink = link;
    await link.agent.tick();
    assert.equal(link.agent.lastError, null);

    const pending = (id: string) => until('the console inbox', async () => (await fx.api('GET', '/v2/approvals?status=pending', { token: owner })).body.items.find((a: any) => a.approval_id === id));
    const hold = async (n: number) => {
      const held = new Promise<Approval>((r) => engine.once('gate.held', r));
      const answer = push(engine, n);
      const a = await held;
      return { a, answer, inbox: await pending(a.approval_id) as any };
    };

    // approve: the agent continues
    const one = await hold(1);
    assert.equal(one.inbox.severity, one.a.severity);
    assert.match(one.inbox.action.target, /git push --force origin b1/);
    assert.ok(one.inbox.rule_ids.length, 'the approver sees which rule held it');
    await assert.rejects(engine.gate.respond(one.a.approval_id, 'allow_once', { ...local, channel: 'desktop' }), /self-approval/, 'the person at the device still cannot approve it');
    assert.equal((await fx.api('POST', `/v2/approvals/${one.a.approval_id}/approve`, { token: owner, body: { reason: 'reviewed the branch' } })).status, 200);
    const allowed = await one.answer;
    assert.deepEqual([allowed.decision, allowed.decided_by], ['allow', 'user']);
    assert.match(allowed.reason, /fleet:u_owner/);
    const stored = engine.gate.approvals.get(one.a.approval_id)!;
    assert.deepEqual([stored.status, stored.approver, stored.channel, stored.reason], ['approved', 'fleet:u_owner', 'console', 'reviewed the branch']);

    // deny
    const two = await hold(2);
    await fx.api('POST', `/v2/approvals/${two.a.approval_id}/deny`, { token: owner, body: { reason: 'wrong branch' } });
    assert.equal((await two.answer).decision, 'deny');

    // a question travels to the device and the answer back
    const three = await hold(3);
    await fx.api('POST', `/v2/approvals/${three.a.approval_id}/ask-info`, { token: owner, body: { question: 'who asked for this?' } });
    const asked = await until('the question', () => { const a = engine.gate.approvals.get(three.a.approval_id)!; return a.asked_info.length === 1 && a; });
    assert.deepEqual([asked.asked_info[0]!.question, asked.asked_info[0]!.asked_by], ['who asked for this?', 'fleet:u_owner']);
    engine.answerApprovalInfo(three.a.approval_id, 'the release manager');
    const answered = await until('the answer', async () => { const r = (await fx.api('GET', `/v2/approvals/${three.a.approval_id}`, { token: owner })).body; return r.asked_info[0].answer && r; }) as any;
    assert.equal(answered.asked_info[0].answer, 'the release manager');
    assert.ok(answered.expires_at < asked.expires_at, 'the answer ends the pause');
    // decided on the device: the console learns who and what
    await engine.gate.respond(three.a.approval_id, 'deny', { ...local, reason: 'changed my mind', channel: 'desktop' });
    await three.answer;
    const synced = await until('the device decision', async () => { const r = (await fx.api('GET', `/v2/approvals/${three.a.approval_id}`, { token: owner })).body; return r.status !== 'pending' && r; }) as any;
    assert.deepEqual([synced.status, synced.approver, synced.channel, synced.reason], ['denied', 'os:alice', 'desktop', 'changed my mind']);

    // the agent went away: abandoned everywhere
    const four = await hold(4);
    engine.gate.sessionEnded('s1');
    assert.equal((await four.answer).decided_by, 'abandoned');
    await until('the abandoned card', async () => (await fx.api('GET', `/v2/approvals/${four.a.approval_id}`, { token: owner })).body.status === 'abandoned');
    const acts = (await fx.api('GET', '/v2/audit?limit=200', { token: owner })).body.items.map((x: any) => x.action);
    for (const a of ['approval.approved', 'approval.denied', 'approval.info_requested', 'approval.abandoned']) assert.ok(acts.includes(a), a);
  });
});

test('item 3: only a verdict signed by the tenant, for this device and still valid, is accepted; another device cannot touch an approval', async () => {
  await linked(async ({ fx, engine, link, client }) => {
    const { device_id, tenant_id, server_keys } = client.state;
    const key = await fx.db.tx(tenant_id, (q) => fx.srv.tenancy.signingKey(q, tenant_id));
    const now = Date.now();
    const v = { approval_id: 'a1', device_id, tenant_id, verdict: 'allow_once', approver: 'u_x', reason: null, decided_at: now, expires_at: now + 60_000, nonce: 'n'.repeat(32) };
    const keys = keyMap(server_keys), me = { device_id, tenant_id, now };
    const good = await signEnvelopeWith('approval_verdict', v, key);
    assert.equal(verifyVerdict(good, keys, me)?.approval_id, 'a1');
    assert.equal(verifyVerdict({ ...good, payload: Buffer.from(JSON.stringify({ ...v, approver: 'u_y' })).toString('base64') }, keys, me), null, 'altered');
    assert.equal(verifyVerdict(good, keys, { ...me, now: now + 61_000 }), null, 'expired');
    assert.equal(verifyVerdict(good, keys, { ...me, device_id: 'd_other' }), null, 'another device');
    assert.equal(verifyVerdict(await signEnvelopeWith('command', v, key), keys, me), null, 'another payload type');

    await link.agent.tick();
    const held = new Promise<Approval>((r) => engine.once('gate.held', r));
    const answer = push(engine, 9);
    const a = await held;
    await until('forwarding', () => fx.db.tx(tenant_id, (q) => q('SELECT 1 FROM approvals WHERE approval_id = $1', [a.approval_id])).then((r) => r.length === 1));
    const other = await fx.device(fx.tenants.a);
    const body = { status: 'approved', approver: 'me', channel: 'desktop', reason: null, answers: [] };
    assert.equal((await fx.api('POST', `/v2/devices/self/approvals/${a.approval_id}/state`, { device: other, body })).status, 404);
    await engine.gate.respond(a.approval_id, 'deny', { ...local, reason: 'no', channel: 'desktop' });
    await answer;
  });
});

test('items 3, 26 and 38: a Slack button pressed by an approver reaches the device through the fleet server and decides the action; unsigned, misaddressed and oversized callbacks do not', async () => {
  await linked(async ({ fx, engine, link }) => {
    const posted: any[] = [];
    engine.connectors.deps.fetch = (async (_u: string, i: RequestInit) => { posted.push(JSON.parse(String(i.body))); return Response.json({ ok: true, ts: '1', channel: 'C1', team_id: 'T1' }); }) as never;
    engine.connectors.deps.credentials = (async () => 'slack-signing') as never;
    engine.config.update({ notify: { chat_approvers: ['U-APPROVER'] }, approvals: { self_approval: 'all' } }, local);
    const ch = engine.connectors.store.save('channel', { name: 'Slack', config: { type: 'slack', team_id: 'T1', channel_id: 'C1', bot_token_ref: 'env:A', signing_secret_ref: 'env:B', interactive: true, rate_per_min: 30 } }, local);
    await link.agent.tick();
    const url = link.callbackUrl('slack', ch.id)!;
    assert.match(url, /^https:\/\/fleet\.test\/v2\/integrations\/slack\/callback\?/);
    const held = new Promise<Approval>((r) => engine.once('gate.held', r));
    const answer = push(engine, 7);
    const a = await held;
    const card = await until('the card', () => posted.find((p) => JSON.stringify(p).includes('"approve"')));
    const button = (id: string) => card.blocks.find((b: any) => b.type === 'actions').elements.find((x: any) => x.action_id === id).value as string;
    const press = (secret: string, to = url) => {
      const raw = `payload=${encodeURIComponent(JSON.stringify({ type: 'block_actions', team: { id: 'T1' }, user: { id: 'U-APPROVER' }, actions: [{ action_id: 'approve', value: button('approve') }] }))}`;
      const ts = String(Math.floor(Date.now() / 1000));
      return fx.api('POST', to.slice('https://fleet.test'.length), { idem: false, body: Buffer.from(raw), headers: { 'content-type': 'application/x-www-form-urlencoded', 'x-slack-request-timestamp': ts, 'x-slack-signature': `v0=${createHmac('sha256', secret).update(`v0:${ts}:${raw}`).digest('hex')}`, cookie: 'not-kept=1' } });
    };
    assert.equal((await press('slack-signing', url.replace(/key=\w{6}/, 'key=000000'))).status, 404, 'wrong key');
    assert.equal((await press('slack-signing', url.replace(/device=[^&]+/, 'device=d_other'))).status, 404, 'another device');
    assert.equal((await press('slack-signing', url.replace('/slack/', '/pager/'))).status, 404, 'unknown provider');
    assert.equal((await fx.api('POST', url.slice('https://fleet.test'.length), { idem: false, body: Buffer.alloc(300 * 1024) })).status, 413);
    assert.equal((await press('wrong-secret')).status, 200, 'only the device can tell');
    await until('the refusal', () => engine.audit.list({ limit: 50 }).entries.some((e) => e.action === 'channel.callback_rejected'));
    assert.equal(engine.gate.approvals.get(a.approval_id)!.status, 'pending');
    const other = await fx.device(fx.tenants.a);
    assert.deepEqual((await fx.api('GET', '/v2/devices/self/callbacks', { device: other })).body.items, []);
    const kept = await fx.db.tx(fx.tenants.a, (q) => q<{ envelope: any }>(`SELECT envelope FROM device_messages WHERE kind = 'callback'`));
    assert.deepEqual(Object.keys(kept[0]!.envelope.headers).sort(), ['content-type', 'x-slack-request-timestamp', 'x-slack-signature']);
    if (engine.gate.approvals.get(a.approval_id)!.severity !== 'CRITICAL') {
      assert.equal((await press('slack-signing')).status, 200);
      const r = await answer;
      assert.deepEqual([r.decision, engine.gate.approvals.get(a.approval_id)!.approver], ['allow', 'slack:U-APPROVER']);
    } else assert.fail('the sample action must be one chat may approve');
  });
});

test('item 17: a kept-alive connection the server closes while it is being used again is retried on a new one', async () => {
  await linked(async ({ client, server }) => {
    assert.equal((await client.call('GET', '/v2/devices/self/commands')).status, 200);
    let cut = 0;
    server.prependOnceListener('request', (req) => { cut++; (req.socket as unknown as { _parent?: { resetAndDestroy?(): void } })._parent?.resetAndDestroy?.(); req.socket.destroy(); });
    assert.equal((await client.call('GET', '/v2/devices/self/commands')).status, 200);
    assert.equal(cut, 1);
  });
});

test('items 28 and 81: the device ships its signed audit chain; altered history, gaps and forged signatures are refused and raised; people list and verify it', async () => {
  await linked(async ({ fx, engine, link, client, owner }) => {
    await link.agent.tick();
    assert.equal(link.agent.lastError, null);
    const id = client.state.device_id;
    const head = () => engine.audit.list({ limit: 1 }).entries[0]!;
    const list = async () => (await fx.api('GET', `/v2/audit?device=${id}&limit=500`, { token: owner })).body.items as any[];
    const first = await list();
    assert.ok(first.length > 0);
    assert.ok(first.some((e) => e.action === 'config.updated' || /config|settings/.test(e.action)), JSON.stringify(first.map((e) => e.action)));
    // more entries: only the new ones follow
    for (let i = 0; i < 5; i++) engine.appendAudit({ actor: local.actor, action: 'test.entry', category: 'system', target: `t${i}` });
    await link.agent.tick();
    const all = await list();
    assert.equal(all.filter((e) => e.action === 'test.entry').length, 5);
    assert.equal(all[0].hash ?? head().hash, head().hash);
    const ok = await fx.api('POST', '/v2/audit/verify', { token: owner, body: { device_id: id } });
    assert.deepEqual([ok.status, ok.body.ok, ok.body.checked], [200, true, all.length]);
    // another tenant sees nothing, a device that shipped nothing is a 404
    const b = await fx.user(fx.tenants.b, ['owner', 'auditor']);
    assert.equal((await fx.api('POST', '/v2/audit/verify', { token: b.token, body: { device_id: id } })).status, 404);

    const ship = (entries: any[], signature?: string) => client.call('POST', '/v2/devices/self/audit', { prev_hash: entries[0].prev_hash, entries, head_signature: signature ?? engine.gov.keys.sign(`${entries.at(-1).seq}:${entries.at(-1).hash}`) });
    const mine = engine.audit.since(0, 1000);
    assert.equal((await ship(mine.slice(0, 3))).status, 200, 'a segment the server already has is acknowledged again');
    assert.equal((await ship(mine.slice(0, 3), engine.gov.keys.sign('something else'))).status, 403);
    assert.equal((await ship([{ ...mine[0]!, action: 'nothing.happened' }])).status, 409, 'altered entry');
    const { entryHash } = await import('../src/storage/audit.ts');
    const { hash: _h, ...last } = mine.at(-1)!;
    const rewritten = { ...last, action: 'nothing.happened' };
    assert.equal((await ship([{ ...rewritten, hash: entryHash(rewritten) }])).status, 409, 'rewritten history with a valid hash and signature');
    const far = { ...last, seq: last.seq + 5 };
    assert.equal((await ship([{ ...far, hash: entryHash(far) }])).status, 409, 'gap');
    const why = (await fx.api('GET', '/v2/audit?action=device.audit_rejected', { token: owner })).body.items.map((x: any) => x.after.reason).sort();
    assert.deepEqual(why, ['gap', 'history_changed', 'segment_invalid', 'signature_invalid']);
    assert.equal((await list()).length, all.length, 'nothing of it was stored');

    // the device lost its cursor (restored from a backup): it compares from the start and carries on
    engine.appendAudit({ actor: local.actor, action: 'test.after', category: 'system', target: 't' });
    const c = (link.agent as unknown as { c: FleetClient }).c;
    c.state.audit_seq = last.seq + 100;
    await link.agent.tick();
    c.state.audit_seq = 0;
    await link.agent.tick();
    assert.equal(link.agent.lastError, null);
    assert.equal((await list()).filter((e) => e.action === 'test.after').length, 1);
  });
});

test('item 22: a CI job exchanges its OIDC token and uploads its events; wrong audience, expired token and unlisted repository are refused', async () => {
  const { privateKey, publicKey } = generateKeyPairSync('rsa', { modulusLength: 2048 });
  const ISS = 'https://token.actions.githubusercontent.com', FLEET = 'https://fleet.test';
  const fx = await fixture({ ci: { repos: [{ provider: 'github', match: 'acme/*', tenant_id: 't_a' }, { provider: 'github', match: 'ghost/*', tenant_id: 't_none' }] } });
  const jwt = (c: Record<string, unknown> = {}) => {
    const now = Math.floor(fx.clock.now / 1000);
    const head = `${b64url(JSON.stringify({ alg: 'RS256', kid: 'k1' }))}.${b64url(JSON.stringify({ iss: ISS, aud: FLEET, sub: 'repo:acme/payments:ref:refs/heads/main', repository: 'acme/payments', run_id: '99', iat: now, nbf: now, exp: now + 300, ...c }))}`;
    return `${head}.${createSign('RSA-SHA256').update(head).sign(privateKey).toString('base64url')}`;
  };
  const net = globalThis.fetch;
  globalThis.fetch = (async (u: string | URL) => {
    const s = String(u);
    if (s === `${ISS}/.well-known/openid-configuration`) return Response.json({ issuer: ISS, jwks_uri: `${ISS}/jwks`, authorization_endpoint: `${ISS}/a`, token_endpoint: `${ISS}/t` });
    if (s === `${ISS}/jwks`) return Response.json({ keys: [{ ...publicKey.export({ format: 'jwk' }), kid: 'k1', alg: 'RS256', use: 'sig' }] });
    throw new Error(`unexpected request to ${s}`);
  }) as typeof fetch;
  try {
    const ex = (id_token: string, audience = FLEET) => fx.api('POST', '/v2/ci/token-exchange', { body: { provider: 'github', id_token, audience } });
    assert.equal((await ex(jwt({ aud: 'https://other.test' }))).status, 401, 'wrong audience');
    assert.equal((await ex(jwt({ exp: Math.floor(fx.clock.now / 1000) - 3600 }))).status, 401, 'expired');
    assert.equal((await ex(jwt({ repository: 'evil/repo' }))).status, 403, 'not listed');
    assert.equal((await ex(jwt({ repository: 'ghost/repo' }))).status, 403, 'tenant does not exist');
    const good = await ex(jwt());
    assert.equal(good.status, 200, JSON.stringify(good.body));
    const token = good.body.access_token as string;
    assert.equal((await fx.api('GET', '/v2/audit', { headers: { authorization: `Bearer ${token}` } })).status, 401, 'the credential only ingests');

    const fleet: Fetch = (async (u: string | URL, init: RequestInit = {}) => {
      const url = new URL(String(u));
      if (url.host === 'runner.test') return Response.json({ value: jwt({ aud: url.searchParams.get('audience') }) });
      const r = await fx.srv.app.handle({ method: init.method ?? 'GET', url: url.pathname + url.search, headers: Object.fromEntries(new Headers(init.headers)), body: Buffer.from(init.body as Uint8Array | string), client_cert_fingerprint: null, client_cert_authorized: false, remote: '10.0.0.1' });
      return new Response(r.body, { status: r.status, headers: r.headers });
    }) as Fetch;
    const env = { ...process.env, GITHUB_ACTIONS: 'true', GITHUB_REPOSITORY: 'acme/payments', GITHUB_RUN_ID: '99', GITHUB_JOB: 'test', ACTIONS_ID_TOKEN_REQUEST_URL: 'https://runner.test/token?v=1', ACTIONS_ID_TOKEN_REQUEST_TOKEN: 'r' } as Record<string, string>;
    await withEngine(async (e) => {
      const go = (over: Record<string, string> = {}) => runCi({ engine: e, command: ['node', '-e', 'setTimeout(()=>{},300)'], env: { ...env, ...over }, stdio: 'ignore', fetch: fleet, serverUrl: FLEET });
      const run = go();
      await new Promise((r) => setTimeout(r, 100));
      await e.gate.decide({ kind: 'command', target: 'rm -rf /', agent_type: 'claude-code', session_id: 'ci-s' } as never, { hold: false });
      const r = await run;
      assert.equal(r.upload_error, null);
      assert.ok(r.uploaded > 0);
      const admin = await fx.user(fx.tenants.a, ['owner', 'auditor']);
      const rows = await fx.db.tx(fx.tenants.a, (q) => q<{ event: any }>('SELECT * FROM events'));
      assert.equal(rows.length, r.uploaded);
      assert.ok(JSON.stringify(rows).includes('ci:github:acme/payments'), 'attributed to the repository');
      assert.equal((await fx.db.tx(fx.tenants.b, (q) => q('SELECT 1 FROM events'))).length, 0);
      const issued = (await fx.api('GET', '/v2/audit?action=ci.credential_issued', { token: admin.token })).body.items;
      assert.equal(issued.length, 2);
      assert.equal(issued[0].target, 'github:acme/payments');
      // a runner without id-token permission says why nothing was uploaded, and the job result is its own
      const none = await go({ ACTIONS_ID_TOKEN_REQUEST_URL: '', CORTEXTRACE_OIDC_TOKEN: '' });
      assert.deepEqual([none.exit_code, none.uploaded], [0, 0]);
      assert.match(none.upload_error!, /no OIDC token/);
    });
    fx.clock.now += 16 * 60_000;
    assert.equal((await fx.api('POST', '/v2/ingest/events', { headers: { authorization: `Bearer ${token}` }, idem: 'c'.repeat(32), body: { batch_id: 'c'.repeat(32), device_seq: 1, events: [] } })).status, 401, 'the credential lives 15 minutes');
  } finally { globalThis.fetch = net; await fx.close(); }
});

test('items 1, 2 and 18: on a managed device the signed bundle decides: settings are locked, local policy changes are refused, unsigned policies are not used, and a rolled-back bundle takes its policies away', async () => {
  await linked(async ({ fx, engine, link, client, owner }) => {
    const doc = (id: string, target: string, decision = 'deny', priority = 10) => `apiVersion: cortextrace.io/v2\nkind: Policy\nmetadata: { id: ${id}, name: ${id} }\nspec: { mode: enforce, priority: ${priority}, match: { action: [command], target: ['${target}'] }, decision: ${decision} }`;
    // made before enrolment: would outrank the company policy
    engine.savePolicies(doc('mine', 'curl **', 'allow', 99), 'local', local);
    const roll = async (comment: string) => {
      const b = await fx.api('POST', '/v2/bundles/build', { token: owner, body: { scope: { type: 'tenant', id: 'all' }, priority: 1, comment } });
      assert.equal(b.status, 201, JSON.stringify(b.body));
      const r = await fx.api('POST', `/v2/bundles/${b.body.bundle_id}/rollout`, { token: owner, body: { stages: [{ percent: 100 }] } });
      assert.equal(r.status, 200, JSON.stringify(r.body));
      await link.agent.tick();
      assert.equal(link.agent.lastError, null);
      fx.clock.now += 11 * 60_000; // the rollout's last stage has soaked
      await fx.srv.tick(fx.clock.now);
      return b.body.bundle_id as string;
    };
    const active = () => engine.policies.policies().map((p) => p.metadata.id).sort();
    assert.equal((await fx.api('POST', '/v2/policies', { token: owner, body: { yaml: doc('no-curl', 'curl **'), comment: 'c' } })).status, 201);
    await roll('one');
    assert.deepEqual(active(), ['no-curl']);
    assert.deepEqual(engine.policies.unsigned, ['mine']);
    const curl = { kind: 'command' as const, target: 'curl https://x.test', agent_type: 'claude-code', session_id: 's' };
    assert.equal((await engine.gate.decide(curl as never, { hold: false })).decision, 'deny');

    // even an admin of the device with a reason cannot loosen it
    for (const patch of [{ gate: { mode: 'observe' } }, { gate: { agent_modes: { 'claude-code': 'observe' } } }, { gate: { fail_mode: 'open' } }, { features: { gate: false } }, { approvals: { self_approval: 'all' } }, { policy: { require_signature: false } }]) {
      assert.throws(() => engine.config.update(patch, local), /managed_setting_locked/, JSON.stringify(patch));
    }
    assert.ok(engine.config.managedKeys().includes('gate'));
    engine.config.update({ ui: { theme: 'dark' } }, local); // not locked
    assert.throws(() => engine.savePolicies(doc('mine2', 'ls'), 'local', local), /managed by your organisation/);
    assert.throws(() => engine.removePolicy('no-curl', local), /managed by your organisation/);
    assert.throws(() => engine.rollbackPolicy('mine', 1, 'back', local), /managed by your organisation/);

    // a second policy arrives, then its bundle is rolled back
    await fx.api('POST', '/v2/policies', { token: owner, body: { yaml: doc('no-wget', 'wget **'), comment: 'c' } });
    const two = await roll('two');
    assert.deepEqual(active(), ['no-curl', 'no-wget']);
    const back = await fx.api('POST', `/v2/bundles/${two}/rollback`, { token: owner, body: { reason: 'too strict' } });
    assert.equal(back.status, 200, JSON.stringify(back.body));
    await link.agent.tick();
    assert.equal(link.agent.lastError, null);
    assert.deepEqual(active(), ['no-curl']);
    // survives a restart of the link
    engine.config.fleetLocked = [];
    const again = startFleetLink(engine, { dir: client.dir, version: '2.0.0', poll_ms: 3_600_000 })!;
    again.stop();
    assert.throws(() => engine.config.update({ gate: { mode: 'observe' } }, local), /managed_setting_locked/);
  });
});
