// WS-C: the endpoint side against a real mTLS listener: enrolment, bundle verification and apply, signed kill, replay and downgrade refusal.
import test from 'node:test';
import assert from 'node:assert/strict';
import { request } from 'node:https';
import { generateKeyPairSync } from 'node:crypto';
import { fixture } from './wsc-fixture.ts';
import { FleetClient } from '../src/fleet/client.ts';
import { FleetAgent, keyMap, verifyBundle, verifyCommand } from '../src/fleet/agent.ts';
import { signEnvelope, ed25519Raw } from '../src/fleet/envelope.ts';
import { withEngine, tempDir } from './helpers.ts';
import { makeEvent } from '../src/core/schema.ts';

const YAML = `apiVersion: cortextrace.io/v2
kind: Policy
metadata: { id: fleet-deny, name: Fleet deny }
spec: { mode: enforce, decision: deny, match: { action: [command] } }
`;
const DEV = { hostname: 'laptop', os: 'linux' as const, os_version: '6', arch: 'x64', hardware_serial_sha256: null, engine_version: '2.0.0', sensor_version: null };

async function live() {
  const fx = await fixture({ listen: { host: '127.0.0.1', port: 0 }, hostnames: ['localhost', '127.0.0.1'] });
  const l = await fx.srv.listen();
  const admin = await fx.user(fx.tenants.a, ['owner', 'responder'], 'u_admin');
  const url = `https://127.0.0.1:${l.port}`;
  const caPem = fx.srv.pki.root.pem;
  const enrol = async (dir: string) => {
    const t = await fx.api('POST', '/v2/enrolment-tokens', { token: admin.token, body: { tags: [], mode: 'managed', max_uses: 5, expires_at: fx.clock.now + 3600_000 } });
    return FleetClient.enrol(dir, { server_url: url, token: t.body.token, ca_pem: caPem, device: DEV });
  };
  return { fx, l, admin, url, caPem, enrol, close: async () => { await l.close(); await fx.close(); } };
}

test('endpoint: enrols over TLS 1.3, calls with its certificate, no plaintext, TLS 1.2 and anonymous callers are refused', async () => {
  const { l, url, caPem, enrol, close } = await live();
  const t = tempDir();
  try {
    const c = await enrol(t.dir);
    assert.equal(c.state.tenant_id, 't_a');
    const ok = await c.call('GET', '/v2/devices/self/bundles');
    assert.equal(ok.status, 200);
    // the state file never contains the enrolment token
    const { readFileSync } = await import('node:fs');
    assert.ok(!/cte_/.test(readFileSync(`${t.dir}/fleet.json`, 'utf8')));
    // no client certificate: the device routes refuse
    const anon = await new Promise<number>((resolve, reject) => { request({ host: '127.0.0.1', port: l.port, path: '/v2/devices/self/bundles', ca: caPem, servername: 'localhost' }, (r) => { r.resume(); resolve(r.statusCode ?? 0); }).on('error', reject).end(); });
    assert.equal(anon, 401);
    await assert.rejects(new Promise((resolve, reject) => { request({ host: '127.0.0.1', port: l.port, path: '/healthz', ca: caPem, maxVersion: 'TLSv1.2', servername: 'localhost' }, resolve).on('error', reject).end(); }));
    // plain HTTP gets no answer from the TLS port
    await assert.rejects(fetch(url.replace('https', 'http') + '/healthz', { signal: AbortSignal.timeout(2000) }));
    // a bad enrolment token is refused with a clear error and leaves no state behind
    const t2 = tempDir();
    await assert.rejects(FleetClient.enrol(t2.dir, { server_url: url, token: 'cte_' + 'x'.repeat(43), ca_pem: caPem, device: DEV }), /enrolment refused \(401\)/);
    assert.equal(FleetClient.enrolled(t2.dir), false);
    t2.cleanup();
  } finally { t.cleanup(); await close(); }
});

test('endpoint: a signed bundle is applied to a real engine, a lower sequence is refused, revocation cuts the device off', async () => {
  const { fx, admin, enrol, close } = await live();
  const t = tempDir();
  try {
    const c = await enrol(t.dir);
    assert.equal((await fx.api('POST', '/v2/policies', { token: admin.token, body: { yaml: YAML, comment: 'c' } })).status, 201);
    const b1 = await fx.api('POST', '/v2/bundles/build', { token: admin.token, body: { scope: { type: 'tenant', id: 'all' }, priority: 1, comment: 'v1' } });
    await fx.api('POST', `/v2/bundles/${b1.body.bundle_id}/rollout`, { token: admin.token, body: { stages: [{ percent: 100 }] } });
    await withEngine(async (engine) => {
      const agent = new FleetAgent(c, {
        engineVersion: '2.0.0', tags: () => [],
        applyBundle: (b) => { engine.savePolicies(b.policies.map((p) => p.yaml).join('\n---\n'), 'fleet', { actor: { type: 'system', id: 'fleet', role: null, via: 'fleet' }, reason: null }); },
        runCommand: async () => ({ status: 'rejected', detail: 'n/a' }), readEvents: () => [],
      });
      await agent.tick();
      assert.equal(agent.lastError, null);
      assert.ok(engine.policies.current('fleet-deny'), 'the policy from the bundle is active in the engine');
      assert.equal(c.state.applied['tenant:all'], 1);
      // the server shows the device on that bundle
      const d = await fx.api('GET', `/v2/devices/${c.state.device_id}`, { token: admin.token });
      assert.equal(d.body.bundle_sha256, b1.body.sha256);
      // downgrade: the server (or an attacker replaying) offers sequence 1 after 2 was applied -> refused by the endpoint
      const keys = keyMap(c.state.server_keys);
      c.state.applied['tenant:all'] = 2;
      const env = (await c.call('GET', '/v2/devices/self/bundles')).body.bundles[0];
      const v = verifyBundle(env, keys, { applied: c.state.applied, now: Date.now(), engine_version: '2.0.0', tenant_id: c.state.tenant_id });
      assert.deepEqual(v.ok ? null : v.error, 'sequence_rollback');
    });
    // revocation: the next call is refused
    await fx.api('POST', `/v2/devices/${c.state.device_id}/revoke`, { token: admin.token, body: { reason: 'lost' } });
    assert.equal((await c.call('GET', '/v2/devices/self/bundles')).status, 401);
  } finally { t.cleanup(); await close(); }
});

test('endpoint: signed fleet kill runs once, replay and foreign or unsigned commands are ignored, results reach the server', async () => {
  const { fx, admin, enrol, close } = await live();
  const t = tempDir();
  try {
    const c = await enrol(t.dir);
    const ran: string[] = [];
    const agent = new FleetAgent(c, { engineVersion: '2.0.0', tags: () => [], applyBundle: () => {}, runCommand: async (cmd) => { ran.push(cmd.command_id); return { status: 'applied', detail: 'killed 1 session(s)' }; }, readEvents: () => [] });
    const cmd = await fx.api('POST', '/v2/commands', { token: admin.token, body: { type: 'kill', selector: { device_ids: [c.state.device_id] }, reason: 'rogue agent' } });
    assert.equal(cmd.status, 202, JSON.stringify(cmd.body));
    await agent.tick();
    assert.deepEqual(ran, [cmd.body.command_id]);
    await agent.tick();
    assert.equal(ran.length, 1, 'executed once');
    const done = await fx.api('GET', `/v2/commands/${cmd.body.command_id}`, { token: admin.token });
    assert.equal(done.body.status, 'done');
    // verifyCommand: forged signature, wrong device, expired, replay, missing second approver for a wipe
    const keys = keyMap(c.state.server_keys);
    const evil = generateKeyPairSync('ed25519');
    const base = { command_id: 'c1', tenant_id: c.state.tenant_id, type: 'kill', device_ids: [c.state.device_id], device_tags: [], session_ids: [], agent_types: [], params: {}, issued_by: 'u', approved_by: null, reason: 'r', issued_at: Date.now(), expires_at: Date.now() + 60_000, nonce: 'n'.repeat(16) };
    const kid = c.state.server_keys[0]!.key_id;
    const ctx = { device_id: c.state.device_id, tags: [], now: Date.now(), seen: new Set<string>(), tenant_id: c.state.tenant_id };
    assert.equal(verifyCommand(signEnvelope('command', base, kid, evil.privateKey), keys, ctx).ok, false, 'signed by an unknown key');
    void ed25519Raw;
    // a legit-key signature needs the server's key: simulate with the same shape through a fresh pinned map
    const pin = new Map([[kid, evil.publicKey]]);
    const good = (o: object) => signEnvelope('command', { ...base, ...o }, kid, evil.privateKey);
    assert.equal(verifyCommand(good({}), pin, ctx).ok, true);
    assert.deepEqual(verifyCommand(good({ device_ids: ['other'] }), pin, ctx), { ok: false, error: 'not_for_this_device' });
    assert.deepEqual(verifyCommand(good({ expires_at: 1 }), pin, ctx), { ok: false, error: 'expired' });
    assert.deepEqual(verifyCommand(good({}), pin, { ...ctx, seen: new Set(['c1']) }), { ok: false, error: 'replayed' });
    assert.deepEqual(verifyCommand(good({ type: 'wipe_selective' }), pin, ctx), { ok: false, error: 'second_approver_missing' });
    assert.deepEqual(verifyCommand(good({ type: 'wipe_selective', approved_by: 'u' }), pin, ctx), { ok: false, error: 'second_approver_missing' });
    assert.equal(verifyCommand(good({ type: 'wipe_selective', approved_by: 'boss' }), pin, ctx).ok, true);
    assert.deepEqual(verifyCommand(good({ tenant_id: 'other' }), pin, ctx), { ok: false, error: 'not_for_this_device' });
  } finally { t.cleanup(); await close(); }
});

test('endpoint: events ship in batches over mTLS and the server de-duplicates a re-send', async () => {
  const { fx, admin, enrol, close } = await live();
  const t = tempDir();
  try {
    const c = await enrol(t.dir);
    const evs = Array.from({ length: 5 }, (_, i) => makeEvent({ event_type: 'agent_started', source: 'engine', agent_type: 'claude-code', adapter_id: 'claude-code', session_id: 's', severity: 'INFO', payload: {}, timestamp: Date.now() - 1000 + i } as never));
    const agent = new FleetAgent(c, { engineVersion: '2.0.0', tags: () => [], applyBundle: () => {}, runCommand: async () => ({ status: 'rejected', detail: '' }), readEvents: (from) => evs.filter((e) => e.timestamp >= from) });
    await agent.tick();
    assert.equal(agent.lastError, null);
    // simulate a lost ack: cursor reset, the same events go again
    c.state.ship_ts = 0;
    await agent.tick();
    const list = await fx.api('GET', '/v2/events?limit=50', { token: admin.token });
    assert.equal(list.body.items.length, 5);
    assert.ok(list.body.items.every((e: any) => e.device_id === c.state.device_id));
  } finally { t.cleanup(); await close(); }
});
