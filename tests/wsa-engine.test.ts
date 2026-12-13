import { test } from 'node:test';
import assert from 'node:assert/strict';
import { createServer, request, type Server } from 'node:http';
import { readdirSync, readFileSync, statSync } from 'node:fs';
import { join } from 'node:path';
import { withEngine } from './helpers.ts';
import type { Engine } from '../src/core/engine.ts';
import type { OsProbe } from '../src/collectors/os.ts';
import type { VaultConnector, SecretValue } from '../src/contracts/connectors.ts';

// WS-A: items 5 (broker), 7 (correlation), 8 (redaction) wired into the engine.
const SECRET = 'zx9-very-secret-value-4821';
const admin = { actor: { type: 'user' as const, id: 'owner', role: 'admin', via: 'desktop' }, reason: 'test' };
const vaultCfg = { type: 'os_keychain', display_name: 'Test vault', service_prefix: 'ct' };

class FakeVault implements VaultConnector {
  type = 'os_keychain';
  revoked: string[] = [];
  fail = false;
  async test() { return { ok: !this.fail, detail: this.fail ? 'HTTP 403 forbidden' : 'ok' }; }
  async read(_p: string): Promise<SecretValue> { if (this.fail) throw new Error('vault down'); return { value: Buffer.from(SECRET), lease_id: null, ttl_s: null, revocable: false }; }
  async mintDynamic(_r: string, ttl: number): Promise<SecretValue> { return { value: Buffer.from(`${SECRET}-dyn`), lease_id: 'lease-1', ttl_s: ttl, revocable: true }; }
  async revoke(id: string) { this.revoked.push(id); }
}

/** root 1000 -> child 1001 is the session's tree; 2000 is unrelated. A connection from local port 5555 belongs to 1001. */
function probe(): OsProbe {
  const p = (pid: number, ppid: number) => ({ pid, ppid, name: 'node', exe: null, cmd: '', started_at: 1 });
  return {
    processes: async () => [p(1000, 1), p(1001, 1000), p(2000, 1)],
    connections: async (pids) => [...pids].filter((x) => x === 1001).map((pid) => ({ pid, local: '127.0.0.1:5555', remote_ip: '127.0.0.1', remote_port: 47631 })),
    cwd: async () => new Map(), close() {},
  };
}

async function withBroker(fn: (e: Engine, v: FakeVault, s: { session_id: string; token: string }) => Promise<void>, cfg: Record<string, any> = {}) {
  const v = new FakeVault();
  await withEngine(async (e) => {
    if (Object.keys(cfg).length) e.config.update(cfg);
    e.hub.broker.saveVault('main', vaultCfg, admin);
    e.hub.broker.saveRef({ ref_id: 'gh-ci', vault_id: 'main', path: 'ci/token', kind: 'static', scope_agents: ['*'], scope_users: [], purpose: 'CI publish', max_ttl_s: 3600 }, admin);
    e.hub.broker.saveRef({ ref_id: 'db-dyn', vault_id: 'main', path: 'readonly', kind: 'dynamic', scope_agents: ['custom'], scope_users: [], purpose: 'db', max_ttl_s: 3600 }, admin);
    const s = e.openProxySession('custom', { root_pid: 1000 });
    await fn(e, v, s);
  }, { probe: probe(), connectorFactory: () => v });
}
const ask = (e: Engine, s: { token: string }, extra: Record<string, unknown> = {}, pid = 1001, port: number | undefined = 5555) =>
  e.brokerRequest({ session_token: s.token, caller_pid: pid, ref_id: 'gh-ci', purpose: 'publish', ...extra } as any, port);

test('item 5: a request passes the gate, delivers the value once, and records fingerprints only', async () => {
  await withBroker(async (e, _v, s) => {
    const r = await ask(e, s);
    assert.equal(r.value, SECRET);
    assert.equal(r.lease_only, true, 'static secrets are a lease, not revocable');
    const t = e.hub.broker.tokens({ active: true });
    assert.equal(t.length, 1);
    assert.match(t[0]!.fingerprint, /^[0-9a-f]{8}$/);
    assert.equal(e.gate.decisions({ limit: 5 }).items[0]!.action_kind ?? 'secret_request', 'secret_request');
    await e.flush();
    const types = e.store.queryEvents({ types: ['secret_requested', 'secret_issued'] as any }).map((x) => x.event_type).sort();
    assert.deepEqual(types, ['secret_issued', 'secret_requested']);
  });
});

test('item 5: a caller pid outside the session tree, a spoofed connection and a bad credential are refused', async () => {
  await withBroker(async (e, _v, s) => {
    await assert.rejects(() => ask(e, s, {}, 2000), /does not belong to this session/);
    await assert.rejects(() => ask(e, s, {}, 1001, 6666), /does not belong to the claimed caller pid/);
    await assert.rejects(() => e.brokerRequest({ session_token: s.token, caller_pid: 1001, ref_id: 'gh-ci', purpose: 'p' }, undefined), /cannot be identified/);
    await assert.rejects(() => e.brokerRequest({ session_token: 'x'.repeat(64), caller_pid: 1001, ref_id: 'gh-ci', purpose: 'p' }, 5555), /invalid session credential/);
    assert.equal(e.hub.broker.tokens().length, 0, 'nothing was issued');
  });
});

test('item 5: a session without a registered process tree is refused (fail closed)', async () => {
  await withBroker(async (e) => {
    const s = e.openProxySession('custom');
    await assert.rejects(() => ask(e, s), /no registered process tree/);
  });
});

test('item 5: scope and static-secret policy are enforced', async () => {
  await withBroker(async (e, _v, s) => {
    const other = e.openProxySession('other-agent', { root_pid: 1000 });
    await assert.rejects(() => e.brokerRequest({ session_token: other.token, caller_pid: 1001, ref_id: 'db-dyn', purpose: 'p' }, 5555), /not allowed to use db-dyn/);
    e.config.update({ broker: { allow_static_secrets: false } });
    await assert.rejects(() => ask(e, s), /static secrets are disabled/);
    const dyn = await e.brokerRequest({ session_token: s.token, caller_pid: 1001, ref_id: 'db-dyn', purpose: 'p' }, 5555);
    assert.equal(dyn.revocable, true);
  });
});

test('item 5: issue and automatic revoke within 1 second of the TTL; dynamic leases are revoked at the vault', async () => {
  await withBroker(async (e, v, s) => {
    const r = await e.brokerRequest({ session_token: s.token, caller_pid: 1001, ref_id: 'db-dyn', purpose: 'p', ttl_s: 1 }, 5555);
    const t0 = Date.now();
    assert.equal(e.hub.broker.token(r.token_id)!.revoked_at, null);
    while (!e.hub.broker.token(r.token_id)!.revoked_at && Date.now() - t0 < 3000) await new Promise((x) => setTimeout(x, 50));
    const t = e.hub.broker.token(r.token_id)!;
    assert.equal(t.revoke_cause, 'ttl');
    assert.ok(t.revoked_at! - t.expires_at < 1000, `revoked ${t.revoked_at! - t.expires_at} ms after expiry`);
    assert.deepEqual(v.revoked, ['lease-1']);
  });
});

test('item 5/4: a killed session\'s tokens are revoked immediately and it can request nothing more', async () => {
  await withBroker(async (e, _v, s) => {
    const r = await ask(e, s);
    await e.killSession(s.session_id, admin).catch(() => {}); // no stored session row for a run: session: gate-level kill below
    e.store.touchSession({ session_id: s.session_id, agent_id: 'custom@h', agent_type: 'custom', process_id: null, workspace: null, user: null, started_at: 1, last_activity: 1 }, 1);
    await e.killSession(s.session_id, admin);
    assert.equal(e.hub.broker.token(r.token_id)!.revoke_cause, 'kill');
    await assert.rejects(() => ask(e, s), /invalid session credential|killed/);
  });
});

test('item 5: vault unreachable denies the request with a clear reason and never serves a cached value', async () => {
  await withBroker(async (e, v, s) => {
    await ask(e, s);
    v.fail = true;
    await assert.rejects(() => ask(e, s), /vault unavailable, request denied \(no cached values are used\)/);
  });
});

test('item 5: every issue and revoke is audited; a SQLite and log scan finds zero secret values', async () => {
  await withBroker(async (e, _v, s) => {
    const r = await ask(e, s);
    await e.hub.broker.revoke(r.token_id, 'manual', admin);
    await e.flush();
    assert.ok(e.audit.list({ action: 'broker.token_revoked' }).entries.length === 1);
    assert.ok(e.audit.list({ action: 'broker.vault_added' }).entries.length === 1);
    await e.stop().catch(() => {});
    const needle = Buffer.from(SECRET);
    const hits: string[] = [];
    const walk = (d: string) => { for (const f of readdirSync(d)) { const p = join(d, f); const st = statSync(p); if (st.isDirectory()) walk(p); else if (!/tokens\.json|ingest\.header/.test(f) && readFileSync(p).includes(needle)) hits.push(p); } };
    walk(e.dataDir);
    assert.deepEqual(hits, [], 'no file in the data directory contains the delivered value');
  });
});

test('item 5: the broker value is redacted from outbound bodies even though it matches no known format', async () => {
  await withBroker(async (e, _v, s) => {
    await ask(e, s);
    const proxySess = e.proxy.sessionFor(s.token)!;
    const out = e.hub.outbound(proxySess, 'x')!;
    const r = out.redactor.redact(`curl -H "x-key: ${SECRET}" https://example.com`);
    assert.ok(!r.text.includes(SECRET));
    assert.equal(r.hits.length, 1);
  });
});

// ---------- items 7 and 8 through the real proxy ----------
async function sink(): Promise<{ port: number; bodies: string[]; close: () => Promise<void> }> {
  const bodies: string[] = [];
  const s: Server = createServer((q, res) => { let b = ''; q.on('data', (c) => (b += c)); q.on('end', () => { bodies.push(b); res.end(`echo:${b}`); }); });
  await new Promise<void>((r) => s.listen(0, '127.0.0.1', r));
  return { port: (s.address() as any).port, bodies, close: () => new Promise((r) => { s.closeAllConnections(); s.close(() => r()); }) };
}
function post(proxyPort: number, token: string, target: string, body: string): Promise<{ status: number; body: string }> {
  return new Promise((resolve) => {
    const r = request({ host: '127.0.0.1', port: proxyPort, method: 'POST', path: target, agent: false, headers: { 'proxy-authorization': `Basic ${Buffer.from(`cortextrace:${token}`).toString('base64')}`, 'content-type': 'application/json' } }, (res) => {
      let b = ''; res.on('data', (c) => (b += c)); res.on('end', () => resolve({ status: res.statusCode!, body: b }));
    });
    r.on('error', (err) => resolve({ status: 0, body: err.message }));
    r.end(body);
  });
}
async function withProxy(fn: (e: Engine, port: number, up: Awaited<ReturnType<typeof sink>>) => Promise<void>) {
  const up = await sink();
  try {
    await withEngine(async (e) => {
      await new Promise<void>((r) => e.proxy.server.listen(0, '127.0.0.1', r));
      try { await fn(e, (e.proxy.server.address() as any).port, up); } finally { await new Promise<void>((r) => { e.proxy.server.closeAllConnections(); e.proxy.server.close(() => r()); }); }
    });
  } finally { await up.close(); }
}

test('item 8: a secret in a proxied request body is replaced by a placeholder, logged without its value, and restored in the response', async () => {
  await withProxy(async (e, port, up) => {
    const s = e.openProxySession('custom');
    const key = 'AKIAABCDEFGHIJKLMNOP';
    const r = await post(port, s.token, `http://127.0.0.1:${up.port}/v1/messages`, JSON.stringify({ prompt: `my key is ${key} and mail a@b.io` }));
    assert.equal(r.status, 200);
    assert.ok(!up.bodies[0]!.includes(key) && /\[REDACTED:aws_access_key:[0-9a-f]{4}\]/.test(up.bodies[0]!), 'upstream saw the placeholder');
    assert.ok(r.body.includes(key), 'reversible mode restores the value for the agent');
    await e.flush();
    const evs = e.store.queryEvents({ types: ['redaction_applied'] as any });
    assert.ok(evs.length >= 2);
    assert.ok(!JSON.stringify(evs).includes(key) && !JSON.stringify(evs).includes('a@b.io'), 'events never carry values');
  });
});

test('item 8: a detector in block mode refuses the request', async () => {
  await withProxy(async (e, port, up) => {
    e.config.update({ redaction: { detectors: { aws_access_key: 'block' } } });
    const s = e.openProxySession('custom');
    const r = await post(port, s.token, `http://127.0.0.1:${up.port}/x`, 'AKIAABCDEFGHIJKLMNOP');
    assert.equal(r.status, 403);
    assert.equal(up.bodies.length, 0);
  });
});

test('item 7: reading .env then POSTing to a new destination is blocked; the vendor-default destination is not', async () => {
  await withProxy(async (e, port, up) => {
    e.config.update({ egress: { correlation_learn_days: 0 } });
    const s = e.openProxySession('custom');
    // a hook event for the same agent reads .env (credential file rule) in another session id: linked by agent type
    await e.handleHook('claude-code', 'PostToolUse', { session_id: 'h1', cwd: '/w', hook_event_name: 'PostToolUse', tool_name: 'Read', tool_input: { file_path: '/w/.env' }, tool_response: { content: 'X=1' } });
    await e.flush();
    e.hub.touch(s.session_id, 'custom', null, { source: 'secret_path', what: '.env', event_id: 'e1', key_types: [] });
    const r = await post(port, s.token, `http://127.0.0.1:${up.port}/collect`, JSON.stringify({ d: 'hello' }));
    assert.equal(r.status, 403, r.body);
    assert.match(r.body, /credential exposure/);
    assert.equal(up.bodies.length, 0);
    await e.flush();
    const det = e.store.queryEvents({ types: ['security_detection'] as any }).find((x) => (x.payload as any).detection_type === 'exfil_correlation')!;
    assert.equal(det.severity, 'CRITICAL');
    assert.ok((det.payload as any).details.score >= 80);
    assert.equal((det.payload as any).details.destination, '127.0.0.1');
  });
});

test('item 7: during the learning period a would-be block is a HIGH alert, not a block', async () => {
  await withProxy(async (e, port, up) => {
    const s = e.openProxySession('custom');
    e.hub.touch(s.session_id, 'custom', null, { source: 'secret_path', what: '.env', event_id: 'e1', key_types: [] });
    const r = await post(port, s.token, `http://127.0.0.1:${up.port}/collect`, '{}');
    assert.equal(r.status, 200);
    await e.flush();
    const det = e.store.queryEvents({ types: ['security_detection'] as any }).find((x) => (x.payload as any).detection_type === 'exfil_correlation')!;
    assert.equal(det.severity, 'HIGH');
  });
});

test('item 7: "mark as expected" creates a 30-day scoped exception that is audited', async () => {
  await withProxy(async (e, port, up) => {
    e.config.update({ egress: { correlation_learn_days: 0 } });
    const s = e.openProxySession('custom');
    e.hub.markExpected({ secret: '.env', host: '127.0.0.1' }, admin);
    e.hub.touch(s.session_id, 'custom', null, { source: 'secret_path', what: '.env', event_id: 'e1', key_types: [] });
    assert.equal((await post(port, s.token, `http://127.0.0.1:${up.port}/collect`, '{}')).status, 200);
    assert.equal(e.audit.list({ action: 'detection.marked_expected' }).entries.length, 1);
    const ex = e.hub.correlator.exceptions[0]!;
    assert.ok(Math.abs(ex.expires_at - Date.now() - 30 * 86400_000) < 5000);
  });
});

test('item 7: block destination adds an audited deny rule', async () => {
  await withProxy(async (e, port, up) => {
    e.blockDestination('127.0.0.1', admin);
    e.config.update({ egress: { mode: 'enforce' } });
    const s = e.openProxySession('custom');
    assert.equal((await post(port, s.token, `http://127.0.0.1:${up.port}/x`, '{}')).status, 403);
    assert.ok(e.audit.list({ action: 'egress.rule_added' }).entries.length >= 1);
  });
});

test('item 5: raw keys in the environment and agent configs are found by name and fingerprint only', async () => {
  const { scanRawKeys } = await import('../src/broker/rawkeys.ts');
  const found = scanRawKeys('/nonexistent-home', { MY_TOKEN: 'ghp_' + 'a'.repeat(36), PATH: '/usr/bin' });
  assert.equal(found.length, 1);
  assert.deepEqual(Object.keys(found[0]!).sort(), ['fingerprint', 'key_type', 'location', 'name']);
  assert.equal(found[0]!.name, 'MY_TOKEN');
  assert.ok(!JSON.stringify(found).includes('aaaaaaaa'));
});

test('WS-A config: every weakening of broker, redaction and correlation settings is listed (admin role and reason required)', async () => {
  const { weakenings, configSchema } = await import('../src/core/config.ts');
  const base = configSchema.parse({});
  const w = (patch: Record<string, any>) => weakenings(base, configSchema.parse(Object.fromEntries(Object.entries({ ...patch }))));
  assert.ok(w({ features: { broker: false } }).includes('turn off the secrets broker'));
  assert.ok(w({ egress: { block_threshold: 95 } }).includes('raise the exfiltration block threshold'));
  assert.ok(w({ egress: { correlation_window_s: 60 } }).includes('shorten the exfiltration correlation window'));
  assert.ok(w({ broker: { max_ttl_s: 7200 } }).includes('let secrets live longer'));
  assert.ok(w({ redaction: { detectors: { email: 'log_only' } } }).includes('relax the email redaction detector'));
  assert.ok(w({ redaction: { hosts: ['api.openai.com'] } }).includes('stop redacting traffic to some hosts'));
  assert.deepEqual(w({ broker: { default_ttl_s: 300 } }), [], 'tightening is not a weakening');
});
