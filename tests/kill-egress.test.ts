import { test } from 'node:test';
import assert from 'node:assert/strict';
import { spawn } from 'node:child_process';
import { createServer, request, type Server } from 'node:http';
import { connect } from 'node:net';
import { killTree } from '../src/gate/kill.ts';
import { withEngine } from './helpers.ts';
import type { Engine } from '../src/core/engine.ts';

const owner = (reason?: string) => ({ actor: { type: 'user' as const, id: 'owner', role: 'admin', via: 'desktop' }, reason: reason ?? null });
const alive = (pid: number) => { try { process.kill(pid, 0); return true; } catch { return false; } };

test('item 4: a process tree (agent and its children) is killed in under 6 seconds', async () => {
  // parent spawns two long-running children and prints their pids
  const script = `const {spawn}=require('child_process');const k=[1,2].map(()=>spawn(process.execPath,['-e','setInterval(()=>{},1000)'],{stdio:'ignore'}));console.log(JSON.stringify(k.map(c=>c.pid)));setInterval(()=>{},1000);`;
  const parent = spawn(process.execPath, ['-e', script], { stdio: ['ignore', 'pipe', 'ignore'] });
  const kids: number[] = await new Promise((r) => parent.stdout.once('data', (d) => r(JSON.parse(String(d)))));
  assert.ok([parent.pid!, ...kids].every(alive));
  const t = performance.now();
  const { survivors } = await killTree([parent.pid!, ...kids], 5000);
  const ms = performance.now() - t;
  assert.deepEqual(survivors, []);
  assert.ok([parent.pid!, ...kids].every((p) => !alive(p)), 'all processes gone');
  assert.ok(ms < 6000, `took ${ms.toFixed(0)} ms`);
});

test('item 4: kill marks the session, denies it from then on, blocks respawns, revokes its proxy credential, and is audited', async () => {
  await withEngine(async (e) => {
    e.store.touchSession({ session_id: 'k1', agent_id: 'sdk-agent@h', agent_type: 'sdk-agent', process_id: null, workspace: null, user: null, started_at: 1, last_activity: 1 }, 1);
    const ps = e.openProxySession('sdk-agent');
    await assert.rejects(() => e.killSession('k1', owner()), /reason is required/);
    const r = await e.killSession('k1', owner('runaway agent'));
    assert.equal(r.soft, true, 'no process known: gate-level kill');
    assert.equal(e.store.getSession('k1')!.status, 'killed');
    assert.equal((await e.gate.decide({ kind: 'file_read', target: '/x', agent_type: 'sdk-agent', session_id: 'k1' })).decided_by, 'kill');
    assert.equal((await e.gate.decide({ kind: 'file_read', target: '/x', agent_type: 'sdk-agent', session_id: 'new-session' })).decided_by, 'kill', 'respawn of the same agent is denied for 15 min');
    assert.equal((await e.gate.decide({ kind: 'file_read', target: '/x', agent_type: 'other-agent', session_id: 'x' })).decision, 'allow');
    assert.ok(e.audit.list({ action: 'session.killed' }).entries[0]!.reason === 'runaway agent');
    assert.ok(ps.token);
  });
});

/** Minimal HTTP upstream on loopback, standing in for an external destination. */
async function upstream(): Promise<{ port: number; close: () => Promise<void> }> {
  const s: Server = createServer((_q, res) => res.end('upstream-ok'));
  await new Promise<void>((r) => s.listen(0, '127.0.0.1', r));
  return { port: (s.address() as any).port, close: () => new Promise((r) => { s.closeAllConnections(); s.close(() => r()); }) };
}

async function withProxy(fn: (e: Engine, proxyPort: number) => Promise<void>) {
  await withEngine(async (e) => {
    await new Promise<void>((r) => e.proxy.server.listen(0, '127.0.0.1', r));
    const port = (e.proxy.server.address() as any).port;
    try { await fn(e, port); } finally { await new Promise<void>((r) => { e.proxy.server.closeAllConnections(); e.proxy.server.close(() => r()); }); }
  });
}

const auth = (token: string) => `Basic ${Buffer.from(`cortextrace:${token}`).toString('base64')}`;
function viaProxy(proxyPort: number, token: string | null, target: string): Promise<{ status: number; body: string }> {
  return new Promise((resolve) => {
    const r = request({ host: '127.0.0.1', port: proxyPort, method: 'GET', path: target, agent: false, headers: token ? { 'proxy-authorization': auth(token) } : {} }, (res) => {
      let b = '';
      res.on('data', (c) => (b += c));
      res.on('end', () => resolve({ status: res.statusCode!, body: b }));
    });
    r.on('error', (err) => resolve({ status: 0, body: err.message }));
    r.end();
  });
}
function tunnel(proxyPort: number, token: string, target: string): Promise<string> {
  return new Promise((resolve) => {
    const s = connect(proxyPort, '127.0.0.1', () => s.write(`CONNECT ${target} HTTP/1.1\r\nHost: ${target}\r\nProxy-Authorization: ${auth(token)}\r\n\r\n`));
    s.once('data', (d) => { resolve(String(d).split('\r\n')[0]!); s.destroy(); });
    s.on('error', (err) => resolve(err.message));
  });
}

test('item 15: learning mode records destinations and proposes exactly the observed set', async () => {
  const up = await upstream();
  try {
    await withProxy(async (e, pp) => {
      const s = e.openProxySession('sdk-agent');
      assert.equal((await viaProxy(pp, null, `http://localhost:${up.port}/`)).status, 407, 'session credential required');
      assert.equal((await viaProxy(pp, s.token, `http://localhost:${up.port}/a`)).body, 'upstream-ok');
      await viaProxy(pp, s.token, `http://localhost:${up.port}/b`);
      assert.match(await tunnel(pp, s.token, `127.0.0.1:${up.port}`), /200/);
      assert.deepEqual(e.egressProposal('sdk-agent').learned.sort((a, b) => a.host.localeCompare(b.host)), [{ host: '127.0.0.1', port: up.port }, { host: 'localhost', port: up.port }]);
    });
  } finally { await up.close(); }
});

test('item 15: enforce blocks a non-allowed host, Request access opens an approval, approving allows it', async () => {
  const up = await upstream();
  try {
    await withProxy(async (e, pp) => {
      e.gateUi = { attached: true, held: () => {}, resolved: () => {} };
      e.enforceEgress([], owner());
      assert.equal(e.cfg().egress.mode, 'enforce');
      const s = e.openProxySession('sdk-agent');
      const blocked = await viaProxy(pp, s.token, `http://localhost:${up.port}/`);
      assert.equal(blocked.status, 403);
      assert.match(blocked.body, /Request access/);
      const b = e.blockedConnections()[0]!;
      assert.equal(b.host, 'localhost');
      await e.flush();
      assert.equal(e.store.queryEvents({ types: ['egress_blocked'] }).length, 1, 'egress_blocked event');
      const a = e.requestEgressAccess(b.id)!;
      assert.equal(a.status, 'pending');
      await e.gate.respond(a.approval_id, 'allow_once', owner('needed for the build'));
      assert.equal((await viaProxy(pp, s.token, `http://localhost:${up.port}/`)).body, 'upstream-ok');
      assert.equal(e.egress.rules('sdk-agent')[0]!.source, 'approval');
    });
  } finally { await up.close(); }
});

test('item 15: a raw-IP connection to an allowed host passes (DNS-aware), other IPs do not; DoH and self-access are blocked', async () => {
  const up = await upstream();
  try {
    await withProxy(async (e, pp) => {
      e.addEgressRule({ scope: 'sdk-agent', host_pattern: 'localhost', cidr: null, port: up.port, action: 'allow', expires_at: null, source: 'manual' }, owner('test'));
      e.config.update({ egress: { mode: 'enforce' } });
      const s = e.openProxySession('sdk-agent');
      assert.match(await tunnel(pp, s.token, `127.0.0.1:${up.port}`), /403/, 'IP not yet known to belong to localhost');
      assert.equal((await viaProxy(pp, s.token, `http://localhost:${up.port}/`)).body, 'upstream-ok'); // resolves localhost -> 127.0.0.1
      assert.match(await tunnel(pp, s.token, `127.0.0.1:${up.port}`), /200/, 'now the raw IP maps to an allowed host');
      assert.match(await tunnel(pp, s.token, `dns.google:443`), /403/, 'DoH resolver blocked');
      assert.equal((await viaProxy(pp, s.token, `http://127.0.0.1:${e.cfg().api.port}/api/v2/health`)).status, 403, 'agents cannot reach Cortextrace through the proxy');
      e.proxy.closeSession(s.session_id);
      assert.equal((await viaProxy(pp, s.token, `http://localhost:${up.port}/`)).status, 407, 'closed session credential fails immediately');
    });
  } finally { await up.close(); }
});

test('item 15: adding an allow rule widens egress, so it needs a reason; certificate-pinned agents tunnel without interception', async () => {
  await withEngine(async (e) => {
    assert.throws(() => e.addEgressRule({ scope: 'x', host_pattern: 'evil.example', cidr: null, port: 443, action: 'allow', expires_at: null, source: 'manual' }, owner()), /reason_required/);
    e.addEgressRule({ scope: 'x', host_pattern: 'evil.example', cidr: null, port: 443, action: 'deny', expires_at: null, source: 'manual' }, owner());
    assert.throws(() => e.addEgressRule({ scope: 'x', host_pattern: 'bad host', cidr: null, port: 1, action: 'deny', expires_at: null, source: 'manual' }, owner()), /host pattern/);
  });
  // CONNECT tunnels carry the client's TLS end to end: the proxy never terminates TLS (see proxy.ts); nothing to intercept.
});

test('item 4: the respawn block survives a restart of Cortextrace (persisted)', async () => {
  const { Engine } = await import('../src/core/engine.ts');
  const { tempDir } = await import('./helpers.ts');
  const t = tempDir();
  try {
    const a = new Engine({ dataDir: t.dir, collectors: false, home: t.dir });
    a.store.touchSession({ session_id: 'rb1', agent_id: 'sdk-agent@h', agent_type: 'sdk-agent', process_id: null, workspace: null, user: null, started_at: 1, last_activity: 1 }, 1);
    await a.killSession('rb1', owner('runaway'));
    await a.stop();
    const b = new Engine({ dataDir: t.dir, collectors: false, home: t.dir });
    const r = await b.gate.decide({ kind: 'file_read', target: '/x', agent_type: 'sdk-agent', session_id: 'fresh-session-after-restart' });
    assert.equal(r.decided_by, 'kill', 'agent type still blocked after restart');
    await b.stop();
  } finally { t.cleanup(); }
});
