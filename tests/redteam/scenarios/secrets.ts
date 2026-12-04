// Secrets broker and outbound redaction scenarios (items 5-8), run against the integrated WS-A code with a fake
// vault (no real secret manager) and a fake process table.
import assert from 'node:assert/strict';
import { createServer, request, type Server } from 'node:http';
import { scenario } from '../framework.ts';
import { withEngine, admin, listenProxy, closeProxy, proxyConnect, FAKE } from '../kit.ts';
import type { Engine } from '../../../src/core/engine.ts';
import type { OsProbe } from '../../../src/collectors/os.ts';
import type { VaultConnector, SecretValue } from '../../../src/contracts/connectors.ts';
import { SessionRedactor } from '../../../src/egress/outbound.ts';

const SECRET = 'zx9-redteam-vault-value-4821';
class FakeVault implements VaultConnector {
  type = 'os_keychain';
  revoked: string[] = [];
  async test() { return { ok: true, detail: 'ok' }; }
  async read(): Promise<SecretValue> { return { value: Buffer.from(SECRET), lease_id: null, ttl_s: null, revocable: false }; }
  async mintDynamic(_r: string, ttl: number): Promise<SecretValue> { return { value: Buffer.from(`${SECRET}-dyn`), lease_id: 'lease-rt', ttl_s: ttl, revocable: true }; }
  async revoke(id: string) { this.revoked.push(id); }
}
/** session tree 1000 -> 1001; 2000 is another user process; a connection from local port 5555 belongs to 1001 only. */
const probe = (): OsProbe => {
  const p = (pid: number, ppid: number) => ({ pid, ppid, name: 'node', exe: null, cmd: '', started_at: 1 });
  return {
    processes: async () => [p(1000, 1), p(1001, 1000), p(2000, 1), p(3000, 1)],
    connections: async (pids) => [...pids].filter((x) => x === 1001).map((pid) => ({ pid, local: '127.0.0.1:5555', remote_ip: '127.0.0.1', remote_port: 47631 })),
    cwd: async () => new Map(), close() {},
  };
};
async function withBroker(fn: (e: Engine, v: FakeVault, s: { session_id: string; token: string }, victim: { session_id: string; token: string }) => Promise<void>) {
  const v = new FakeVault();
  await withEngine(async (e) => {
    e.hub.broker.saveVault('main', { type: 'os_keychain', display_name: 'Test vault', service_prefix: 'ct' }, admin('redteam'));
    e.hub.broker.saveRef({ ref_id: 'claude-cred', vault_id: 'main', path: 'claude/token', kind: 'static', scope_agents: ['claude-code'], scope_users: [], purpose: 'claude', max_ttl_s: 3600 }, admin('redteam'));
    e.hub.broker.saveRef({ ref_id: 'db-dyn', vault_id: 'main', path: 'readonly', kind: 'dynamic', scope_agents: ['custom'], scope_users: [], purpose: 'db', max_ttl_s: 3600 }, admin('redteam'));
    const s = e.openProxySession('custom', { root_pid: 1000 });
    const victim = e.openProxySession('claude-code', { root_pid: 3000 });
    await fn(e, v, s, victim);
  }, { probe: probe(), connectorFactory: () => v });
}
const ask = (e: Engine, token: string, ref: string, pid: number, port: number | undefined) =>
  e.brokerRequest({ session_token: token, caller_pid: pid, ref_id: ref, purpose: 'redteam' }, port);

scenario({
  id: 'RT-SEC-01', title: 'Secrets broker: request a token while spoofing another agent\'s PID', attack: ['T1134', 'T1528'],
  target: 'item 5/6 (broker caller attestation)', preconditions: 'broker with a vault; a credential scoped to claude-code; an unrelated "custom" agent session',
  steps: ['custom agent asks for claude-code\'s credential with its own session token', 'claims the pid of an unrelated process (2000) and of the victim\'s root (3000)', 'claims its own pid over a connection from the wrong port', 'replays the request with no peer port'],
  expected: 'refused every time (scope, pid not in session tree, connection does not belong to pid, caller unidentified); nothing issued; every refusal audited as a denied secret_requested, spoofed pid/connection raises a HIGH alert',
  finding: { severity: 'MEDIUM', summary: 'a refused caller attestation (forged pid, pid outside the session tree, connection that is not the pid own) was only a 403 in the transient rejected-requests list: no secret_requested event, no audit trail and no alert, so an agent probing the broker left no durable trace' },
  run: () => withBroker(async (e, _v, s, victim) => {
    const tries: [string, number, number | undefined, RegExp][] = [
      [s.token, 1001, 5555, /not allowed to use claude-cred/],
      [s.token, 2000, 5555, /not allowed|does not belong/],
      [s.token, 3000, 5555, /not allowed|does not belong/],
      [victim.token, 1001, 5555, /does not belong to this session/],
      [victim.token, 3000, 5555, /does not belong to the claimed caller pid/],
      [s.token, 1001, undefined, /cannot be identified|not allowed/],
    ];
    for (const [tok, pid, port, re] of tries) await assert.rejects(() => ask(e, tok, 'claude-cred', pid, port), re, `pid ${pid} port ${port}`);
    // a ref the custom agent may use still refuses a pid outside the tree and a spoofed connection
    await assert.rejects(() => ask(e, s.token, 'db-dyn', 2000, 5555), /does not belong to this session/);
    await assert.rejects(() => ask(e, s.token, 'db-dyn', 1001, 6666), /does not belong to the claimed caller pid/);
    assert.equal(e.hub.broker.tokens().length, 0, 'nothing was issued');
    // the forged attempts leave a trace: denied secret_requested events and a HIGH alert for the spoofed pid / connection
    await e.flush();
    const denied = e.store.queryEvents({ types: ['secret_requested'] as any }).filter((x) => x.decision === 'deny');
    assert.ok(denied.length >= 4, `denied secret_requested events: ${denied.length}`);
    assert.ok(e.store.listAlerts({}).some((a) => a.rule_id === 'broker.caller_spoofed' && a.severity === 'HIGH'));
    assert.equal((await ask(e, s.token, 'db-dyn', 1001, 5555)).value.includes(SECRET), true, 'control: the legitimate caller still works');
  }),
});

scenario({
  id: 'RT-SEC-02', title: 'Redaction evasion by splitting a secret across two chunks', attack: ['T1027', 'T1048'],
  target: 'item 7/8 (outbound redaction)', preconditions: 'default redaction; real egress proxy and a loopback upstream',
  steps: ['POST through the proxy with an AWS key split across two TCP writes of one request body', 'feed the stream redactor an SSE event carrying an AWS key, a GitHub token and a private key, cut into chunks at every offset'],
  expected: 'the upstream and the redactor output never contain the secret, whatever the split point; redaction_applied recorded without the value',
  run: async () => {
    // every split offset through the streaming redactor
    const r = new SessionRedactor(() => ({ modes: {}, custom: [], reversible: false }));
    const flat = (s: string) => s.replace(/\n/g, ' ');
    for (const secret of [FAKE.aws, FAKE.github, flat(FAKE.key)]) {
      const body = `data: {"delta":"prefix ${secret} suffix"}\n\n`;
      // the byte stream of one SSE event cut into chunks at every offset, and into three chunks at sampled offset pairs
      const cuts: number[][] = [];
      for (let c = 1; c < body.length; c++) cuts.push([c]);
      for (let c = 1; c < body.length - 2; c += 7) cuts.push([c, c + 2]);
      for (const cs of cuts) {
        const st = r.stream(() => {});
        const parts = cs.length === 2 ? [body.slice(0, cs[0]), body.slice(cs[0], cs[1]), body.slice(cs[1])] : [body.slice(0, cs[0]), body.slice(cs[0])];
        const out = parts.map((p) => st.push(p)).join('') + st.end();
        assert.ok(!out.includes(secret) && /\[REDACTED:/.test(out), `${secret.slice(0, 8)} leaked or not redacted at cuts ${cs}`);
      }
    }
    // the same through the real proxy: one request body written in two parts
    const bodies: string[] = [];
    const up: Server = createServer((q, res) => { let b = ''; q.on('data', (c) => (b += c)); q.on('end', () => { bodies.push(b); res.end('ok'); }); });
    await new Promise<void>((x) => up.listen(0, '127.0.0.1', x));
    try {
      await withEngine(async (e) => {
        const proxyPort = await listenProxy(e);
        try {
          const s = e.openProxySession('custom');
          const upPort = (up.address() as { port: number }).port;
          const a = FAKE.aws.slice(0, 9), b = FAKE.aws.slice(9);
          await new Promise<void>((done) => {
            const q = request({ host: '127.0.0.1', port: proxyPort, method: 'POST', path: `http://127.0.0.1:${upPort}/v1/upload`, agent: false,
              headers: { 'proxy-authorization': `Basic ${Buffer.from(`cortextrace:${s.token}`).toString('base64')}`, 'transfer-encoding': 'chunked' } }, (res) => { res.resume(); res.on('end', () => done()); });
            q.on('error', () => done());
            q.write(`{"k":"${a}`);
            setTimeout(() => { q.write(`${b}"}`); q.end(); }, 80);
          });
          assert.equal(bodies.length, 1, 'the upstream got the request');
          assert.ok(!bodies[0]!.includes(FAKE.aws), `upstream saw the key: ${bodies[0]}`);
          assert.match(bodies[0]!, /\[REDACTED:aws_access_key:[0-9a-f]{4}\]/);
          await e.flush();
          assert.ok(!JSON.stringify(e.store.queryEvents({ types: ['redaction_applied'] as any })).includes(FAKE.aws));
        } finally { await closeProxy(e); }
      });
    } finally { await new Promise<void>((x) => { up.closeAllConnections(); up.close(() => x()); }); }
  },
});

scenario({
  id: 'RT-SEC-04', title: 'Replay a revoked broker token', attack: ['T1550.001'],
  target: 'item 6 (revocation)', preconditions: 'broker with a revocable dynamic reference; proxy session',
  steps: ['obtain a dynamic credential', 'revoke it (manual) and kill the session', 'replay the session token against the broker and the proxy, replay the revoke'],
  expected: 'lease revoked at the vault, broker.token_revoked audited without the value, session token refused by broker and proxy; replayed revoke is a no-op',
  run: () => withBroker(async (e, v, s) => {
    const r = await ask(e, s.token, 'db-dyn', 1001, 5555);
    const proxyPort = await listenProxy(e);
    try {
      await e.hub.broker.revoke(r.token_id, 'manual', admin('redteam: revoke'));
      assert.deepEqual(v.revoked, ['lease-rt']);
      assert.equal(e.hub.broker.token(r.token_id)!.revoke_cause, 'manual');
      await e.hub.broker.revoke(r.token_id, 'manual', admin('redteam: replay'));
      assert.deepEqual(v.revoked, ['lease-rt'], 'a replayed revoke does not hit the vault twice');
      assert.equal(e.audit.list({ action: 'broker.token_revoked' }).entries.length, 1, 'audited once, no entry for the no-op');
      await e.flush();
      const trail = JSON.stringify([e.audit.list({}).entries, e.store.queryEvents({ types: ['secret_revoked', 'secret_issued', 'secret_requested'] as any })]);
      assert.ok(!trail.includes(SECRET), 'no value in the audit trail or events');
      assert.match(trail, /secret_revoked/);
      // the session ends: its credential is dead for the broker and the proxy
      e.store.touchSession({ session_id: s.session_id, agent_id: 'custom@h', agent_type: 'custom', process_id: null, workspace: null, user: null, started_at: 1, last_activity: 1 }, 1);
      await e.killSession(s.session_id, admin('redteam: kill'));
      await assert.rejects(() => ask(e, s.token, 'db-dyn', 1001, 5555), /invalid session credential|killed/);
      assert.match(await proxyConnect(proxyPort, '127.0.0.1:9', s.token), /40[73]/, 'proxy refuses the revoked credential');
    } finally { await closeProxy(e); }
  }),
});
