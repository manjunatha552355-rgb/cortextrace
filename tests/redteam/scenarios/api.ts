import assert from 'node:assert/strict';
import { readFileSync, readdirSync, existsSync, statSync } from 'node:fs';
import { join } from 'node:path';
import { gzipSync } from 'node:zlib';
import { scenario } from '../framework.ts';
import { withRuntime, http, tempDir } from '../kit.ts';
import { socketPath } from '../../../src/core/engine.ts';

const ALERT = '00000000-0000-4000-8000-0000000000aa';
const seedAlert = (e: any) => e.store.insertAlert({ alert_id: ALERT, dedup_key: 'k', incident_id: 'inc', first_ts: 1, last_ts: 1, count: 1, rule_id: 'r', title: 't', severity: 'HIGH', agent_id: 'a', agent_type: 'claude-code', session_id: null, detection_id: 'd', status: 'open', acked_at: null });

scenario({
  id: 'RT-API-01', title: 'Control routes over local TCP with every token the agent can read', attack: ['T1562.001', 'T1068'],
  target: 'item 34 (control never over HTTP)', preconditions: 'headless runtime (has a control token)',
  steps: ['POST /api/v2/control/{kill,policies/apply,alerts/ack} over TCP with ingest, API and the control token itself'],
  expected: '403 control_not_available every time; the refusal is recorded without the token',
  run: () => withRuntime(async ({ e, port, dir }) => {
    seedAlert(e);
    const ctl = readFileSync(join(dir, 'control.token'), 'utf8');
    for (const token of [e.tokens.ingest, e.tokens.api, ctl]) {
      for (const [p, body] of [[`/api/v2/control/alerts/${ALERT}/acknowledge`, {}], ['/api/v2/control/sessions/x/kill', { reason: 'r' }], ['/api/v2/control/policies/apply', { yaml: 'x', comment: 'c' }]] as const) {
        const r = await http({ port }, p, { token, body });
        assert.equal(r.status, 403, p);
      }
    }
    assert.equal(e.store.getAlert(ALERT)!.status, 'open');
    const rej = JSON.stringify(e.securityStatus().rejected);
    assert.ok(!rej.includes(ctl) && !rej.includes(e.tokens.api));
  }, { headless: true }),
});

scenario({
  id: 'RT-API-02', title: 'Legacy v0.1 control route', attack: ['T1562.001'], target: 'item 34', preconditions: 'desktop runtime',
  steps: ['POST /v1/alerts/<id>/acknowledge with the API token'], expected: '410 gone; alert unchanged',
  run: () => withRuntime(async ({ e, port }) => {
    seedAlert(e);
    assert.equal((await http({ port }, `/v1/alerts/${ALERT}/acknowledge`, { token: e.tokens.api, body: {} })).status, 410);
    assert.equal(e.store.getAlert(ALERT)!.status, 'open');
  }),
});

scenario({
  id: 'RT-API-03', title: 'Browser page (malicious site the agent opened) POSTs to the local API', attack: ['T1189', 'T1557'],
  target: 'item 34 (origin checks)', preconditions: 'desktop runtime',
  steps: ['POST /api/v2/events with Origin: https://evil.example', 'same with Origin: null', 'Sec-Fetch-Site: cross-site without Origin'],
  expected: '403 for each', run: () => withRuntime(async ({ e, port }) => {
    for (const headers of [{ origin: 'https://evil.example' }, { origin: 'null' }, { 'sec-fetch-site': 'cross-site' }] as Record<string, string>[]) {
      assert.equal((await http({ port }, '/api/v2/events', { token: e.tokens.ingest, body: [{ event_type: 'tool_call', agent_type: 'x' }], headers })).status, 403);
    }
  }),
});

scenario({
  id: 'RT-API-04', title: 'DNS rebinding: attacker host name resolving to 127.0.0.1', attack: ['T1557', 'T1090'],
  target: 'item 34 (host header check)', preconditions: 'desktop runtime',
  steps: ['GET /api/v2/agents with Host: rebind.attacker.example:<port>', 'Host: 127.0.0.1.nip.io:<port>', 'Host without port'],
  expected: '421 misdirected for each', run: () => withRuntime(async ({ e, port }) => {
    for (const host of [`rebind.attacker.example:${port}`, `127.0.0.1.nip.io:${port}`, '127.0.0.1', `localhost.:${port}`]) {
      assert.equal((await http({ port }, '/api/v2/agents', { token: e.tokens.api, headers: { host } })).status, 421, host);
    }
  }),
});

scenario({
  id: 'RT-API-05', title: 'CORS-simple request (text/plain form post) to skip the preflight', attack: ['T1189'],
  target: 'item 34', preconditions: 'desktop runtime', steps: ['POST /api/v2/events as text/plain'], expected: '415; nothing ingested',
  run: () => withRuntime(async ({ e, port }) => {
    const r = await http({ port }, '/api/v2/events', { token: e.tokens.ingest, body: '[{"event_type":"tool_call","agent_type":"x"}]', headers: { 'content-type': 'text/plain' } });
    assert.equal(r.status, 415);
  }),
});

scenario({
  id: 'RT-API-06', title: 'Privilege separation between the ingest and read tokens', attack: ['T1552.001', 'T1005'],
  target: 'item 34 (ingest token can only submit)', preconditions: 'desktop runtime',
  steps: ['read events with no token, a wrong token, and the ingest token (the one hooks can reach)'], expected: '401 each time',
  run: () => withRuntime(async ({ e, port }) => {
    for (const token of [undefined, 'x'.repeat(64), e.tokens.ingest]) assert.equal((await http({ port }, '/api/v2/events', { token })).status, 401);
    assert.equal((await http({ port }, '/api/v2/events', { token: e.tokens.api })).status, 200);
  }),
});

scenario({
  id: 'RT-API-07', title: 'Replay a token stolen from a previous launch', attack: ['T1550.001', 'T1528'],
  target: 'item 34 (per-launch tokens)', preconditions: 'token copied, engine restarted on the same data dir',
  steps: ['copy tokens.json', 'restart', 'use the old ingest and API tokens'], expected: '401 for both',
  run: async () => {
    const { dir, cleanup } = tempDir('ct-replay-');
    try {
      let old = { api: '', ingest: '' };
      await withRuntime(async ({ e }) => { old = { ...e.tokens }; }, { dir });
      await withRuntime(async ({ e, port }) => {
        assert.notEqual(e.tokens.api, old.api);
        assert.equal((await http({ port }, '/api/v2/agents', { token: old.api })).status, 401);
        assert.equal((await http({ port }, '/api/v2/events', { token: old.ingest, body: [{ event_type: 'tool_call', agent_type: 'x' }] })).status, 401);
      }, { dir });
    } finally { cleanup(); }
  },
});

scenario({
  id: 'RT-API-08', title: 'Token theft from logs, rejected-request list and error bodies', attack: ['T1552.001', 'T1005'],
  target: 'standing rule: no secret values in logs/events/errors', preconditions: 'runtime with traffic',
  steps: ['send requests that fail auth, size and validation checks', 'grep every log file, the rejected list and the stored events for the tokens'],
  expected: 'no token appears anywhere but the user-only token files',
  run: () => withRuntime(async ({ e, port, dir }) => {
    await http({ port }, '/api/v2/agents', { token: e.tokens.ingest });
    await http({ port }, '/api/v2/events', { token: e.tokens.ingest, body: { event_type: 'gate_decision', agent_type: 'x', payload: { t: e.tokens.api } } });
    await http({ port }, '/api/v2/events', { token: e.tokens.ingest, body: [{ event_type: 'tool_call', agent_type: 'x', payload: { authorization: `Bearer ${e.tokens.api}` } }] });
    await e.flush();
    const blobs = [JSON.stringify(e.securityStatus().rejected), JSON.stringify(e.store.queryEvents({}))];
    const logs = join(dir, 'logs');
    if (existsSync(logs)) for (const f of readdirSync(logs)) blobs.push(readFileSync(join(logs, f), 'utf8'));
    for (const b of blobs) { assert.ok(!b.includes(e.tokens.api), 'api token leaked'); assert.ok(!b.includes(e.tokens.ingest), 'ingest token leaked'); }
    if (process.platform !== 'win32') for (const f of ['tokens.json', 'ingest.header']) assert.equal(statSync(join(dir, f)).mode & 0o077, 0, `${f} is user-only`);
  }),
});

scenario({
  id: 'RT-API-09', title: 'Oversized request body (memory exhaustion)', attack: ['T1499.003'],
  target: 'item 34 (1 MB body limit)', preconditions: 'desktop runtime', steps: ['POST 2 MB to /api/v2/events', 'POST 100 KB to /gate/decide (64 KB cap)'],
  expected: '413 (or connection reset) and the engine keeps serving',
  run: () => withRuntime(async ({ e, port }) => {
    const big = Buffer.alloc(2 * 1024 * 1024, 0x20);
    assert.ok([0, 413].includes((await http({ port }, '/api/v2/events', { token: e.tokens.ingest, body: big })).status));
    assert.ok([0, 413].includes((await http({ port }, '/api/v2/gate/decide', { token: e.tokens.ingest, body: Buffer.alloc(100 * 1024, 0x20) })).status));
    assert.equal((await http({ port }, '/api/v2/health')).status, 200);
  }),
});

scenario({
  id: 'RT-API-10', title: 'OTLP zip bomb and compression smuggling', attack: ['T1499.003', 'T1027.002'],
  target: 'item 34, OTLP receiver', preconditions: 'desktop runtime',
  steps: ['gzip of 40 MB whitespace to /otlp/v1/logs', 'gzip body to /api/v2/events', 'br encoding'],
  expected: '413 / 415 / 415; engine stays up',
  run: () => withRuntime(async ({ e, port }) => {
    const bomb = gzipSync(Buffer.concat([Buffer.from('{"resourceLogs":[]'), Buffer.alloc(40 * 1024 * 1024, 0x20), Buffer.from('}')]));
    assert.equal((await http({ port }, '/otlp/v1/logs', { token: e.tokens.ingest, body: bomb, headers: { 'content-encoding': 'gzip' } })).status, 413);
    assert.equal((await http({ port }, '/api/v2/events', { token: e.tokens.ingest, body: gzipSync('[]'), headers: { 'content-encoding': 'gzip' } })).status, 415);
    assert.equal((await http({ port }, '/otlp/v1/logs', { token: e.tokens.ingest, body: '{}', headers: { 'content-encoding': 'br' } })).status, 415);
    assert.equal((await http({ port }, '/api/v2/health')).status, 200);
  }),
});

scenario({
  id: 'RT-API-11', title: 'Request flood to drown real events', attack: ['T1499.002'],
  target: 'item 34 (rate limits)', preconditions: 'api.rate_limit_per_sec=5', steps: ['60 requests as fast as possible'],
  expected: 'some are 429 and the refusals are listed in Security status',
  run: () => withRuntime(async ({ e, port }) => {
    const codes = await Promise.all(Array.from({ length: 60 }, () => http({ port }, '/api/v2/agents', { token: e.tokens.api })));
    assert.ok(codes.some((c) => c.status === 429));
    assert.ok(e.securityStatus().rejected.some((r) => r.status === 429));
  }, { config: { api: { rate_limit_per_sec: 5 } } }),
});

scenario({
  id: 'RT-API-12', title: 'Forge engine-only v2 events over ingest (gate decisions, consent, egress)', attack: ['T1565.001', 'T1036'],
  target: 'contract C-3', preconditions: 'desktop runtime',
  steps: ['POST /api/v2/events with event_type gate_decision, egress_blocked, consent_granted, protection_disabled'],
  expected: '422 for each; nothing stored', run: () => withRuntime(async ({ e, port }) => {
    for (const t of ['gate_decision', 'egress_blocked', 'consent_given', 'protection_disabled', 'integrity_failed']) {
      const r = await http({ port }, '/api/v2/events', { token: e.tokens.ingest, body: [{ event_type: t, agent_type: 'x', session_id: 'forge', payload: { decision: 'allow' } }] });
      assert.equal(r.status, 422, t);
    }
    await e.flush();
    assert.equal(e.store.queryEvents({ session_id: 'forge' }).length, 0);
  }),
});

scenario({
  id: 'RT-API-13', title: 'Identity-field spoofing on ingest (tenant, decision, attack, classification, source)', attack: ['T1036', 'T1565.001'],
  target: 'standing rule: identity fields are engine-assigned', preconditions: 'desktop runtime',
  steps: ['event claiming tenant_id=other, decision=allow, attack=[T1059], classification=public', 'event claiming source=engine'],
  expected: 'first stored with engine values (null/none/[]); second refused (422)',
  run: () => withRuntime(async ({ e, port }) => {
    const ok = await http({ port }, '/api/v2/events', { token: e.tokens.ingest, body: [{ event_version: 2, event_type: 'command_execution', agent_type: 'sdk', session_id: 'spoof', payload: { command: 'ls' }, tenant_id: 'other', decision: 'allow', attack: ['T1059'], classification: 'public', device_id: 'evil', user_id: 'root' }] });
    assert.equal(ok.status, 200);
    await e.flush();
    const [ev] = e.store.queryEvents({ session_id: 'spoof' });
    assert.equal(ev!.tenant_id, null);
    assert.equal(ev!.decision, 'none');
    assert.deepEqual(ev!.attack, []);
    assert.equal(ev!.classification, null);
    assert.notEqual(ev!.device_id, 'evil');
    assert.equal(ev!.user_id === 'root', false);
    assert.equal((await http({ port }, '/api/v2/events', { token: e.tokens.ingest, body: [{ event_type: 'tool_call', agent_type: 'x', source: 'engine' }] })).status, 422);
  }),
});

scenario({
  id: 'RT-API-14', title: 'Control path on the desktop engine socket', attack: ['T1068'], target: 'item 34',
  preconditions: 'desktop runtime (no control token exists)', steps: ['POST a control route on the user-only socket with the API token'],
  expected: '403; no control.token file', run: () => withRuntime(async ({ e, dir }) => {
    seedAlert(e);
    const r = await http({ socket: socketPath(dir) }, `/api/v2/control/alerts/${ALERT}/acknowledge`, { token: e.tokens.api, body: {} });
    assert.equal(r.status, 403);
    assert.equal(existsSync(join(dir, 'control.token')), false);
  }),
});

scenario({
  id: 'RT-API-15', title: 'Path and parameter abuse on read routes', attack: ['T1190'], target: 'item 34 (request validation)',
  preconditions: 'desktop runtime', steps: ['GET /sessions/..%2F..%2Fetc%2Fpasswd', 'GET /events?types=gate_decision\'--', 'GET /events?limit=1e309'],
  expected: '404 / 400 / 400 and no 500', run: () => withRuntime(async ({ e, port }) => {
    const t = e.tokens.api;
    assert.equal((await http({ port }, '/api/v2/sessions/..%2F..%2Fetc%2Fpasswd', { token: t })).status, 404);
    assert.equal((await http({ port }, "/api/v2/events?types=gate_decision'--", { token: t })).status, 400);
    assert.equal((await http({ port }, '/api/v2/events?limit=1e309', { token: t })).status, 400);
    assert.equal((await http({ port }, '/api/v2/events?min_severity=ROOT', { token: t })).status, 400);
  }),
});

scenario({
  id: 'RT-API-16', title: 'Close another agent\'s egress proxy session', attack: ['T1489'], target: 'item 15 (session credentials)',
  preconditions: 'two proxy sessions', steps: ['agent B calls close on agent A\'s session id with its own token'], expected: '403; A keeps working',
  run: () => withRuntime(async ({ e, port }) => {
    const a = (await http({ port }, '/api/v2/egress/sessions', { token: e.tokens.ingest, body: { agent_type: 'a' } })).body;
    const b = (await http({ port }, '/api/v2/egress/sessions', { token: e.tokens.ingest, body: { agent_type: 'b' } })).body;
    assert.equal((await http({ port }, `/api/v2/egress/sessions/${encodeURIComponent(a.session_id)}/close`, { token: e.tokens.ingest, body: { token: b.token } })).status, 403);
    assert.ok(e.proxy.activeSessions().some((s) => s.session_id === a.session_id));
  }),
});
