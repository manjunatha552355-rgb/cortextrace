import { test } from 'node:test';
import assert from 'node:assert/strict';
import { createServer as tlsServer } from 'node:tls';
import { readFileSync } from 'node:fs';
import { join } from 'node:path';
import { EVENT_TYPES, makeEvent, type AgentEvent } from '../src/core/schema.ts';
import { toOcsf, validateOcsf, OCSF_CLASS_DEFS, OCSF_OBJECTS, OCSF_AT_LEAST_ONE } from '../src/integrations/ocsf.ts';
import { createExporter, passesFilters, rfc5424, writeOcsfFile } from '../src/integrations/siem.ts';
import { hmacHex } from '../src/integrations/net.ts';
import { fakeVendor, creds, TLS_CERT, TLS_KEY } from './wse-helpers.ts';
import { tempDir, withEngine } from './helpers.ts';

const PAYLOADS: Partial<Record<AgentEvent['event_type'], Record<string, unknown>>> = {
  command_execution: { command: 'git push --force origin main', exit_code: 0 },
  process_exited: { exit_code: 1, name: 'node' },
  file_read: { path: '/repo/.env' }, file_modified: { path: '/repo/src/a.ts', size: 120 }, directory_access: { path: '/repo/src' },
  network_connection_metadata: { host: 'api.openai.com', remote_ip: '1.2.3.4', remote_port: 443, direction: 'outbound' },
  egress_blocked: { host: 'webhook.site', remote_port: 443, reason: 'not allowed', blocked_id: 'b1' },
  mcp_call: { mcp_server: 'github', mcp_tool: 'create_issue', arguments: { token: 'ghp_aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa' } },
  security_detection: { detection_id: 'd1', rule_id: 'cmd.destructive.rm_root', rule_name: 'Recursive delete', reason: 'r', detection_type: 'rule' },
  redaction_applied: { url: 'https://api.openai.com/v1/chat', method: 'POST' },
  authentication_event: { provider: 'okta', outcome: 'failure' },
  mcp_server_discovered: { server_id: 's1', name: 'github' },
};

const sample = (t: AgentEvent['event_type']) => makeEvent({
  event_type: t, source: 'engine', agent_type: 'claude-code', session_id: 's1', process_id: 42, severity: 'HIGH', decision: t === 'egress_blocked' ? 'deny' : 'none',
  attack: t === 'security_detection' ? ['T1485', 'AML.T0048'] : [], payload: PAYLOADS[t] ?? { note: 'x' },
});

test('item 23: every event type maps to a valid OCSF 1.3 record of its frozen class', () => {
  for (const t of EVENT_TYPES) {
    const r = toOcsf(sample(t));
    assert.deepEqual(validateOcsf(r), [], `${t} -> class ${r.class_uid}`);
    assert.equal(r.metadata.version, '1.3.0');
    for (const k of Object.keys(r.unmapped ?? {})) assert.ok(k.startsWith('cortextrace.'));
  }
});

// ---- the published OCSF 1.3.0 schema (scripts/gen-ocsf-fixture.mjs), independent of the tables in src/integrations/ocsf.ts
interface OfficialAttr { type: string; object?: string; array?: boolean; required?: boolean; profile?: string; enum?: Record<string, string> }
interface Official { constraints: { at_least_one?: string[]; just_one?: string[] }; attributes: Record<string, OfficialAttr>; caption?: string; category_uid?: number; category_name?: string }
const OFFICIAL = JSON.parse(readFileSync(join(import.meta.dirname, 'fixtures/ocsf-1.3.0.json'), 'utf8')) as { version: string; classes: Record<string, Official>; objects: Record<string, Official> };

function officialProblems(v: Record<string, any>, def: Official, path: string, profiles: string[]): string[] {
  const out: string[] = [];
  for (const [k, a] of Object.entries(def.attributes)) if (a.required && v[k] == null) out.push(`${path}${k}: required`);
  for (const [kind, keys] of Object.entries(def.constraints)) {
    const n = keys!.filter((k) => v[k] != null).length;
    if (kind === 'at_least_one' ? n < 1 : n !== 1) out.push(`${path}: ${kind} of ${keys}`);
  }
  for (const [k, x] of Object.entries(v)) {
    const a = def.attributes[k];
    if (!a) { out.push(`${path}${k}: not in the published schema`); continue; }
    if (a.profile && !profiles.includes(a.profile)) out.push(`${path}${k}: needs profile ${a.profile}`);
    if (!!a.array !== Array.isArray(x)) { out.push(`${path}${k}: array mismatch`); continue; }
    for (const y of a.array ? x : [x]) {
      if (a.enum && !a.array && !(String(y) in a.enum) && typeof y === 'number') out.push(`${path}${k}: ${y} not in the enum`);
      if (a.type === 'object') {
        if (typeof y !== 'object') out.push(`${path}${k}: expected ${a.object}`);
        else if (OFFICIAL.objects[a.object!]) out.push(...officialProblems(y, OFFICIAL.objects[a.object!]!, `${path}${k}.`, profiles));
      } else if (a.type !== 'json_t') {
        const want = /^(integer|long|float)_t$/.test(a.type) ? 'number' : a.type === 'boolean_t' ? 'boolean' : 'string';
        if (typeof y !== want) out.push(`${path}${k}: ${typeof y}, expected ${a.type}`);
      }
    }
  }
  return out;
}

test('item 23: every mapped record is valid against the published OCSF 1.3.0 schema, with full, empty and partial payloads', () => {
  const variants: [string, Partial<AgentEvent>][] = [
    ['sample', {}], ['empty payload', { payload: {} }], ['no process id', { process_id: null }], ['no process, session or user', { process_id: null, session_id: null, user_id: null, payload: {} }],
    ['user', { user_id: 'u1', device_id: 'd1' }],
    ...['GET', 'POST', 'PATCH', 'PROPFIND'].map((method): [string, Partial<AgentEvent>] => [method, { payload: { method, url: 'https://a.example/x', status_code: 204 } }]),
    ['url that does not parse', { payload: { url: 'not a url' } }],
  ];
  for (const t of EVENT_TYPES) for (const [name, over] of variants) {
    const r = toOcsf({ ...sample(t), ...over } as AgentEvent) as Record<string, any>;
    const def = OFFICIAL.classes[r.class_uid]!;
    assert.deepEqual(officialProblems(r, def, '', r.metadata.profiles ?? []), [], `${t}, ${name}`);
    assert.equal(r.activity_name, def.attributes.activity_id!.enum![r.activity_id], `${t}, ${name}: activity name`);
    assert.deepEqual([r.class_name, r.category_uid, r.category_name], [def.caption, def.category_uid, def.category_name], t);
    // the exporter drops what the built-in validator refuses, so the two must agree
    assert.deepEqual(validateOcsf(r), [], `${t}, ${name}: built-in validator`);
  }
});

test('item 23: the built-in OCSF tables match the published schema', () => {
  const compare = (where: string, ours: Record<string, any>, def: Official) => {
    for (const [k, a] of Object.entries(ours)) {
      const o = def.attributes[k];
      assert.ok(o, `${where}.${k} is not in the published schema`);
      if (typeof a.type === 'object') assert.equal(a.type.object ?? a.type.array, o.object, `${where}.${k}`);
      if (a.enum) assert.deepEqual(a.enum.map(String).sort(), Object.keys(o.enum!).sort(), `${where}.${k} enum`);
      if (o.required) assert.ok(a.required, `${where}.${k} is required`);
    }
  };
  const base = ['activity_id', 'category_uid', 'class_uid', 'metadata', 'severity_id', 'time', 'type_uid'];
  for (const [uid, c] of Object.entries(OCSF_CLASS_DEFS)) {
    const def = OFFICIAL.classes[uid]!;
    assert.deepEqual(Object.fromEntries(Object.entries(c.activities)), def.attributes.activity_id!.enum, c.name);
    compare(c.name, c.attrs, def);
    for (const [k, o] of Object.entries(def.attributes)) if (o.required) assert.ok(base.includes(k) || c.attrs[k]?.required, `${c.name}.${k} is required`);
    assert.deepEqual(OCSF_AT_LEAST_ONE[uid] ?? [], def.constraints.at_least_one ?? [], c.name);
  }
  for (const [name, attrs] of Object.entries(OCSF_OBJECTS)) {
    const def = OFFICIAL.objects[name]!;
    compare(name, attrs, def);
    for (const [k, o] of Object.entries(def.attributes)) if (o.required) assert.ok(attrs[k]?.required, `${name}.${k} is required`);
    // same constraint, limited to the attributes the mapper knows
    assert.deepEqual([...(OCSF_AT_LEAST_ONE[name] ?? [])].sort(), (def.constraints.at_least_one ?? []).filter((k) => k in attrs).sort(), name);
  }
});

test('item 23: the validator refuses invented fields, bad enums, wrong type_uid and missing required attributes', () => {
  const good = toOcsf(sample('command_execution'));
  const bad = (patch: (r: any) => void) => { const r = structuredClone(good) as any; patch(r); return validateOcsf(r); };
  assert.ok(bad((r) => { r.cortextrace_field = 1; }).some((p) => /not an OCSF 1.3 attribute/.test(p)));
  assert.ok(bad((r) => { r.process.secret = 'x'; }).some((p) => /process.secret/.test(p)));
  assert.ok(bad((r) => { r.severity_id = 7; }).length);
  assert.ok(bad((r) => { r.type_uid = 100799; }).some((p) => /type_uid/.test(p)));
  assert.ok(bad((r) => { delete r.process; }).some((p) => /process: required/.test(p)));
  assert.ok(bad((r) => { r.activity_id = 42; r.type_uid = 100742; }).some((p) => /activity_id 42/.test(p)));
  assert.ok(bad((r) => { r.device.type_id = 'laptop'; }).length);
  assert.ok(bad((r) => { r.unmapped = { agent: 'x' }; }).length);
});

test('item 23: redaction applies again before export (no secret value leaves)', () => {
  const r = toOcsf(sample('mcp_call'));
  assert.doesNotMatch(JSON.stringify(r), /ghp_a{30}/);
});

test('item 23: detection findings carry ATT&CK techniques; ATLAS ids stay in unmapped', () => {
  const r = toOcsf(sample('security_detection')) as any;
  assert.equal(r.class_uid, 2004);
  assert.deepEqual(r.finding_info.attacks.map((a: any) => a.technique.uid), ['T1485']);
  assert.deepEqual(r.unmapped['cortextrace.attack'], ['T1485', 'AML.T0048']);
});

test('item 23: filters by severity, event type and INFO sampling', () => {
  const f = { min_severity: 'MEDIUM' as const, info_sample_rate: 1 };
  assert.equal(passesFilters(sample('file_read'), f), true);
  assert.equal(passesFilters({ ...sample('file_read'), severity: 'LOW' }, f), false);
  assert.equal(passesFilters(sample('file_read'), { ...f, event_types: ['command_execution'] }), false);
  const infos = Array.from({ length: 400 }, () => ({ ...sample('file_read'), severity: 'INFO' as const, event_id: crypto.randomUUID() }));
  const kept = infos.filter((e) => passesFilters(e, { min_severity: 'INFO', info_sample_rate: 0.25 })).length;
  assert.ok(kept > 50 && kept < 150, `sampled ${kept}/400`);
});

test('item 23: Splunk HEC receives OCSF events with the documented request shape', async () => {
  const v = await fakeVendor((s) => (s.path === '/services/collector/event' ? { json: { text: 'Success', code: 0 } } : undefined));
  try {
    const x = createExporter({ type: 'splunk_hec', url: 'https://splunk.corp:8088', index: 'ct', credential_ref: 'env:HEC', filters: {} }, { fetch: v.fetch, credentials: creds({ 'env:HEC': 'hec-token' }) });
    assert.equal((await x.test()).ok, true);
    const recs = [toOcsf(sample('command_execution')), toOcsf(sample('file_read'))];
    assert.deepEqual(await x.send(recs), { accepted: 2, failed: [] });
    const last = v.seen.at(-1)!;
    assert.equal(last.headers.authorization, 'Splunk hec-token');
    const lines = last.body.split('\n').map((l) => JSON.parse(l));
    assert.equal(lines.length, 2);
    assert.equal(lines[0].sourcetype, 'ocsf');
    assert.equal(lines[0].index, 'ct');
    assert.equal(lines[0].event.class_uid, 1007);
  } finally { await v.close(); }
});

test('item 23: Splunk 503 is retryable, 403 is not, and test() gives a fix hint', async () => {
  let status = 503;
  const v = await fakeVendor(() => ({ status, json: { text: 'no', code: 9 } }));
  try {
    const x = createExporter({ type: 'splunk_hec', url: 'https://splunk.corp:8088', index: null, credential_ref: 'env:HEC', filters: {} }, { fetch: v.fetch, credentials: creds({ 'env:HEC': 't' }) });
    const r = await x.send([toOcsf(sample('file_read'))]);
    assert.equal(r.failed[0]!.retryable, true);
    status = 403;
    assert.equal((await x.send([toOcsf(sample('file_read'))])).failed[0]!.retryable, false);
    const t = await x.test();
    assert.equal(t.ok, false);
    assert.match(t.detail, /scope or permission/);
  } finally { await v.close(); }
});

test('item 23: Elastic bulk reports per-record failures; 409 (replay) counts as delivered', async () => {
  const v = await fakeVendor((s) => {
    if (s.path === '/_bulk') {
      const n = s.body.trim().split('\n').length / 2;
      return { json: { errors: true, items: Array.from({ length: n }, (_, i) => ({ create: { status: i === 0 ? 201 : i === 1 ? 409 : 429, error: i === 2 ? { type: 'es_rejected_execution_exception' } : undefined } })) } };
    }
    return { json: { version: { number: '8.15.0' } } };
  });
  try {
    const x = createExporter({ type: 'elastic', url: 'https://es.corp:9200', index: 'ocsf-ct', credential_ref: 'env:ES', filters: {} }, { fetch: v.fetch, credentials: creds({ 'env:ES': 'k' }) });
    assert.match((await x.test()).detail, /8.15.0/);
    const r = await x.send([1, 2, 3].map(() => toOcsf(sample('file_read'))));
    assert.equal(r.accepted, 2);
    assert.deepEqual(r.failed.map((f) => [f.index, f.retryable]), [[2, true]]);
    const bulk = v.seen.find((s) => s.path === '/_bulk')!;
    assert.equal(bulk.headers.authorization, 'ApiKey k');
    assert.equal(JSON.parse(bulk.body.split('\n')[0]!).create._index, 'ocsf-ct');
  } finally { await v.close(); }
});

test('item 23: Sentinel uses an Entra client-credentials token and the DCR stream URL', async () => {
  const v = await fakeVendor((s) => {
    if (s.host === 'login.microsoftonline.com') return { json: { access_token: 'aad-token', expires_in: 3600 } };
    if (s.path.startsWith('/dataCollectionRules/dcr-abc/streams/Custom-Cortextrace')) return { status: 204 };
    return undefined;
  });
  try {
    const x = createExporter({ type: 'sentinel', dce_url: 'https://ct-dce.westeurope-1.ingest.monitor.azure.com', dcr_immutable_id: 'dcr-abc', stream_name: 'Custom-Cortextrace', tenant_id: 'tid', client_id: 'cid', credential_ref: 'env:S', filters: {} }, { fetch: v.fetch, credentials: creds({ 'env:S': 'secret' }) });
    assert.deepEqual(await x.send([toOcsf(sample('file_read'))]), { accepted: 1, failed: [] });
    const tok = v.seen.find((s) => s.host === 'login.microsoftonline.com')!;
    assert.equal(tok.path, '/tid/oauth2/v2.0/token');
    assert.match(tok.body, /scope=https%3A%2F%2Fmonitor.azure.com%2F%2F.default/);
    const post = v.seen.at(-1)!;
    assert.match(post.path, /api-version=2023-01-01/);
    assert.equal(post.headers.authorization, 'Bearer aad-token');
    assert.ok(JSON.parse(post.body)[0].TimeGenerated);
  } finally { await v.close(); }
});

test('item 23: webhook is signed with HMAC over timestamp and body', async () => {
  const v = await fakeVendor(() => ({ status: 200, json: {} }));
  try {
    const x = createExporter({ type: 'webhook', url: 'https://hooks.corp/ct', hmac_ref: 'env:W', filters: {} }, { fetch: v.fetch, credentials: creds({ 'env:W': 'whsec' }) });
    await x.send([toOcsf(sample('file_read'))]);
    const s = v.seen[0]!;
    assert.equal(s.headers['x-cortextrace-signature'], `v1=${hmacHex('whsec', `${s.headers['x-cortextrace-timestamp']}.${s.body}`)}`);
  } finally { await v.close(); }
});

test('item 23: syslog RFC 5424 over TLS with octet-counting framing; an untrusted certificate is refused', async () => {
  const got: string[] = [];
  const srv = tlsServer({ key: TLS_KEY, cert: TLS_CERT }, (sock) => { let buf = ''; sock.on('data', (d) => { buf += d; }); sock.on('end', () => got.push(buf)); });
  await new Promise<void>((r) => srv.listen(0, '127.0.0.1', () => r()));
  const port = (srv.address() as { port: number }).port;
  try {
    const rec = toOcsf(sample('command_execution'));
    const ok = createExporter({ type: 'syslog', host: 'localhost', port, transport: 'tls', ca_ref: 'env:CA', filters: {} }, { fetch: globalThis.fetch, credentials: creds({ 'env:CA': TLS_CERT }) });
    assert.deepEqual(await ok.send([rec]), { accepted: 1, failed: [] });
    await new Promise((r) => setTimeout(r, 50));
    const frame = got.at(-1)!;
    const msg = rfc5424(rec);
    assert.equal(frame, `${Buffer.byteLength(msg)} ${msg}`);
    assert.match(msg, /^<131>1 \S+ - cortextrace - 1007 - \{/); // local0.err for HIGH
    const untrusted = createExporter({ type: 'syslog', host: 'localhost', port, transport: 'tls', ca_ref: null, filters: {} }, { fetch: globalThis.fetch, credentials: creds({}) });
    const r = await untrusted.send([rec]);
    assert.equal(r.accepted, 0);
    assert.equal(r.failed[0]!.retryable, false);
  } finally { srv.close(); }
});

test('item 23: unsupported destination types say so; http URLs are refused by the config schema', () => {
  assert.throws(() => createExporter({ type: 'kafka', brokers: ['k:9093'], topic: 't', sasl: 'mtls', credential_ref: 'env:K', filters: {} }, { fetch, credentials: creds({}) }), /not available in this build/);
  assert.throws(() => createExporter({ type: 'splunk_hec', url: 'http://splunk:8088', index: null, credential_ref: 'env:H', filters: {} }, { fetch, credentials: creds({}) }));
});

test('item 23: file export writes valid OCSF JSONL', async () => {
  const { dir, cleanup } = tempDir();
  try {
    const file = join(dir, 'out.jsonl');
    const r = await writeOcsfFile(EVENT_TYPES.map(sample), file);
    assert.equal(r.written, EVENT_TYPES.length);
    for (const line of readFileSync(file, 'utf8').trim().split('\n')) assert.deepEqual(validateOcsf(JSON.parse(line)), []);
  } finally { cleanup(); }
});

test('item 23: pipeline delivers at-least-once, retries, dead-letters non-retryable failures and replays', async () => {
  let mode: 'ok' | 'down' | 'reject' = 'down';
  const v = await fakeVendor(() => (mode === 'ok' ? { json: { text: 'Success' } } : mode === 'down' ? { status: 503, json: {} } : { status: 400, json: { text: 'bad' } }));
  try {
    await withEngine(async (e) => {
      e.connectors.deps.fetch = v.fetch;
      e.connectors.deps.credentials = creds({ 'env:HEC': 't' });
      const d = e.connectors.exports.save({ name: 'Splunk', config: { type: 'splunk_hec', url: 'https://splunk.corp:8088', index: null, credential_ref: 'env:HEC', filters: { min_severity: 'INFO' } } }, 'test');
      e.ingestApiEvents([{ event_type: 'command_execution', agent_type: 'claude-code', payload: { command: 'ls' } }, { event_type: 'file_read', agent_type: 'claude-code', payload: { path: '/a' } }]);
      await e.flush();
      await e.connectors.exports.pump();
      let row = e.connectors.exports.get(d.id)!;
      assert.equal(row.status, 'failing');
      assert.equal(row.sent_total, 0, 'nothing acknowledged while the destination is down');
      mode = 'ok';
      (e.connectors.exports as any).backoff.clear();
      await e.connectors.exports.pump();
      row = e.connectors.exports.get(d.id)!;
      assert.equal(row.status, 'ok');
      assert.equal(row.sent_total, 2);
      assert.equal(row.lag_s, 0);
      // replay resends the window
      e.connectors.exports.replay(d.id, 0);
      await e.connectors.exports.pump();
      assert.equal(e.connectors.exports.get(d.id)!.sent_total, 4);
      // a non-retryable rejection goes to the DLQ and the cursor moves on
      mode = 'reject';
      e.ingestApiEvents([{ event_type: 'file_read', agent_type: 'claude-code', payload: { path: '/b' } }]);
      await e.flush();
      await e.connectors.exports.pump();
      assert.equal(e.connectors.exports.dlq(d.id).length, 1);
      mode = 'ok';
      const retried = await e.connectors.exports.retryDlq(d.id);
      assert.equal(retried.accepted, 1);
      assert.equal(e.connectors.exports.dlq(d.id).length, 0);
    });
  } finally { await v.close(); }
});
