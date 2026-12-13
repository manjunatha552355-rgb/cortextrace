import { test } from 'node:test';
import assert from 'node:assert/strict';
import { mkdirSync, readFileSync, writeFileSync, readdirSync } from 'node:fs';
import { join } from 'node:path';
import { makeEvent, upgradeEvent, SCHEMA_VERSION } from '../src/core/schema.ts';
import { defaultConfig, configSchema, weakenings, checkChange } from '../src/core/config.ts';
import { configDiff } from '../src/core/governance.ts';
import { hookCommand, isStaleHook, curlProblem, parseCurlVersion, curlVersionOutput, hookOwnership } from '../src/adapters/builtin.ts';
import { DatabaseSync } from 'node:sqlite';
import { Store, MIGRATIONS } from '../src/storage/db.ts';
import { withEngine, tempDir } from './helpers.ts';

test('schema v2: new events are version 2; v1 rows upgrade on read with v2 fields null; newer versions are refused', () => {
  assert.equal(SCHEMA_VERSION, 2);
  const e = makeEvent({ event_type: 'gate_decision', source: 'engine', decision: 'deny', attack: ['T1059.004', 'AML.T0051'] });
  assert.equal(e.event_version, 2);
  assert.equal(upgradeEvent({ ...e }).decision, 'deny');
  const { tenant_id, device_id, user_id, classification, decision, attack, ...v1 } = e;
  const up = upgradeEvent({ ...v1, event_version: 1 });
  assert.equal(up.event_version, 2);
  assert.deepEqual([up.tenant_id, up.device_id, up.user_id, up.classification, up.decision, up.attack], [null, null, null, null, 'none', []]);
  assert.throws(() => upgradeEvent({ ...e, event_version: 3 }), /newer/);
  assert.throws(() => upgradeEvent({ ...e, attack: ['not-a-technique'] }));
});

test('migration: a v0.1 database keeps its events readable after upgrading to the v2 schema', () => {
  const t = tempDir('ct-mig-');
  try {
    mkdirSync(t.dir, { recursive: true });
    const file = join(t.dir, 'cortextrace.db');
    // Build the database exactly as v0.1 did: migration 1 only, user_version 1, a v1 row.
    const v01 = new DatabaseSync(file);
    v01.exec(MIGRATIONS[0]!);
    v01.exec('PRAGMA user_version=1');
    v01.prepare(`INSERT INTO events (event_id,event_version,ts,host_id,agent_id,agent_type,session_id,event_type,source,fidelity,severity,risk_score,labels,payload)
      VALUES ('old-1',1,1000,'h','claude-code@h','claude-code','s1','tool_call','hook','observed',0,0,'[]','{"tool_name":"Read"}')`).run();
    v01.close();
    const s = new Store(file);
    const [e] = s.queryEvents({});
    assert.equal(e!.event_id, 'old-1');
    assert.equal(e!.event_version, 2, 'upgraded on read');
    assert.equal(e!.decision, 'none');
    assert.equal((s.db.prepare('SELECT event_version FROM events').get() as any).event_version, 1, 'stored row is not rewritten');
    assert.equal(Number((s.db.prepare('PRAGMA user_version').get() as any).user_version), MIGRATIONS.length);
    s.close();
  } finally { t.cleanup(); }
});

test('hook commands read the token from a file (curl -H @file) and stale v0.1 hooks are recognised', () => {
  const ctx = { apiBase: 'http://127.0.0.1:47631', ingestHeaderFile: 'C:\\Users\\me\\AppData\\Roaming\\Cortextrace\\ingest.header', otlpBase: '', unixSocket: null };
  const cmd = hookCommand(ctx, 'claude-code', 'PreToolUse');
  assert.ok(cmd.includes('-H @"C:/Users/me/AppData/Roaming/Cortextrace/ingest.header"'));
  assert.ok(!cmd.includes('Bearer'));
  assert.ok(cmd.includes('/api/v2/hooks/claude-code/PreToolUse?src=cortextrace'));
  assert.equal(isStaleHook(cmd, ctx), false);
  const v01 = 'curl.exe -sS -m 3 -X POST -H "Content-Type: application/json" -H "Authorization: Bearer abc" --data-binary "@-" "http://127.0.0.1:47631/v1/hooks/claude-code/PreToolUse?src=cortextrace"';
  assert.equal(isStaleHook(v01, ctx), true);
  assert.equal(isStaleHook('my-own-hook --flag', ctx), false, 'user hooks are never ours');
  assert.equal(isStaleHook(hookCommand({ ...ctx, apiBase: 'http://127.0.0.1:50000' }, 'cursor', 'x'), ctx), true, 'port change');
});

test('curl version check: 7.55+ required, clear message otherwise', () => {
  assert.deepEqual(parseCurlVersion('curl 8.18.0 (x86_64-w64-mingw32) libcurl/8.18.0'), [8, 18]);
  assert.equal(curlProblem('curl 7.55.0 (x86_64-pc-linux-gnu)'), null);
  assert.match(curlProblem('curl 7.54.1 (x86_64-apple-darwin)')!, /7\.55 or newer.*Found curl 7\.54/);
  assert.match(curlProblem(null)!, /not found/);
  assert.equal(curlProblem(undefined), null, 'slow to answer is not missing');
  assert.equal(curlVersionOutput(process.execPath, ['-e', 'setTimeout(() => {}, 20000)'], 100), undefined);
  assert.equal(curlVersionOutput('no-such-curl'), null);
});

test('weakening changes are identified; humans need admin + reason, system changes do not', () => {
  const a = defaultConfig();
  const b = configSchema.parse({
    ...a, monitoring: { ...a.monitoring, paused: true }, detection: { ...a.detection, disabled_rules: ['x'], network_allowlist: [...a.detection.network_allowlist, '*.evil.example'] },
    retention: { ...a.retention, days: 7 }, api: { ...a.api, tcp_enabled: true }, privacy: { ...a.privacy, prompts: 'full' },
  });
  const w = weakenings(a, b);
  for (const expected of ['pause monitoring', 'disable detection rules', 'widen the network allowlist', 'delete evidence sooner', 'store more prompt text']) assert.ok(w.includes(expected), expected);
  assert.deepEqual(weakenings(b, a).filter((x) => x !== 'open the TCP API'), [], 'reverting is not weakening');
  assert.deepEqual(weakenings(a, configSchema.parse({ ...a, ui: { ...a.ui, theme: 'dark' } })), []);
  const userCtx = (role: string | null, reason?: string) => ({ actor: { type: 'user' as const, id: 'u', role, via: 'desktop' }, reason });
  assert.throws(() => checkChange(userCtx('admin'), w), /reason_required/);
  assert.throws(() => checkChange(userCtx('analyst', 'r'), w), /admin_required/);
  assert.doesNotThrow(() => checkChange(userCtx('admin', 'maintenance'), w));
  assert.doesNotThrow(() => checkChange({ actor: { type: 'system', id: 'cortextrace', role: null, via: 'engine' } }, w));
  assert.deepEqual(Object.keys(configDiff({ a: { b: 1, c: [1] } }, { a: { b: 2, c: [1] } })), ['a.b']);
});

const V01_HOOK = 'curl -sS -m 3 -X POST -H "Content-Type: application/json" -H "Authorization: Bearer v01token" --data-binary "@-" "http://127.0.0.1:47631/v1/hooks/claude-code/PreToolUse?src=cortextrace"';

test('hook ownership: v0.1 literal-token hooks belong to the default data dir only; other instances\' hooks are foreign', () => {
  const t = tempDir('ct-own-');
  try {
    mkdirSync(t.dir, { recursive: true });
    const file = join(t.dir, 'settings.json');
    const ctx = { apiBase: 'http://127.0.0.1:47631', ingestHeaderFile: join(t.dir, 'ingest.header'), otlpBase: '', unixSocket: null };
    writeFileSync(file, JSON.stringify({ hooks: { a: [{ hooks: [{ command: V01_HOOK }] }] } }));
    assert.deepEqual(hookOwnership(file, ctx, true), { stale: 1, foreign: 0 }, 'default data dir upgrades v0.1 hooks');
    assert.deepEqual(hookOwnership(file, ctx, false), { stale: 0, foreign: 1 }, 'a test or second data dir leaves them alone');
    const other = hookCommand({ ...ctx, ingestHeaderFile: '/tmp/ct-e2e-home-x/ingest.header', apiBase: 'http://127.0.0.1:34189' }, 'claude-code', 'Stop');
    writeFileSync(file, JSON.stringify({ hooks: { a: [{ hooks: [{ command: other }] }] } }));
    assert.deepEqual(hookOwnership(file, ctx, true), { stale: 0, foreign: 1 }, 'hooks of another instance are never ours');
  } finally { t.cleanup(); }
});

test('startup refresh never rewrites hooks it does not own (regression: e2e rewrote real agent configs)', async () => {
  await withEngine(async (e) => {
    const dir = join(e.home, '.claude');
    mkdirSync(dir, { recursive: true });
    const file = join(dir, 'settings.json');
    const original = JSON.stringify({ hooks: { PreToolUse: [{ matcher: '*', hooks: [{ type: 'command', command: V01_HOOK }] }] } });
    writeFileSync(file, original);
    e.refreshHooks(); // withEngine uses a temp data dir, so v0.1 hooks belong to someone else
    assert.equal(readFileSync(file, 'utf8'), original);
    assert.equal(e.audit.list({ action: 'integration.hooks_refreshed' }).entries.length, 0);
  });
});

test('startup hook refresh rewrites only Cortextrace entries, backs the file up, and audits each rewrite', { skip: curlProblem(curlVersionOutput()) ?? false }, async () => {
  await withEngine(async (e) => {
    const dir = join(e.home, '.claude');
    mkdirSync(dir, { recursive: true });
    const file = join(dir, 'settings.json');
    // This instance's own hook, installed when the API had another port and the v1 path.
    const old = hookCommand({ ...e.hookContext(), apiBase: 'http://127.0.0.1:47000' }, 'claude-code', 'PreToolUse').replace('/api/v2/hooks/', '/v1/hooks/');
    writeFileSync(file, JSON.stringify({ model: 'opus', hooks: { PreToolUse: [{ matcher: 'Bash', hooks: [{ type: 'command', command: 'my-own-hook' }] }, { matcher: '*', hooks: [{ type: 'command', command: old }] }] } }));
    e.refreshHooks();
    const text = readFileSync(file, 'utf8');
    assert.ok(!text.includes('127.0.0.1:47000') && !text.includes('/v1/hooks/'), 'old port and path replaced');
    assert.ok(text.includes('my-own-hook'), 'user hook untouched');
    assert.equal(JSON.parse(text).model, 'opus');
    assert.ok(readdirSync(dir).some((f) => f.includes('cortextrace-backup')), 'backup written before the rewrite');
    const entry = e.audit.list({ action: 'integration.hooks_refreshed' }).entries[0];
    assert.ok(entry);
    assert.equal((entry!.before as any).stale_entries, 1);
    e.refreshHooks();
    assert.equal(e.audit.list({ action: 'integration.hooks_refreshed' }).entries.length, 1, 'idempotent: nothing stale the second time');
  });
});
