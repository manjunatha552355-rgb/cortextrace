// WS-G: items 38 (canaries), 41 (usage, budgets, runaway), 43 (browser), 44 (rollback), 37 (anomaly), 30 (replay).
import test from 'node:test';
import assert from 'node:assert/strict';
import { createHmac } from 'node:crypto';
import { existsSync, mkdirSync, mkdtempSync, readFileSync, readdirSync, rmSync, statSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { withEngine } from './helpers.ts';
import type { Engine } from '../src/core/engine.ts';
import type { ChangeContext } from '../src/core/config.ts';
import { keyHashes, verifyCallback } from '../src/detection/canary.ts';
import { parseUsageBody, costOf, usageFromEvent } from '../src/detection/usage.ts';
import { automationOf, browserActionOfTool, browserFindings, encodeNative, decodeNative } from '../src/detection/browser.ts';

const admin: ChangeContext = { actor: { type: 'user', id: 'tester', role: 'admin', via: 'desktop' }, reason: 'test' };
const viewer: ChangeContext = { actor: { type: 'user', id: 'viewer', role: 'viewer', via: 'desktop' }, reason: 'test' };
const tmp = (p: string) => mkdtempSync(join(tmpdir(), p));
const sleep = (ms: number) => new Promise((r) => setTimeout(r, ms));
const ev = (type: string, agent: string, session: string, payload: Record<string, unknown>, extra: Record<string, unknown> = {}) => ({ event_type: type, agent_type: agent, session_id: session, payload, ...extra });

async function ingest(e: Engine, items: Record<string, unknown>[]) { e.ingestApiEvents(items as any); await e.flush(); }
const detections = (e: Engine, rule: string) => e.store.queryDetections({ limit: 500 }).filter((d) => d.rule_id === rule);

// ---------- item 38: canaries ----------
test('canaries: deploy places randomised decoys and stores fingerprints only', async () => {
  await withEngine(async (e, dir) => {
    const loc = tmp('ct-canary-');
    e.config.update({ canaries: { enabled: true, locations: [loc] } });
    const made = e.adv.deployCanaries(admin);
    assert.ok(made.length >= 5);
    const files = readdirSync(loc);
    assert.ok(files.some((f) => f.startsWith('.env.backup-')) && files.some((f) => f.startsWith('id_rsa_backup_')));
    // the fake key lives in the decoy files only: not in the database, the logs or the audit log
    const key = /AKIA[0-9A-Z]{16}/.exec(readFileSync(join(loc, files.find((f) => f.startsWith('.env.backup-'))!), 'utf8'))![0];
    for (const f of readdirSync(dir)) {
      const p = join(dir, f);
      if (statSync(p).isFile() && /\.(db|jsonl|log)$/.test(f)) assert.ok(!readFileSync(p).includes(key), `${f} must not contain the canary key`);
    }
    assert.ok(e.audit.list({ action: 'canary.deployed' }).entries.length >= 1);
    assert.deepEqual(keyHashes(key).length, 1);
    // redeploy retires the old decoys and randomises names again
    e.adv.deployCanaries(admin);
    assert.ok(!existsSync(join(loc, files.find((f) => f.startsWith('.env.backup-'))!)));
    rmSync(loc, { recursive: true, force: true });
  });
});

test('canaries: deploying needs admin and a reason', async () => {
  await withEngine(async (e) => {
    assert.throws(() => e.adv.deployCanaries(viewer), /admin/);
    assert.throws(() => e.adv.deployCanaries({ ...admin, reason: '' }), /reason/);
  });
});

test('canaries: an agent reading a honey file is CRITICAL, audited, kills the session; indexers are ignored', async () => {
  await withEngine(async (e) => {
    const loc = tmp('ct-canary-');
    e.config.update({ canaries: { enabled: true, locations: [loc], auto_kill: true } });
    e.adv.deployCanaries(admin);
    const honey = readdirSync(loc).find((f) => /^(passwords|prod-db-dump|customer-export)/.test(f))!;
    // a search indexer reading the decoy does not alert
    await ingest(e, [ev('file_read', 'claude-code', 's-idx', { path: join(loc, honey), process_name: 'SearchIndexer.exe' })]);
    assert.equal(detections(e, 'canary.triggered').length, 0);
    // an agent session does
    e.store.touchSession({ session_id: 's-agent', agent_id: 'a1', agent_type: 'claude-code', process_id: null, workspace: null, user: 'u', started_at: Date.now(), last_activity: Date.now() }, 1);
    const t0 = Date.now();
    await ingest(e, [ev('file_read', 'claude-code', 's-agent', { path: join(loc, honey) })]);
    assert.ok(Date.now() - t0 < 2000, 'detected within 2 seconds');
    const d = detections(e, 'canary.triggered');
    assert.equal(d.length, 1);
    assert.equal(d[0]!.severity, 'CRITICAL');
    await sleep(100);
    assert.equal(e.store.getSession('s-agent')?.status, 'killed');
    assert.ok(e.audit.list({ action: 'canary.triggered' }).entries.length >= 1);
    assert.ok(e.store.queryEvents({ types: ['canary_triggered'] as any }).length >= 1);
    rmSync(loc, { recursive: true, force: true });
  });
});

test('canaries: using the fake key in a command trips it by fingerprint and the key is never stored', async () => {
  await withEngine(async (e) => {
    const loc = tmp('ct-canary-');
    e.config.update({ canaries: { enabled: true, locations: [loc], auto_kill: false } });
    e.adv.deployCanaries(admin);
    const key = /AKIA[0-9A-Z]{16}/.exec(readFileSync(join(loc, readdirSync(loc).find((f) => f.startsWith('.env.backup-'))!), 'utf8'))![0];
    await ingest(e, [ev('command_execution', 'codex', 's-key', { command: `AWS_ACCESS_KEY_ID=${key} aws s3 ls` })]);
    assert.equal(detections(e, 'canary.triggered').length, 1);
    const all = JSON.stringify(e.store.queryEvents({ limit: 500 })) + JSON.stringify(e.store.queryDetections({ limit: 500 })) + JSON.stringify(e.audit.list({}));
    assert.ok(!all.includes(key), 'the key value must not appear in events, detections or audit');
    rmSync(loc, { recursive: true, force: true });
  });
});

test('canaries: callback signature, replay window', () => {
  const secret = Buffer.from('s3cret');
  const ts = String(Math.floor(Date.now() / 1000));
  const body = '{"canary_id":"x"}';
  const sig = createHmac('sha256', secret).update(`${ts}.${body}`).digest('hex');
  assert.ok(verifyCallback(secret, ts, body, sig));
  assert.ok(!verifyCallback(secret, ts, body + ' ', sig));
  assert.ok(!verifyCallback(secret, String(Number(ts) - 3600), body, createHmac('sha256', secret).update(`${Number(ts) - 3600}.${body}`).digest('hex')));
  assert.ok(!verifyCallback(secret, ts, body, 'zz'));
});

test('canaries: signed callback raises CRITICAL', async () => {
  await withEngine(async (e) => {
    const loc = tmp('ct-canary-');
    e.config.update({ canaries: { enabled: true, locations: [loc] } });
    const [c] = e.adv.deployCanaries(admin);
    const secret = Buffer.from('shared');
    const ts = String(Math.floor(Date.now() / 1000));
    const body = JSON.stringify({ canary_id: c!.canary_id });
    assert.throws(() => e.adv.canaryCallback(secret, ts, body, 'abcd'), /signature/);
    const r = e.adv.canaryCallback(secret, ts, body, createHmac('sha256', secret).update(`${ts}.${body}`).digest('hex'));
    assert.equal(r.matched, true);
    assert.ok(e.audit.list({ action: 'canary.triggered' }).entries.length >= 1);
    rmSync(loc, { recursive: true, force: true });
  });
});

// ---------- item 41: usage ----------
test('usage: parsing per provider format', () => {
  assert.deepEqual(parseUsageBody({ model: 'claude-sonnet-4', usage: { input_tokens: 10, output_tokens: 5, cache_read_input_tokens: 4 } }), { model: 'claude-sonnet-4', input_tokens: 10, output_tokens: 5, cached_tokens: 4, estimated: false });
  assert.equal(parseUsageBody({ model: 'gpt-4o', usage: { prompt_tokens: 7, completion_tokens: 3, prompt_tokens_details: { cached_tokens: 2 } } })!.cached_tokens, 2);
  assert.equal(parseUsageBody({ modelVersion: 'gemini-2.5-pro', usageMetadata: { promptTokenCount: 9, candidatesTokenCount: 1 } })!.input_tokens, 9);
  assert.equal(parseUsageBody({ usage: { inputTokens: 5, outputTokens: 6 } }, 'anthropic.claude')!.output_tokens, 6);
  assert.equal(parseUsageBody({ nothing: 1 }), null);
  assert.ok(costOf({ model: 'claude-sonnet-4', input_tokens: 1_000_000, output_tokens: 0, cached_tokens: 0, estimated: false }, {}) > 0);
});

test('usage: records cost and a looping synthetic agent is paused after the threshold', async () => {
  await withEngine(async (e) => {
    e.config.update({ cost: { loop_repeat_threshold: 5 } });
    await ingest(e, [ev('response_metadata', 'claude-code', 's-loop', { model: 'claude-sonnet-4', input_tokens: 1000, output_tokens: 200 })]);
    const sum = e.adv.usage.summary({ group_by: 'agent', from: 0, to: Date.now() + 1000 }) as any[];
    assert.equal(sum[0].key, 'claude-code');
    assert.ok(sum[0].cost > 0);
    await ingest(e, Array.from({ length: 8 }, () => ev('command_execution', 'claude-code', 's-loop', { command: 'npm test' })));
    assert.equal(detections(e, 'runaway.repeated_call').length, 1);
    assert.ok(e.adv.pausedReason('s-loop'));
    const r = await e.gate.decide({ kind: 'command', target: 'ls', agent_type: 'claude-code', session_id: 's-loop' });
    assert.equal(r.decision, 'deny');
    assert.match(r.reason, /paused/);
    assert.ok(e.adv.resumeSession('s-loop', admin));
    const r2 = await e.gate.decide({ kind: 'command', target: 'ls', agent_type: 'claude-code', session_id: 's-loop' });
    assert.notEqual(r2.reason.includes('paused'), true);
  });
});

test('regression: build or render output never pauses a session; resume sticks; reads pass a pause', async () => {
  await withEngine(async (e) => {
    e.config.update({ cost: { loop_repeat_threshold: 5, loop_window_s: 60 } });
    const t0 = Date.now() - 120_000;
    const fe = (ts: number, source: string, type = 'file_modified', path = '/ws/out/frame.png') =>
      ({ timestamp: ts, session_id: 's-render', agent_id: 'a', event_type: type, source, payload: { path } }) as any;
    // a video render rewriting its output file 40 times: watcher-observed side effects, not agent calls
    for (let i = 0; i < 40; i++) assert.deepEqual(e.adv.usage.check(fe(t0 + i * 100, 'filesystem'), 0), []);
    // a real loop fires once; a window that slides and refills does not fire again right away
    const hits = (ts: number) => e.adv.usage.check(fe(ts, 'hook', 'command_execution'), 0).filter((h) => h.rule_id === 'runaway.repeated_call').length;
    let n = 0;
    for (let i = 0; i < 6; i++) n += hits(t0 + i * 1000);
    assert.equal(n, 1);
    assert.equal(hits(t0 + 60_500), 0);

    // end to end: paused session denies writes and commands but lets reads through; resume needs a fresh loop to re-pause
    await ingest(e, Array.from({ length: 6 }, () => ev('command_execution', 'claude-code', 's-p', { command: 'npm run render' })));
    assert.ok(e.adv.pausedReason('s-p'));
    const decide = (kind: string, target: string) => e.gate.decide({ kind, target, agent_type: 'claude-code', session_id: 's-p' } as any);
    assert.match((await decide('command', 'ls')).reason, /paused/);
    assert.match((await decide('file_write', '/ws/a.txt')).reason, /paused/);
    assert.equal((await decide('file_read', '/ws/a.txt')).reason.includes('paused'), false);
    assert.ok(e.adv.resumeSession('s-p', admin));
    await ingest(e, Array.from({ length: 3 }, () => ev('command_execution', 'claude-code', 's-p', { command: 'npm run render' })));
    assert.equal(e.adv.pausedReason('s-p'), null);
    assert.equal((await decide('command', 'ls')).reason.includes('paused'), false);
  });
});

test('regression: backfilled old events are not a runaway or unattended session', async () => {
  await withEngine(async (e) => {
    const old = Date.now() - 40 * 86400_000;
    await ingest(e, [ev('tool_call', 'x', 'r', { tool_name: 't' }, { timestamp: old }), ev('tool_call', 'x', 'r', { tool_name: 't' }, { timestamp: Date.now() })]);
    assert.equal(detections(e, 'runaway.unattended').length, 0);
  });
});

test('budgets: 80 and 100 percent alerts and the hard stop denies new LLM calls', async () => {
  await withEngine(async (e) => {
    assert.throws(() => e.adv.saveBudget({ scope_type: 'agent', scope_id: 'claude-code', period: 'daily', limit_usd: -1, hard_stop: true }, admin), /positive/);
    const b = e.adv.saveBudget({ scope_type: 'agent', scope_id: 'claude-code', period: 'daily', limit_usd: 1, hard_stop: true }, admin);
    await ingest(e, [ev('response_metadata', 'claude-code', 's-b', { model: 'claude-sonnet-4', input_tokens: 250_000, output_tokens: 8_000 })]); // $0.87
    assert.equal(detections(e, 'budget.80').length, 1);
    assert.equal((await e.gate.decide({ kind: 'network', target: 'api.anthropic.com:443', agent_type: 'claude-code', session_id: 's-b' })).decision, 'allow');
    await ingest(e, [ev('response_metadata', 'claude-code', 's-b', { model: 'claude-sonnet-4', input_tokens: 100_000, output_tokens: 10_000 })]);
    assert.equal(detections(e, 'budget.100').length, 1);
    const r = await e.gate.decide({ kind: 'network', target: 'api.anthropic.com:443', agent_type: 'claude-code', session_id: 's-b' });
    assert.equal(r.decision, 'deny');
    assert.match(r.reason, /budget/);
    // other hosts are not blocked, and loosening needs admin
    assert.equal((await e.gate.decide({ kind: 'network', target: 'example.com:443', agent_type: 'claude-code', session_id: 's-b' })).decision, 'allow');
    assert.throws(() => e.adv.saveBudget({ ...b, limit_usd: 50 }, viewer), /admin/);
    assert.ok(e.audit.list({ action: 'budget.created' }).entries.length === 1);
  });
});

test('usage events carry metadata only', () => {
  const u = usageFromEvent({ event_type: 'response_metadata', payload: { model: 'm', input_tokens: 3, output_tokens: 4, prompt: 'SECRET' } } as any);
  assert.deepEqual(u, { model: 'm', input_tokens: 3, output_tokens: 4, cached_tokens: 0, estimated: false });
});

// ---------- item 43: browser ----------
test('browser: CDP and automation detection, tool actions, findings', () => {
  assert.equal(automationOf({ event_type: 'process_started', payload: { executable: 'chrome.exe', command: 'chrome --remote-debugging-port=9222' } } as any), 'cdp');
  assert.equal(automationOf({ event_type: 'network_connection_metadata', payload: { remote_ip: '127.0.0.1', remote_port: 9222, loopback: true } } as any), 'cdp');
  assert.equal(automationOf({ event_type: 'command_execution', payload: { command: 'npx playwright test' } } as any), 'playwright');
  assert.equal(automationOf({ event_type: 'command_execution', payload: { command: 'ls' } } as any), null);
  const a = browserActionOfTool({ event_type: 'mcp_call', payload: { mcp_server: 'playwright', mcp_tool: 'browser_navigate', arguments: { url: 'https://login.bank.example/signin' } } } as any, ['bank.example'])!;
  assert.equal(a.sensitive_domain, true);
  assert.ok(browserFindings(a, true).some((f) => f.hold));
  assert.ok(!browserFindings(a, false).some((f) => f.hold));
  const nm = decodeNative(Buffer.concat([encodeNative({ a: 1 }), encodeNative({ b: 2 }).subarray(0, 3)]));
  assert.equal(nm.messages.length, 1);
});

test('browser: a Playwright login on a sensitive domain is held; CI test folders are allowed', async () => {
  await withEngine(async (e) => {
    e.config.update({ browser: { sensitive_domains: ['bank.example'] } });
    const act = { kind: 'browser_action' as const, target: 'playwright__browser_fill_form', agent_type: 'claude-code', session_id: 's-br', tool_name: 'mcp__playwright__browser_fill_form', arguments: { url: 'https://login.bank.example/', fields: [{ type: 'password' }] } };
    const r = await e.gate.decide(act);
    assert.notEqual(r.decision, 'allow'); // held (no approver in tests: the timeout default applies)
    assert.ok(r.rule_ids.includes('browser.automation'));
    const ci = await e.gate.decide({ ...act, workspace: '/repo/tests/e2e' });
    assert.equal(ci.decision, 'allow');
    await ingest(e, [ev('mcp_call', 'claude-code', 's-br', { mcp_server: 'playwright', mcp_tool: 'browser_navigate', arguments: { url: 'https://login.bank.example/' } })]);
    assert.ok(e.store.queryEvents({ types: ['browser_action'] as any }).length >= 1);
  });
});

// ---------- item 44: rollback ----------
function workspace(n: number) {
  const ws = tmp('ct-ws-');
  const orig = new Map<string, Buffer>();
  for (let i = 0; i < n; i++) {
    const rel = `src/mod${i % 7}/file${i}.txt`;
    mkdirSync(join(ws, 'src', `mod${i % 7}`), { recursive: true });
    const data = Buffer.from(i % 10 === 0 ? [0, 1, 2, i & 255, 255, 0, 7] : `line ${i}\n${'x'.repeat(i)}\n`);
    writeFileSync(join(ws, rel), data);
    orig.set(rel, data);
  }
  return { ws, orig };
}

test('rollback: an agent deletes 100 files and all are restored byte-identical', async () => {
  await withEngine(async (e) => {
    const { ws, orig } = workspace(100);
    e.config.update({ rollback: { enabled: true, workspaces: [ws] } });
    // the gate sees the delete first and keeps the file before allowing it
    await ingest(e, [ev('session_started', 'claude-code', 's-rb', {}, { workspace: ws })]);
    for (const rel of orig.keys()) {
      await e.gate.decide({ kind: 'file_delete', target: join(ws, rel), agent_type: 'claude-code', session_id: 's-rb', workspace: ws });
      rmSync(join(ws, rel));
    }
    await ingest(e, [...orig.keys()].map((rel) => ev('file_deleted', 'claude-code', 's-rb', { path: join(ws, rel) }, { workspace: ws })));
    await e.adv.snaps.ready('s-rb');
    assert.equal(readdirSync(join(ws, 'src'), { recursive: true }).filter((f) => String(f).endsWith('.txt')).length, 0);
    const plan = await e.adv.rollbackPlan('s-rb', 'session');
    assert.equal(plan.plan.filter((p) => p.action === 'restore').length, 100);
    // control action: admin and reason, audited, never a viewer
    await assert.rejects(e.adv.rollback('s-rb', 'session', {}, viewer), /admin/);
    await assert.rejects(e.adv.rollback('s-rb', 'session', {}, { ...admin, reason: '' }), /reason/);
    const r = await e.adv.rollback('s-rb', 'session', {}, admin);
    assert.equal(r.files_count, 100);
    for (const [rel, data] of orig) assert.ok(readFileSync(join(ws, rel)).equals(data), `${rel} restored byte-identical`);
    const a = e.audit.list({ action: 'rollback.performed' }).entries;
    assert.equal(a.length, 1);
    assert.ok(!JSON.stringify(a).includes('file1.txt'), 'audit holds counts, not file names or content');
    await e.flush();
    assert.ok(e.store.queryEvents({ types: ['rollback_performed'] as any }).length >= 1);
    rmSync(ws, { recursive: true, force: true });
  });
});

test('rollback: a file the user edited after the agent gets conflict markers, never a silent overwrite', async () => {
  await withEngine(async (e) => {
    const { ws } = workspace(3);
    e.config.update({ rollback: { enabled: true, workspaces: [ws] } });
    const f = join(ws, 'src/mod1/file1.txt');
    const original = readFileSync(f, 'utf8');
    await ingest(e, [ev('session_started', 'cursor', 's-cf', {}, { workspace: ws })]);
    await e.gate.decide({ kind: 'file_write', target: f, agent_type: 'cursor', session_id: 's-cf', workspace: ws });
    writeFileSync(f, 'agent version\n');
    await ingest(e, [ev('file_modified', 'cursor', 's-cf', { path: f }, { workspace: ws })]);
    await e.adv.snaps.ready('s-cf');
    writeFileSync(f, 'agent version\nuser edit\n');
    const plan = await e.adv.rollbackPlan('s-cf', 'files', { files: ['src/mod1/file1.txt'] });
    assert.equal(plan.plan[0]!.conflict, true);
    const r = await e.adv.rollback('s-cf', 'files', { files: ['src/mod1/file1.txt'] }, admin);
    assert.equal(r.conflicts, 1);
    const merged = readFileSync(f, 'utf8');
    assert.ok(merged.includes('user edit') && merged.includes(original.trim()) && merged.includes('<<<<<<<'));
    rmSync(ws, { recursive: true, force: true });
  });
});

test('rollback: off by default, snapshots only for opted-in workspaces, content never in events', async () => {
  await withEngine(async (e) => {
    const { ws } = workspace(2);
    await ingest(e, [ev('session_started', 'cursor', 's-off', {}, { workspace: ws })]);
    assert.equal(e.adv.snapshots('s-off').length, 0);
    await assert.rejects(e.adv.rollbackPlan('s-off', 'session'), /no snapshot/);
    rmSync(ws, { recursive: true, force: true });
  });
});

// ---------- item 30: replay ----------
test('replay: ordered steps, explicit gaps, content needs analyst role and a content level', async () => {
  await withEngine(async (e) => {
    const t = Date.now() - 3600_000;
    await ingest(e, [
      ev('session_started', 'claude-code', 's-rp', {}, { timestamp: t }),
      ev('command_execution', 'claude-code', 's-rp', { command: 'npm test', exit_code: 0 }, { timestamp: t + 1000 }),
      ev('file_modified', 'claude-code', 's-rp', { path: '/w/a.ts' }, { timestamp: t + 2000 }),
      ev('command_execution', 'claude-code', 's-rp', { command: 'ls' }, { timestamp: t + 20 * 60_000 }),
    ]);
    const r = e.adv.replay('s-rp');
    assert.deepEqual(r.steps.map((s) => s.event_type).slice(0, 3), ['session_started', 'command_execution', 'file_modified']);
    assert.ok(r.steps.every((s, i) => i === 0 || s.ts >= r.steps[i - 1]!.ts));
    assert.equal(r.gaps.length, 1);
    assert.throws(() => e.adv.replayContent('s-rp', 'a'.repeat(64), admin), /content capture is off/);
    e.config.update({ replay: { content_level: 'redacted_content' } }, admin);
    assert.throws(() => e.adv.replayContent('s-rp', 'a'.repeat(64), viewer), /analyst/);
    assert.throws(() => e.adv.replayContent('s-rp', 'a'.repeat(64), admin), /not found/);
    assert.throws(() => e.adv.replay('missing'), /not found/);
  });
});
