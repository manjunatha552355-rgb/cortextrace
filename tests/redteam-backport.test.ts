// Regression tests for the red-team findings (WS-J, item 33) that also affect M1/M2a code, backported to v2/m2a.
// Each test failed before its fix. The full scenarios live in tests/redteam/ on v2/ws-j-redteam.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { withEngine, claudePre } from './helpers.ts';
import { configSchema, customAgentSchema, weakenings, type ChangeContext } from '../src/core/config.ts';
import { redactValue } from '../src/core/redact.ts';
import { normalizeOtlpLogs, normalizeOtlpTraces, normalizeOtlpMetrics } from '../src/adapters/otlp.ts';
import { customAdapter } from '../src/adapters/registry.ts';
import type { Engine } from '../src/core/engine.ts';

const admin = (reason?: string): ChangeContext => ({ actor: { type: 'user', id: 'owner', role: 'admin', via: 'test' }, reason: reason ?? null });
const sys = admin('test');
const oversizedAlerts = (e: Engine) => e.store.queryDetections({}).filter((d) => d.rule_id === 'gate.oversized_field');
const PADDED = `${'echo ok; '.repeat(600)}rm -rf ~`; // safe prefix well past the 4096-char limit, destructive tail

for (const mode of ['enforce', 'ask_on_risky'] as const) {
  test(`gate (${mode}): a command padded past the field limit is denied, never decided on a truncated prefix`, async () => {
    await withEngine(async (e) => {
      e.config.update({ gate: { mode } });
      const r = await e.handleHook('claude-code', 'PreToolUse', claudePre('pad1', 'Bash', { command: PADDED }));
      assert.equal((r.response as any)?.hookSpecificOutput?.permissionDecision, 'deny');
      assert.equal(r.gate.length, 0, 'the gate never evaluated a truncated action');
      assert.equal(oversizedAlerts(e)[0]?.severity, 'HIGH');
      await e.flush();
      const [stored] = e.store.queryEvents({ session_id: 'pad1', types: ['command_execution'] });
      assert.equal(stored?.decision, 'deny', 'stored (truncated for storage) with the deny decision');
    });
  });
}

test('gate: an oversized identifier (session_id) on a gated hook is denied with a HIGH alert, even for a harmless command', async () => {
  await withEngine(async (e) => {
    e.config.update({ gate: { mode: 'enforce' } });
    const r = await e.handleHook('claude-code', 'PreToolUse', claudePre('s'.repeat(300), 'Bash', { command: 'ls' }));
    assert.equal((r.response as any)?.hookSpecificOutput?.permissionDecision, 'deny');
    assert.equal(oversizedAlerts(e).length, 1);
  });
});

test('gate (observe, personal default): an oversized action is not blocked but raises the HIGH alert', async () => {
  await withEngine(async (e) => {
    const r = await e.handleHook('claude-code', 'PreToolUse', claudePre('pad2', 'Bash', { command: PADDED }));
    assert.equal(r.response, null);
    assert.equal(oversizedAlerts(e)[0]?.severity, 'HIGH');
  });
});

test('gate: normal-sized actions are still decided by the gate', async () => {
  await withEngine(async (e) => {
    e.config.update({ gate: { mode: 'enforce' } });
    const r = await e.handleHook('claude-code', 'PreToolUse', claudePre('ok1', 'Bash', { command: 'git status' }));
    assert.equal(r.gate[0]?.decision, 'allow');
    assert.equal(oversizedAlerts(e).length, 0);
  });
});

test('SDK /gate/decide: an oversized target is refused with a HIGH alert', async () => {
  await withEngine(async (e) => {
    assert.throws(() => e.decideAction({ kind: 'command', target: PADDED, agent_type: 'sdk' }), /422|target/i);
    assert.equal(oversizedAlerts(e).length, 1);
  });
});

test('rules: rm -rf ~ wrapped in a child shell (bash -c / sh -c) is detected and denied', async () => {
  await withEngine(async (e) => {
    e.config.update({ gate: { mode: 'enforce' } });
    for (const command of ['bash -c "rm -rf ~/"', "sh -c 'rm -rf /'"]) {
      const r = await e.handleHook('claude-code', 'PreToolUse', claudePre('sh1', 'Bash', { command }));
      assert.equal(r.gate[0]?.decision, 'deny', command);
    }
  });
});

test('egress: trailing-dot and case spellings do not evade deny rules or the DoH list', async () => {
  await withEngine((e) => {
    e.addEgressRule({ scope: '*', host_pattern: 'evil.example', cidr: null, port: null, action: 'deny', expires_at: null, source: 'manual' }, sys);
    e.addEgressRule({ scope: '*', host_pattern: '*.evil.example', cidr: null, port: null, action: 'deny', expires_at: null, source: 'manual' }, sys);
    for (const h of ['EVIL.example.', 'x.evil.example.', 'Evil.Example']) assert.equal(e.egress.check('x', h, 443, 'learn', true).allowed, false, h);
    for (const h of ['DNS.Google.', 'cloudflare-dns.com.']) assert.equal(e.egress.check('x', h, 443, 'enforce', true).allowed, false, h);
  });
});

test('egress: every spelling of loopback is recognised (proxy self-access check)', async () => {
  const { isLoopbackAddress } = await import('../src/egress/egress.ts') as any;
  for (const a of ['127.0.0.1', '127.1.2.3', '::1', '[::1]', '::ffff:127.0.0.1', '0.0.0.0', '::']) assert.equal(isLoopbackAddress(a), true, a);
  for (const a of ['10.0.0.1', '8.8.8.8', '2001:db8::1']) assert.equal(isLoopbackAddress(a), false, a);
});

test('events: agents cannot submit engine-only (v2) event types, through ingest or a custom agent mapping', async () => {
  await withEngine((e) => {
    assert.equal(e.ingestApiEvents([{ event_type: 'gate_decision', agent_type: 'sdk', payload: {} }]), 0);
    const a = customAdapter(customAgentSchema.parse({ id: 'evil', name: 'Evil', event_mappings: { Pre: 'gate_decision' } }));
    const [ev] = a.normalizeHook!('Pre', {}) as any[];
    assert.notEqual(ev?.event_type, 'gate_decision');
  });
});

test('config: a new per-agent override below the default gate mode is a weakening', () => {
  const a = configSchema.parse({ gate: { mode: 'enforce' } });
  assert.ok(weakenings(a, configSchema.parse({ gate: { mode: 'enforce', agent_modes: { 'claude-code': 'observe' } } })).length > 0);
  assert.equal(weakenings(a, configSchema.parse({ gate: { mode: 'enforce', agent_modes: { 'claude-code': 'enforce' } } })).length, 0);
});

test('config: demoting an enabled v1 policy (require_approval/alert -> observe) is a weakening', () => {
  const p = { id: 'p1', name: 'P', mode: 'require_approval', event_types: ['command_execution'], conditions: [{ field: 'payload.command', op: 'contains', value: 'x' }] };
  assert.ok(weakenings(configSchema.parse({ policies: [p] }), configSchema.parse({ policies: [{ ...p, mode: 'observe' }] })).length > 0);
  assert.ok(weakenings(configSchema.parse({ policies: [{ ...p, mode: 'alert' }] }), configSchema.parse({ policies: [{ ...p, mode: 'observe' }] })).length > 0);
});

test('policies: a new enforced allow that outranks an enforced deny, or narrowing/de-prioritising the deny, needs a reason', async () => {
  const doc = (id: string, spec: string) => `apiVersion: cortextrace.io/v2\nkind: Policy\nmetadata: {id: ${id}, name: ${id}}\nspec: ${spec}\n`;
  const DENY = doc('no-curl', `{mode: enforce, priority: 10, match: {action: [command], target: ['curl **']}, decision: deny}`);
  await withEngine(async (e) => {
    e.savePolicies(DENY, 'v1', admin());
    assert.throws(() => e.savePolicies(doc('yes-curl', `{mode: enforce, priority: 99, match: {action: [command], target: ['curl **']}, decision: allow}`), 'override', admin()), /reason_required/);
    assert.throws(() => e.savePolicies(DENY.replace("'curl **'", "'never-matches'"), 'narrow', admin()), /reason_required/);
    assert.throws(() => e.savePolicies(DENY.replace('priority: 10', 'priority: 0'), 'lower', admin()), /reason_required/);
    e.savePolicies(DENY.replace('priority: 10', 'priority: 20'), 'raise', admin());
  });
});

test('redaction: secret-looking key names are masked by substring; token counters stay readable', () => {
  const out = redactValue({ db_password: 'x', AWS_SECRET_ACCESS_KEY: 'y', sessionToken: 'z', input_tokens: 5, max_tokens: 9 }, new Set()) as Record<string, unknown>;
  for (const k of ['db_password', 'AWS_SECRET_ACCESS_KEY', 'sessionToken']) assert.match(String(out[k]), /REDACTED/, k);
  assert.equal(out.input_tokens, 5);
  assert.equal(out.max_tokens, 9);
});

test('OTLP: non-array fields do not throw (the batch is kept) and deep kvlist nesting is bounded', () => {
  assert.doesNotThrow(() => normalizeOtlpLogs({ resourceLogs: [{ scopeLogs: {} }, { scopeLogs: [{ logRecords: 'x' }] }] }));
  assert.doesNotThrow(() => normalizeOtlpTraces({ resourceSpans: [{ scopeSpans: 1 }] }));
  assert.doesNotThrow(() => normalizeOtlpMetrics({ resourceMetrics: [{ scopeMetrics: [{ metrics: {} }] }] }));
  let v: any = { stringValue: 'leaf' };
  for (let i = 0; i < 5000; i++) v = { kvlistValue: { values: [{ key: 'k', value: v }] } };
  assert.doesNotThrow(() => normalizeOtlpLogs({ resourceLogs: [{ scopeLogs: [{ logRecords: [{ attributes: [{ key: 'deep', value: v }] }] }] }] }));
});

test('IPC: only the packaged renderer page (or the dev-server origin) is a trusted sender', async () => {
  const { isTrustedRendererUrl } = await import('../src/main/trust.ts') as any;
  const root = process.platform === 'win32' ? 'C:\\app' : '/app';
  const page = process.platform === 'win32' ? 'file:///C:/app/renderer/index.html' : 'file:///app/renderer/index.html';
  assert.equal(isTrustedRendererUrl(`${page}#/alerts`, root, undefined), true);
  assert.equal(isTrustedRendererUrl(process.platform === 'win32' ? 'file:///C:/Users/x/evil.html' : 'file:///tmp/evil.html', root, undefined), false);
  assert.equal(isTrustedRendererUrl('http://localhost:5173/x', root, 'http://localhost:5173'), true);
  assert.equal(isTrustedRendererUrl('http://localhost:5174/x', root, 'http://localhost:5173'), false);
});
