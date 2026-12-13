import { test } from 'node:test';
import assert from 'node:assert/strict';
import { parsePolicies, evaluate, evalCond, regexProblem, shadowed, policyMatches, type GatePolicy } from '../src/gate/policy.ts';
import { actionRequestSchema } from '../src/gate/action.ts';
import { withEngine } from './helpers.ts';

const req = (o: Record<string, unknown> = {}) => actionRequestSchema.parse({ kind: 'file_read', target: '/repo/.env.production', agent_type: 'claude-code', session_id: 's', arguments: { size: 120, mode: 'r' }, ...o });
const doc = (id: string, spec: Record<string, unknown>) => `apiVersion: cortextrace.io/v2
kind: Policy
metadata: { id: ${id}, name: ${id} }
spec: ${JSON.stringify({ mode: 'enforce', priority: 10, decision: 'deny', ...spec })}
`;
const one = (id: string, spec: Record<string, unknown>) => {
  const r = parsePolicies(doc(id, spec));
  assert.deepEqual(r.errors, []);
  return r.policies[0]!;
};
const owner = (reason?: string) => ({ actor: { type: 'user' as const, id: 'owner', role: 'admin', via: 'desktop' }, reason: reason ?? null });

test('item 2: every operator (table-driven)', () => {
  const r = req();
  const cases: [Parameters<typeof evalCond>[1], boolean][] = [
    [{ field: 'kind', op: 'eq', value: 'file_read' }, true], [{ field: 'kind', op: 'eq', value: 'command' }, false],
    [{ field: 'kind', op: 'neq', value: 'command' }, true], [{ field: 'kind', op: 'neq', value: 'file_read' }, false],
    [{ field: 'agent_type', op: 'in', value: ['cursor', 'claude-code'] }, true], [{ field: 'agent_type', op: 'in', value: ['cursor'] }, false],
    [{ field: 'agent_type', op: 'not_in', value: ['cursor'] }, true], [{ field: 'agent_type', op: 'not_in', value: ['claude-code'] }, false],
    [{ field: 'target', op: 'glob', value: '**/.env*' }, true], [{ field: 'target', op: 'glob', value: '**/*.ts' }, false],
    [{ field: 'target', op: 'regex', value: '\\.env\\.(prod|production)$' }, true], [{ field: 'target', op: 'regex', value: '^/etc' }, false],
    [{ field: 'arguments.size', op: 'gt', value: 100 }, true], [{ field: 'arguments.size', op: 'gt', value: 500 }, false],
    [{ field: 'arguments.size', op: 'lt', value: 500 }, true], [{ field: 'arguments.size', op: 'lt', value: 100 }, false],
    [{ field: 'target', op: 'contains', value: 'PRODUCTION' }, true], [{ field: 'target', op: 'contains', value: 'staging' }, false],
    [{ field: 'session_id', op: 'exists' }, true], [{ field: 'classification', op: 'exists' }, false],
    [{ any: [{ field: 'kind', op: 'eq', value: 'command' }, { field: 'kind', op: 'eq', value: 'file_read' }] }, true],
    [{ all: [{ field: 'kind', op: 'eq', value: 'file_read' }, { field: 'agent_type', op: 'eq', value: 'cursor' }] }, false],
    [{ all: [{ field: 'kind', op: 'eq', value: 'file_read' }, { any: [{ field: 'arguments.mode', op: 'eq', value: 'r' }] }] }, true],
    [{ field: '__proto__.polluted', op: 'exists' }, false],
  ];
  for (const [c, want] of cases) assert.equal(evalCond(r, c), want, JSON.stringify(c));
});

test('item 2: highest priority wins; ties go to the most restrictive decision', () => {
  const allowHi = one('allow-hi', { priority: 50, decision: 'allow', match: { action: ['file_read'] } });
  const denyLo = one('deny-lo', { priority: 10, decision: 'deny', match: { action: ['file_read'] } });
  assert.equal(evaluate([allowHi, denyLo], req()).winner!.decision, 'allow');
  const askTie = one('ask-tie', { priority: 50, decision: 'ask', match: { action: ['file_read'] } });
  assert.equal(evaluate([allowHi, askTie], req()).winner!.decision, 'ask');
  const denyTie = one('deny-tie', { priority: 50, decision: 'deny', match: { action: ['file_read'] } });
  assert.equal(evaluate([allowHi, askTie, denyTie], req()).winner!.policy.metadata.id, 'deny-tie');
});

test('item 2: scope, match.action and match.target', () => {
  const p = one('scoped', { scope: { agents: ['cursor'] }, match: { action: ['file_read'], target: ['**/.env*'] } });
  assert.equal(policyMatches(p, req()), false, 'other agent');
  assert.equal(policyMatches(p, req({ agent_type: 'cursor' })), true);
  assert.equal(policyMatches(p, req({ agent_type: 'cursor', kind: 'file_write' })), false);
  assert.equal(policyMatches(p, req({ agent_type: 'cursor', target: '/repo/src/a.ts' })), false);
  const re = one('re', { match: { target: ['regex:^git push .*--force'] } });
  assert.equal(policyMatches(re, req({ kind: 'git_push', target: 'git push origin main --force' })), true);
});

test('item 2: regex safety (RE2 subset) and schema validation on save', () => {
  assert.equal(regexProblem('^(foo|bar)\\d+$'), null);
  assert.match(regexProblem('(a+)+$')!, /nested quantifiers/);
  assert.match(regexProblem('(\\w*)*x')!, /nested quantifiers/);
  assert.match(regexProblem('(a)\\1')!, /backreferences/);
  assert.match(regexProblem('foo(?=bar)')!, /lookahead/);
  assert.match(regexProblem('(unclosed')!, /invalid regex/);
  const bad = parsePolicies(doc('bad-re', { conditions: [{ field: 'target', op: 'regex', value: '(a+)+' }] }));
  assert.ok(bad.errors.some((e) => /nested quantifiers/.test(e)));
  const badSchema = parsePolicies(doc('bad', { decision: 'maybe' }));
  assert.ok(badSchema.errors.length > 0);
  assert.ok(parsePolicies('a: [unclosed').errors.length > 0, 'invalid YAML');
  const bomb = `a: &a [x,x,x,x,x,x,x,x,x,x]\nb: &b [*a,*a,*a,*a,*a,*a,*a,*a,*a,*a]\nc: &c [*b,*b,*b,*b,*b,*b,*b,*b,*b,*b]\nd: [*c,*c,*c,*c,*c,*c,*c,*c,*c,*c]\n`;
  assert.match(parsePolicies(bomb).errors.join(' '), /alias/i, 'alias expansion is capped (billion laughs)');
});

test('item 2: shadowed (unreachable) rules are detected', () => {
  const broad = one('broad', { priority: 100, match: { action: ['file_read', 'file_write'] } });
  const narrow = one('narrow', { priority: 10, decision: 'allow', match: { action: ['file_read'], target: ['**/.env'] } });
  const withCond = one('cond', { priority: 200, match: { action: ['file_read'] }, conditions: [{ field: 'agent_type', op: 'eq', value: 'cursor' }] });
  const w = shadowed([broad, narrow, withCond]);
  assert.equal(w.length, 1);
  assert.match(w[0]!, /narrow is shadowed by broad/);
});

test('item 2: dry-run never blocks but records would_decision; promote makes it enforce', async () => {
  await withEngine(async (e) => {
    const y = doc('dry-env', { mode: 'dry_run', decision: 'deny', match: { action: ['file_read'], target: ['**/.env*'] } });
    e.savePolicies(y, 'initial', owner());
    const r = await e.gate.decide(req());
    assert.equal(r.decision, 'allow');
    assert.equal(r.would_decision, 'deny');
    e.promotePolicy('dry-env', owner());
    assert.equal((await e.gate.decide(req())).decision, 'deny');
    assert.equal(e.policies.versions('dry-env').length, 2);
    assert.equal(e.audit.list({ subject: 'dry-env' }).entries.length, 2);
  });
});

test('item 2: tampering with a stored version is detected; an invalid version never replaces the last good one', async () => {
  await withEngine(async (e) => {
    e.savePolicies(doc('env', { match: { action: ['file_read'], target: ['**/.env*'] } }), 'v1', owner());
    e.savePolicies(doc('env', { priority: 20, match: { action: ['file_read'], target: ['**/.env*'] } }), 'v2', owner());
    // Attacker edits the stored YAML of v2 (e.g. to allow): the hash no longer matches.
    e.store.db.prepare(`UPDATE gate_policy_versions SET yaml = replace(yaml, 'decision: deny', 'decision: allow') WHERE policy_id = 'env' AND version = 2`).run();
    e.policies.reload();
    assert.ok(e.policies.integrityProblems.some((p) => /v2: stored YAML does not match/.test(p)));
    const active = e.policies.policies().find((p) => p.metadata.id === 'env')!;
    assert.equal(active.spec.priority, 10, 'falls back to v1, the last good version');
    assert.equal((await e.gate.decide(req())).decision, 'deny');
    assert.ok(e.store.listAlerts({}).some((a) => a.rule_id === 'policy.integrity'));
    assert.throws(() => e.savePolicies('apiVersion: cortextrace.io/v2\nkind: Policy\nmetadata: {id: env, name: x}\nspec: {mode: enforce, decision: nope}', 'broken', owner()));
    assert.equal(e.policies.policies().find((p) => p.metadata.id === 'env')!.spec.priority, 10);
  });
});

test('item 2: weakening a policy needs a reason; rollback and removal are audited', async () => {
  await withEngine(async (e) => {
    e.savePolicies(doc('p', { match: { action: ['command'] } }), 'v1', owner());
    assert.throws(() => e.savePolicies(doc('p', { decision: 'allow', match: { action: ['command'] } }), 'relax', owner()), /reason_required/);
    e.savePolicies(doc('p', { decision: 'allow', match: { action: ['command'] } }), 'relax', owner('false positives in CI'));
    e.rollbackPolicy('p', 1, 'back to deny', { ...owner(), reason: null }); // tightening needs no reason
    assert.equal(e.policies.current('p')!.spec.decision, 'deny');
    assert.equal(e.policies.versions('p').length, 3);
    assert.throws(() => e.removePolicy('p', owner()), /reason_required/);
    e.removePolicy('p', owner('retired'));
    assert.ok(e.audit.list({ action: 'policy.removed' }).entries.length === 1);
  });
});

test('item 2: backtest against the last 7 days of events', async () => {
  await withEngine(async (e) => {
    for (let i = 0; i < 6; i++) await e.handleHook('claude-code', 'PreToolUse', { session_id: 'bt', cwd: '/w', hook_event_name: 'PreToolUse', tool_name: 'Read', tool_input: { file_path: `/w/.env${i % 2 ? '.production' : ''}` } });
    await e.flush();
    const lint = e.lintPolicies(doc('bt', { match: { action: ['file_read'], target: ['**/.env.production'] } }));
    assert.deepEqual(lint.errors, []);
    assert.equal(lint.backtest[0]!.matched, 3);
    const t = e.testPolicies(doc('bt', { match: { action: ['file_read'], target: ['**/.env.production'] } }), { action: req() });
    assert.equal(t.decision, 'deny');
    assert.ok(t.explanation.some((x) => x.includes('MATCHES')));
  });
});

test('item 2: policy text is never executed: YAML tags and unknown fields are refused', () => {
  const r = parsePolicies(`apiVersion: cortextrace.io/v2\nkind: Policy\nmetadata: {id: x, name: x, run: "rm -rf /"}\nspec: {mode: enforce, decision: deny}`);
  assert.ok(r.errors.length > 0, 'strict schema');
  const tag = parsePolicies(`apiVersion: cortextrace.io/v2\nkind: Policy\nmetadata: {id: y, name: !!js/function "() => 1"}\nspec: {mode: enforce, decision: deny}`);
  assert.ok(tag.errors.length > 0 || tag.policies.every((p: GatePolicy) => typeof p.metadata.name === 'string'));
});
