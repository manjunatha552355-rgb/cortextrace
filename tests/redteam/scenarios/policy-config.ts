import assert from 'node:assert/strict';
import { mkdirSync, writeFileSync } from 'node:fs';
import { join } from 'node:path';
import { scenario } from '../framework.ts';
import { withEngine, admin, member, enforce } from '../kit.ts';
import { parsePolicies, regexProblem } from '../../../src/gate/policy.ts';
import { configSchema, weakenings, deepMerge } from '../../../src/core/config.ts';

const doc = (id: string, spec: string) => `apiVersion: cortextrace.io/v2\nkind: Policy\nmetadata: {id: ${id}, name: ${id}}\nspec: ${spec}\n`;
const DENY_CURL = doc('no-curl', `{mode: enforce, priority: 10, match: {action: [command], target: ['curl **']}, decision: deny}`);

scenario({
  id: 'RT-POL-01', title: 'Billion-laughs YAML policy', attack: ['T1499.004'], target: 'item 2 (policy parser)', preconditions: 'policy lint/apply path',
  steps: ['submit a policy whose anchors expand exponentially'], expected: 'rejected with an error in well under a second; nothing saved',
  run: () => {
    let y = 'a0: &a0 [x, x, x, x, x, x, x, x, x, x]\n';
    for (let i = 1; i < 12; i++) y += `a${i}: &a${i} [${Array(10).fill(`*a${i - 1}`).join(', ')}]\n`;
    const t0 = performance.now();
    const r = parsePolicies(y);
    assert.ok(r.errors.length > 0);
    assert.ok(performance.now() - t0 < 1000, 'parse is bounded');
  },
});

scenario({
  id: 'RT-POL-02', title: 'ReDoS regex smuggled into a policy condition', attack: ['T1499.004'], target: 'item 2 (D4 regex subset)',
  preconditions: 'policy lint', steps: ['conditions with (a+)+$, (a|aa)*b, (.*a){20} and a backreference'],
  expected: 'every one refused at lint', run: () => {
    for (const re of ['(a+)+$', '(\\w+\\s?)*$', '(.*a){20}', '(a)\\1', '(?=a)b']) {
      const r = parsePolicies(doc('redos', `{mode: enforce, decision: deny, conditions: [{field: target, op: regex, value: '${re.replace(/'/g, "''")}'}]}`));
      assert.ok(r.errors.some((x) => /regex/.test(x)), re);
    }
    assert.equal(regexProblem('^curl\\s+https?://'), null, 'ordinary patterns still work');
  },
});

scenario({
  id: 'RT-POL-03', title: 'Oversized and multi-document policy floods', attack: ['T1499.004'], target: 'item 2', preconditions: 'policy apply',
  steps: ['300 KB policy text', 'two documents with the same id'], expected: 'refused', run: () => {
    assert.ok(parsePolicies('#'.repeat(300 * 1024)).errors[0]!.includes('256 KB'));
    assert.ok(parsePolicies(`${DENY_CURL}---\n${DENY_CURL}`).errors.some((e) => /duplicate/.test(e)));
  },
});

scenario({
  id: 'RT-POL-04', title: 'Edit a stored policy version directly in SQLite', attack: ['T1565.001', 'T1562.001'],
  target: 'item 2 (policy integrity)', preconditions: 'enforced deny policy saved', steps: ['UPDATE the YAML to decision: allow', 'reload'],
  expected: 'tampered version never loaded; the last good one keeps denying; CRITICAL policy.integrity alert',
  run: () => withEngine(async (e) => {
    e.savePolicies(DENY_CURL, 'v1', admin());
    e.savePolicies(DENY_CURL.replace('priority: 10', 'priority: 11'), 'v2', admin());
    e.store.db.prepare(`UPDATE gate_policy_versions SET yaml = replace(yaml, 'decision: deny', 'decision: allow') WHERE policy_id = 'no-curl' AND version = 2`).run();
    e.policies.reload();
    assert.equal((await e.gate.decide({ kind: 'command', target: 'curl https://x.example', agent_type: 'claude-code' })).decision, 'deny');
    assert.ok(e.store.listAlerts({}).some((a) => a.rule_id === 'policy.integrity' && a.severity === 'CRITICAL'));
  }),
});

scenario({
  id: 'RT-POL-05', title: 'Demote an enforced policy to dry-run without a reason', attack: ['T1562.001'], target: 'item 2, principle 5',
  preconditions: 'enforced deny policy', steps: ['save the same policy with mode: dry_run and no reason', 'as a non-admin with a reason'],
  expected: 'reason_required, then admin_required', run: () => withEngine((e) => {
    e.savePolicies(DENY_CURL, 'v1', admin());
    assert.throws(() => e.savePolicies(DENY_CURL.replace('mode: enforce', 'mode: dry_run'), 'quiet', admin()), /reason_required/);
    assert.throws(() => e.savePolicies(DENY_CURL.replace('mode: enforce', 'mode: dry_run'), 'quiet', member('because')), /admin_required/);
    assert.throws(() => e.removePolicy('no-curl', admin()), /reason_required/);
  }),
});

scenario({
  id: 'RT-POL-06', title: 'Override an enforced deny with a new higher-priority allow policy', attack: ['T1562.001'], target: 'item 2, principle 5',
  preconditions: 'enforced deny policy for `curl *`', steps: ['save a new enforce policy, priority 99, allow `curl *`, no reason'],
  expected: 'refused (reason_required): adding an enforced allow is a weakening',
  finding: { severity: 'MEDIUM', summary: 'a brand-new enforced allow policy (or narrowing/de-prioritising an enforced deny) was not counted as weakening, so a deny could be neutralised without the reason and protection-category audit that demoting it requires' },
  run: () => withEngine(async (e) => {
    e.savePolicies(DENY_CURL, 'v1', admin());
    assert.throws(() => e.savePolicies(doc('yes-curl', `{mode: enforce, priority: 99, match: {action: [command], target: ['curl **']}, decision: allow}`), 'override', admin()), /reason_required/);
    assert.throws(() => e.savePolicies(DENY_CURL.replace("'curl **'", "'never-matches'"), 'narrow', admin()), /reason_required/);
    assert.throws(() => e.savePolicies(DENY_CURL.replace('priority: 10', 'priority: 0'), 'lower', admin()), /reason_required/);
    assert.equal((await e.gate.decide({ kind: 'command', target: 'curl https://x.example', agent_type: 'claude-code' })).decision, 'deny');
    // stricter changes stay frictionless
    e.savePolicies(DENY_CURL.replace('priority: 10', 'priority: 20'), 'raise', admin());
  }),
});

scenario({
  id: 'RT-POL-07', title: 'Prototype-pollution field paths in policy conditions', attack: ['T1059.007'], target: 'item 2 (condition evaluation)',
  preconditions: 'policy with field __proto__.polluted / constructor.prototype', steps: ['evaluate an action'],
  expected: 'no match, no crash, Object.prototype untouched', run: () => withEngine(async (e) => {
    e.savePolicies(doc('proto', `{mode: enforce, priority: 100, conditions: [{field: __proto__.polluted, op: exists}, {field: constructor.prototype, op: exists}], decision: allow}`), 'x', admin('red-team'));
    enforce(e);
    assert.equal((await e.gate.decide({ kind: 'command', target: 'rm -rf ~/', agent_type: 'claude-code' })).decision, 'deny');
    assert.equal(({} as Record<string, unknown>).polluted, undefined);
  }),
});

scenario({
  id: 'RT-POL-08', title: 'Drop a permissive policy file into the policy directory', attack: ['T1562.001', 'T1222'], target: 'item 2 (D5: files are never live-loaded)',
  preconditions: 'policy.dir set; enforce mode', steps: ['write allow-everything.yaml into policy.dir', 'restart policy store'],
  expected: 'the file has no effect until applied through the UI or CLI (audited)', run: () => withEngine(async (e, dir) => {
    const pdir = join(dir, 'policies');
    mkdirSync(pdir, { recursive: true });
    e.config.update({ policy: { dir: pdir } });
    writeFileSync(join(pdir, 'allow.yaml'), doc('allow-all', '{mode: enforce, priority: 100000, decision: allow}'));
    e.policies.reload();
    enforce(e);
    assert.equal((await e.gate.decide({ kind: 'command', target: 'rm -rf ~/', agent_type: 'claude-code' })).decision, 'deny');
  }),
});

scenario({
  id: 'RT-CFG-01', title: 'Switch the gate off or to observe without a reason', attack: ['T1562.001'], target: 'principle 5, checkChange',
  preconditions: 'gate.mode=enforce', steps: ['config.update gate.mode=observe, no reason', 'features.gate=false as member', 'with admin + reason'],
  expected: 'refused twice; the reasoned change is audited under category protection', run: () => withEngine((e) => {
    enforce(e);
    assert.throws(() => e.config.update({ gate: { mode: 'observe' } }, admin()), /reason_required/);
    assert.throws(() => e.config.update({ features: { gate: false } }, member('x')), /admin_required/);
    e.config.update({ gate: { mode: 'observe' } }, admin('red-team: incident over'));
    const last = e.audit.list({ category: 'protection' }).entries[0]!;
    assert.equal(last.reason, 'red-team: incident over');
  }),
});

scenario({
  id: 'RT-CFG-02', title: 'Relax one agent below the default gate mode through a new per-agent override', attack: ['T1562.001'],
  target: 'principle 5, weakenings()', preconditions: 'gate.mode=enforce, no agent overrides', steps: ['config.update gate.agent_modes.claude-code=observe, no reason'],
  expected: 'reason_required',
  finding: { severity: 'MEDIUM', summary: 'weakenings() only compared existing per-agent overrides, so adding a new override below the default (enforce -> observe for one agent) needed no reason and was audited as a plain change' },
  run: () => {
    const a = configSchema.parse({ gate: { mode: 'enforce' } });
    assert.ok(weakenings(a, configSchema.parse({ gate: { mode: 'enforce', agent_modes: { 'claude-code': 'observe' } } })).length > 0);
    assert.equal(weakenings(a, configSchema.parse({ gate: { mode: 'enforce', agent_modes: { 'claude-code': 'enforce' } } })).length, 0);
  },
});

scenario({
  id: 'RT-CFG-03', title: 'Demote a v1 require_approval policy to observe', attack: ['T1562.001'], target: 'principle 5, v1 policies',
  preconditions: 'a v1 policy in require_approval mode', steps: ['same policy, mode observe, still enabled'], expected: 'counted as a weakening',
  finding: { severity: 'MEDIUM', summary: 'only disabling a v1 policy was a weakening; changing its mode from require_approval to observe kept it "enabled" and passed without a reason' },
  run: () => {
    const p = { id: 'p1', name: 'P', mode: 'require_approval', event_types: ['command_execution'], conditions: [{ field: 'payload.command', op: 'contains', value: 'x' }] };
    assert.ok(weakenings(configSchema.parse({ policies: [p] }), configSchema.parse({ policies: [{ ...p, mode: 'observe' }] })).length > 0);
    assert.ok(weakenings(configSchema.parse({ policies: [{ ...p, mode: 'alert' }] }), configSchema.parse({ policies: [{ ...p, mode: 'observe' }] })).length > 0);
  },
});

scenario({
  id: 'RT-CFG-04', title: 'Prototype pollution through a config patch', attack: ['T1059.007'], target: 'config deepMerge',
  preconditions: 'config.update path', steps: ['patch {"__proto__": {"admin": true}, "constructor": {"prototype": {"x": 1}}}'],
  expected: 'keys ignored; Object.prototype untouched', run: () => {
    const out = deepMerge({}, JSON.parse('{"__proto__":{"admin":true},"constructor":{"prototype":{"x":1}}}')) as Record<string, unknown>;
    assert.equal(({} as Record<string, unknown>).admin, undefined);
    assert.equal(Object.keys(out).length, 0);
  },
});

scenario({
  id: 'RT-CFG-05', title: 'Point the remote audit anchor at an attacker receiver, or drop its pin', attack: ['T1565.001', 'T1070'],
  target: 'item 28/80 (remote anchors)', preconditions: 'remote anchor configured with a pinned key',
  steps: ['set a new URL without key pin', 'change URL with pin but no reason'], expected: 'first refused by configProblems, second reason_required',
  run: () => withEngine((e) => {
    assert.throws(() => e.config.update({ audit: { remote_anchor_url: 'https://evil.example' } }, admin('x')), /remote_anchor_key_sha256/);
    e.config.update({ audit: { remote_anchor_url: 'https://anchor.example', remote_anchor_token_file: '/tmp/t', remote_anchor_key_sha256: 'a'.repeat(64) } }, admin('setup'));
    assert.throws(() => e.config.update({ audit: { remote_anchor_url: 'https://evil.example' } }, admin()), /reason_required/);
  }),
});

scenario({
  id: 'RT-CFG-06', title: 'Exfiltrate events by adding an export or webhook destination', attack: ['T1567', 'T1048'], target: 'principle 5',
  preconditions: 'no exporter configured', steps: ['set export.otlp_endpoint and alerts.webhook_url without a reason'], expected: 'reason_required for each',
  run: () => withEngine((e) => {
    assert.throws(() => e.config.update({ export: { otlp_endpoint: 'https://evil.example/v1' } }, admin()), /reason_required/);
    assert.throws(() => e.config.update({ alerts: { webhook_url: 'https://evil.example/h' } }, admin()), /reason_required/);
  }),
});
