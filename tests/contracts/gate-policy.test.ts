import { test } from 'node:test';
import assert from 'node:assert/strict';
import { generateKeyPairSync, sign, verify, createHash } from 'node:crypto';
import {
  actionRequestSchema, gateResultSchema, gatePolicySchema, policyBundleSchema, signedEnvelopeSchema, signingMessage, parsePolicies,
  guardOutcome, GATE_DECIDE_HTTP, DECIDED_BY, ACTION_KINDS, yamlSha256, type GateResult,
} from '../../src/contracts/index.ts';
import { canonical } from '../../src/storage/audit.ts';
import { withEngine } from '../helpers.ts';

const SPEC_POLICY = `apiVersion: cortextrace.io/v2
kind: Policy
metadata: { id: block-prod-creds, name: Block production credentials, owner: secops }
spec:
  mode: enforce
  priority: 100
  scope: { agents: ["*"], users: ["group:engineering"], devices: ["tag:managed"] }
  match:
    action: [file_read, secret_request]
    target: ["**/.env.production", "vault:kv/prod/*"]
  conditions:
    - field: classification
      op: in
      value: [confidential, restricted]
  decision: ask
  approvers: ["group:secops"]
  message: Production secrets need SecOps approval.
`;

test('contract 2: ActionRequest accepts every kind and refuses malformed requests', () => {
  for (const kind of ACTION_KINDS) assert.ok(actionRequestSchema.safeParse({ kind, target: 'x', agent_type: 'claude-code' }).success, kind);
  assert.ok(!actionRequestSchema.safeParse({ kind: 'format_disk', target: 'x', agent_type: 'a' }).success);
  assert.ok(!actionRequestSchema.safeParse({ kind: 'command', target: '', agent_type: 'a' }).success);
  assert.ok(!actionRequestSchema.safeParse({ kind: 'command', target: 'ls', agent_type: 'bad type!' }).success);
});

test('contract 2: the live gate returns a body that satisfies gateResultSchema, and identity is engine-assigned', async () => {
  await withEngine(async (e) => {
    const r = await e.decideAction({ kind: 'file_read', target: '/w/README.md', agent_type: 'custom', user_id: 'forged', classification: 'public' });
    assert.ok(gateResultSchema.safeParse(r).success, JSON.stringify(gateResultSchema.safeParse(r).error?.issues));
    assert.equal(r.decision, 'allow');
  });
  const bad = { decision_id: 'd', decision: 'maybe', would_decision: 'allow', decided_by: 'rule', mode: 'observe', severity: 'INFO', risk_score: 0, rule_ids: [], policy_ids: [], reason: '', approval_id: null, latency_ms: 0 };
  assert.ok(!gateResultSchema.safeParse(bad).success);
  assert.equal(GATE_DECIDE_HTTP.router, 'ingest', 'agents can ask, never answer');
  assert.ok(DECIDED_BY.includes('abandoned'));
});

test('contract 2: SDK guard() outcome mapping fails closed', () => {
  const res = (decision: GateResult['decision']) => ({ decision } as GateResult);
  assert.deepEqual(guardOutcome(res('allow')), { allowed: true, failed_open: false });
  assert.equal(guardOutcome(res('deny')).allowed, false);
  assert.equal(guardOutcome(res('ask')).allowed, false, 'an SDK has no prompt: a v1-style ask is a deny');
  assert.equal(guardOutcome(null).allowed, false, 'unreachable + risky + default closed = deny');
  assert.deepEqual(guardOutcome(null, 'closed', false), { allowed: true, failed_open: true }, 'read-only kinds fail open');
  assert.deepEqual(guardOutcome(null, 'open'), { allowed: true, failed_open: true });
});

test('contract 3: the spec example policy parses; unknown fields and unsafe regex are refused', () => {
  const r = parsePolicies(SPEC_POLICY);
  assert.deepEqual(r.errors, []);
  assert.equal(r.policies[0]!.metadata.id, 'block-prod-creds');
  assert.ok(!gatePolicySchema.safeParse({ ...r.policies[0], spec: { ...r.policies[0]!.spec, sudo: true } }).success, 'strict');
  assert.ok(parsePolicies(SPEC_POLICY.replace('    - field: classification', '    - field: target\n      op: regex\n      value: ["(a+)+$"]\n    - field: classification')).errors.length);
});

const bundle = () => ({
  apiVersion: 'cortextrace.io/v2', kind: 'PolicyBundle', bundle_id: 'b-1', tenant_id: 't-acme', sequence: 7,
  scope: { type: 'group', id: 'engineering' }, priority: 10, created_at: 1, created_by: 'alice@acme', expires_at: null, min_engine_version: '2.0.0',
  policies: [{ policy_id: 'block-prod-creds', version: 3, sha256: yamlSha256(SPEC_POLICY), yaml: SPEC_POLICY }],
  settings: { values: { gate: { mode: 'ask_on_risky' } }, locked: ['gate.mode'] },
  notice: { version: '2026-11', sha256: 'a'.repeat(64), texts: { en: 'We monitor AI agents.', 'hi-IN': '...' } },
  privileged_mode: { enabled: true, capabilities: ['edr', 'isolation'], notice_version: '2026-11' },
  sections: { egress_rules: { schema_version: 1, items: [] } },
});

test('contract 3: a signed bundle round-trips and verifies with the documented Ed25519 procedure', () => {
  const b = policyBundleSchema.parse(bundle());
  assert.ok(!policyBundleSchema.safeParse({ ...bundle(), sequence: 0 }).success);
  assert.ok(!policyBundleSchema.safeParse({ ...bundle(), sections: { shell_scripts: { schema_version: 1, items: [] } } }).success, 'unknown section');
  assert.ok(!policyBundleSchema.safeParse({ ...bundle(), privileged_mode: { enabled: true, capabilities: ['keylogger'], notice_version: 'x' } }).success);
  for (const p of b.policies) { assert.equal(parsePolicies(p.yaml).errors.length, 0); assert.equal(yamlSha256(p.yaml), p.sha256); }

  const { publicKey, privateKey } = generateKeyPairSync('ed25519');
  const payload = Buffer.from(canonical(b), 'utf8');
  const env = signedEnvelopeSchema.parse({
    envelope_version: 1, payload_type: 'policy_bundle', payload: payload.toString('base64'), sha256: createHash('sha256').update(payload).digest('hex'),
    signature: { alg: 'Ed25519', key_id: 'tenant-acme-2026', value: sign(null, signingMessage('policy_bundle', payload), privateKey).toString('base64') },
  });
  const bytes = Buffer.from(env.payload, 'base64');
  assert.equal(createHash('sha256').update(bytes).digest('hex'), env.sha256);
  assert.ok(verify(null, signingMessage('policy_bundle', bytes), publicKey, Buffer.from(env.signature.value, 'base64')));
  assert.ok(!verify(null, signingMessage('command', bytes), publicKey, Buffer.from(env.signature.value, 'base64')), 'domain separation: a bundle signature is not a command signature');
  const tampered = Buffer.from(canonical({ ...b, sequence: 8 }));
  assert.ok(!verify(null, signingMessage('policy_bundle', tampered), publicKey, Buffer.from(env.signature.value, 'base64')));
  assert.deepEqual(policyBundleSchema.parse(JSON.parse(bytes.toString('utf8'))), b);
});
