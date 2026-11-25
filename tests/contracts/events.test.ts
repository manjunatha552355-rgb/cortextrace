import { test } from 'node:test';
import assert from 'node:assert/strict';
import {
  EVENT_TYPES, AGENT_EVENT_TYPES, ENGINE_EVENT_TYPES, PAYLOAD_SCHEMAS, DETECTION_TYPES, DETECTION_DETAIL_SCHEMAS, SENSOR_SUBTYPES,
  eventSchema, makeEvent, upgradeEvent, payloadProblems, type EventType,
} from '../../src/core/schema.ts';
import { apiEventSchema } from '../../src/api/server.ts';
import { withEngine, claudePre } from '../helpers.ts';

const H = 'a'.repeat(64);
const FP = '3f9a01bc';

/** One valid payload per event type (v1 types: a typical adapter payload). */
const VALID_PAYLOADS: Record<EventType, Record<string, unknown>> = {
  agent_started: { executable: '/usr/bin/claude' }, agent_stopped: {}, session_started: { cwd: '/w' }, session_completed: { reason: 'exit' },
  prompt_observed: { prompt_length: 12, prompt_sha256: H }, response_metadata: { model: 'm', input_tokens: 1, output_tokens: 2, cost_usd: 0.01 },
  tool_call: { tool_name: 'Bash', arguments: { command: 'ls' } }, tool_result: { tool_name: 'Bash', success: true, output_length: 3 },
  command_execution: { command: 'ls -la', cwd: '/w', exit_code: 0, extra_adapter_key: 1 }, process_started: { executable: '/bin/sh' }, process_exited: { exit_code: 0 },
  file_created: { path: '/w/a' }, file_modified: { path: '/w/a', size: 3 }, file_deleted: { path: '/w/a' }, file_read: { path: '/w/.env' }, directory_access: { pattern: '**/*.ts' },
  network_connection_metadata: { host: 'api.example.com', remote_port: 443 }, mcp_call: { mcp_server: 'fs', mcp_tool: 'read' }, mcp_server_activity: { mcp_server: 'fs' },
  approval_requested: { approval_id: 'ap1' }, approval_granted: { approval_id: 'ap1' }, approval_denied: { approval_id: 'ap1', reason: 'no' },
  authentication_event: { method: 'oauth', outcome: 'success' }, error: { message: 'x' }, warning: { message: 'y' },
  security_detection: { rule_id: 'r1', detection_type: 'rule', details: { rule_id: 'r1' } }, policy_violation: { rule_id: 'p1' },
  gate_decision: { decision_id: 'd1', action_kind: 'command', target: 'rm -rf ~', tool_name: 'Bash', would_decision: 'deny', decided_by: 'rule', mode: 'enforce', rule_ids: ['cmd.x'], policy_ids: [], reason: 'destructive', latency_ms: 1.2 },
  secret_requested: { request_id: 'q1', ref_id: 'gh-ci', purpose: 'publish', ttl_s: 900, decision_id: 'd1' },
  secret_issued: { token_id: 't1', ref_id: 'gh-ci', vault_id: 'v1', fingerprint: FP, ttl_s: 900, expires_at: 1, revocable: true, dynamic: false, delivery: 'env' },
  secret_revoked: { token_id: 't1', ref_id: 'gh-ci', fingerprint: FP, cause: 'ttl', lease_revoked: true },
  redaction_applied: { detector: 'aws_key', count: 2, destination: 'api.openai.com', mode: 'redact', direction: 'request', placeholder_ids: ['aws_key:3f9a'] },
  egress_blocked: { host: 'evil.example', remote_port: 443, reason: 'not allowlisted', blocked_id: 'b1' },
  mcp_server_discovered: { server_id: 's1', name: 'fs', transport: 'stdio', source: 'config', source_digest: null, publisher: null, version: '1.0.0', config_path: '/h/.claude.json' },
  mcp_manifest_changed: { server_id: 's1', previous_sha256: H, sha256: 'b'.repeat(64), added: [], removed: [], changed: ['read'], poisoning_signals: ['zero_width'], action: 'blocked' },
  package_installed: { ecosystem: 'npm', name: 'left-pad', version: '1.3.0', verdict: 'allow', risk_score: 5, signals: [] },
  canary_triggered: { canary_id: 'c1', kind: 'honey_file', location: '/h/passwords.xlsx', trigger: 'file_read', actor: 'agent' },
  rollback_performed: { snapshot_id: 'sn1', scope: 'session', files_count: 100, bytes: 1024, conflicts: 0, trigger: 'user' },
  consent_given: { consent_id: 'k1', notice_version: '2026-11', notice_sha256: H, language: 'en', items: ['baseline'], method: 'click' },
  consent_withdrawn: { consent_id: 'k1', notice_version: '2026-11', items: ['replay'], tier: 'optional', escalation_id: null },
  protection_disabled: { component: 'sensor', route: 'process_stopped', by: 'unknown', audit_seq: 12 },
  device_action: { command_id: 'cmd1', action: 'isolate', status: 'applied', issued_by: 'alice@corp', detail: 'ok' },
  sensor_event: { subtype: 'process_start', pid: 10, ppid: 1, exe: '/bin/sh', sha256: H, signer: null, user: 'u', cmdline: 'sh -c x', parent_chain: ['/sbin/init'] },
  integrity_failed: { component: 'policy', expected_sha256: H, actual_sha256: 'c'.repeat(64), detail: 'stored yaml modified' },
  browser_action: { url_host: 'bank.example', action: 'submit_form', automated: true, automation: 'playwright', sensitive_domain: true, field_types: ['password'] },
  removable_media: { action: 'copy', device_class: 'mass_storage', vendor_id: '0781', product_id: '5581', serial_sha256: H, files_count: 3, bytes: 4096 },
};

test('contract 1: event types partition into agent (v1) and engine-only (v2) types, each with a payload schema', () => {
  assert.deepEqual([...AGENT_EVENT_TYPES, ...ENGINE_EVENT_TYPES], [...EVENT_TYPES]);
  assert.equal(AGENT_EVENT_TYPES.length, 27, 'the 27 v1 types stay agent-submittable');
  for (const t of ['gate_decision', 'secret_requested', 'secret_issued', 'secret_revoked', 'redaction_applied', 'egress_blocked', 'mcp_server_discovered', 'mcp_manifest_changed',
    'package_installed', 'canary_triggered', 'rollback_performed', 'consent_given', 'consent_withdrawn', 'protection_disabled', 'device_action', 'sensor_event',
    'integrity_failed', 'browser_action', 'removable_media'] as const) assert.ok(ENGINE_EVENT_TYPES.includes(t), t);
  for (const t of EVENT_TYPES) assert.ok(PAYLOAD_SCHEMAS[t], `payload schema for ${t}`);
});

test('contract 1: every payload schema accepts its fixture, and full events round-trip', () => {
  for (const t of EVENT_TYPES) {
    assert.equal(payloadProblems(t, VALID_PAYLOADS[t]), null, t);
    const e = makeEvent({ event_type: t, source: 'engine', payload: VALID_PAYLOADS[t] });
    assert.deepEqual(eventSchema.parse(JSON.parse(JSON.stringify(e))), e, t);
  }
});

test('contract 1: v2 payloads are strict (no extra field can carry a secret) and reject malformed values', () => {
  for (const t of ENGINE_EVENT_TYPES) {
    assert.ok(payloadProblems(t, { ...VALID_PAYLOADS[t], value: 'AKIAIOSFODNN7EXAMPLE' }), `${t} refuses an extra field`);
  }
  assert.ok(payloadProblems('secret_issued', { ...VALID_PAYLOADS.secret_issued, fingerprint: 'not-hex!' }));
  assert.ok(payloadProblems('redaction_applied', { ...VALID_PAYLOADS.redaction_applied, placeholder_ids: ['AKIAIOSFODNN7EXAMPLE'] }), 'placeholders only');
  assert.ok(payloadProblems('device_action', { ...VALID_PAYLOADS.device_action, action: 'format_disk' }));
  assert.ok(payloadProblems('sensor_event', { subtype: 'keylogger' }));
  assert.ok(payloadProblems('consent_withdrawn', { ...VALID_PAYLOADS.consent_withdrawn, comment: 'my private reason' }), 'the withdrawal comment never enters an event');
  assert.ok(payloadProblems('file_read', { path: 5 }), 'v1 payloads still type-check known keys');
});

test('contract 1: detection details and sensor subtypes are complete', () => {
  assert.deepEqual(Object.keys(DETECTION_DETAIL_SCHEMAS).sort(), [...DETECTION_TYPES].sort());
  assert.ok(DETECTION_DETAIL_SCHEMAS.exfil_correlation.safeParse({ secret_event_id: 'a', egress_event_id: 'b', delta_s: 4, destination: 'x.io', reputation: 'new_domain', bytes_out: 10, score: 85 }).success);
  assert.ok(!DETECTION_DETAIL_SCHEMAS.email_exfil.safeParse({ mail_event_id: 'a', egress_event_id: 'b', delta_s: 1, sender_domain: 'corp', subject_sha256: H, destination: 'x', label: null, body: 'mail text' }).success);
  assert.ok(SENSOR_SUBTYPES.length >= 14);
});

test('contract 1: v1 events stay readable and v1 ingest stays accepted; v2 types are refused on ingest', () => {
  const v1 = { ...makeEvent({ event_type: 'command_execution', source: 'api', payload: { command: 'ls' } }), event_version: 1 } as Record<string, unknown>;
  for (const k of ['tenant_id', 'device_id', 'user_id', 'classification', 'decision', 'attack']) delete v1[k];
  const up = upgradeEvent(v1);
  assert.equal(up.event_version, 2);
  assert.equal(up.decision, 'none');
  assert.ok(apiEventSchema.safeParse({ event_version: 1, event_type: 'tool_call', agent_type: 'custom' }).success);
  assert.ok(apiEventSchema.safeParse({ event_type: 'security_detection', agent_type: 'custom' }).success, 'v1 types unchanged');
  for (const t of ENGINE_EVENT_TYPES) assert.ok(!apiEventSchema.safeParse({ event_type: t, agent_type: 'custom' }).success, `${t} refused`);
});

test('contract 1: the events the engine emits today match their payload contract', async () => {
  await withEngine(async (e) => {
    e.config.update({ gate: { mode: 'enforce' } });
    await e.handleHook('claude-code', 'PreToolUse', claudePre('c1', 'Bash', { command: 'rm -rf ~/' }));
    await e.flush();
    const [g] = e.store.queryEvents({ types: ['gate_decision'] });
    assert.ok(g, 'a gate_decision was emitted');
    assert.equal(payloadProblems('gate_decision', g!.payload), null);
  });
});
