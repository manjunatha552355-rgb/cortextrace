import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { fileURLToPath } from 'node:url';
import { z } from 'zod';
import { makeEvent } from '../../src/core/schema.ts';
import {
  FLEET_ROUTES, ROLES, errorSchema, enrolRequest, enrolResponse, ingestBatch, ingestResult, commandCreate, fleetCommandSchema, approvalForward,
  approvalVerdictSchema, consentRecord, auditSegment, streamClientMessage, streamServerMessage, selectorSchema, rolloutRequest, queryRequest, apiKeySchema,
  TWO_PERSON_COMMANDS, INGEST_LIMITS,
} from '../../src/contracts/fleet.ts';
import { FLEET_OPENAPI } from '../../src/contracts/fleet-openapi.ts';
import { GENERATED } from '../../scripts/gen-contracts.ts';
import { checkProtoTree, parseProto } from './proto.ts';

const H = 'a'.repeat(64);
const SIG = 'A'.repeat(86) + '==';
const KEY = 'idem-key-0123456789abcdef';
const CSR = '-----BEGIN CERTIFICATE REQUEST-----\nMIIB\n-----END CERTIFICATE REQUEST-----\n';
const CERT = '-----BEGIN CERTIFICATE-----\nMIIB\n-----END CERTIFICATE-----\n';
const WRITES = new Set(['post', 'put', 'delete']);
const THIRD_PARTY = new Set(['none', 'signed_callback']);

test('contract 5: the OpenAPI document is valid 3.1 shape', () => {
  const doc = FLEET_OPENAPI as Record<string, any>;
  assert.equal(doc.openapi, '3.1.0');
  assert.ok(doc.info.title && doc.info.version);
  const ops = new Set<string>();
  const refs: string[] = [];
  const collect = (v: unknown) => { if (Array.isArray(v)) v.forEach(collect); else if (v && typeof v === 'object') for (const [k, x] of Object.entries(v)) k === '$ref' ? refs.push(x as string) : collect(x); };
  collect(doc);
  for (const r of refs) {
    assert.ok(r.startsWith('#/components/'), r);
    const target = r.slice(2).split('/').reduce((o: any, k) => o?.[k], doc);
    assert.ok(target, `unresolved ${r}`);
  }
  for (const [path, item] of Object.entries(doc.paths as Record<string, Record<string, any>>)) {
    assert.ok(path.startsWith('/v2/') || path === '/healthz' || path === '/readyz', path);
    for (const [method, op] of Object.entries(item)) {
      const where = `${method.toUpperCase()} ${path}`;
      assert.ok(op.operationId && !ops.has(op.operationId), `${where}: unique operationId`);
      ops.add(op.operationId);
      assert.ok(Object.keys(op.responses).length >= 2 && op.responses.default, `${where}: responses`);
      assert.ok(Object.keys(op.responses).some((c) => /^[123]\d\d$/.test(c)), `${where}: a success response`);
      const auth = op['x-auth'] as string[];
      if (auth.some((a) => !THIRD_PARTY.has(a))) {
        assert.ok(op.security.length > 0, `${where}: security required`);
        for (const s of op.security) assert.ok(Object.keys(s).every((k) => k in doc.components.securitySchemes), `${where}: known scheme`);
        assert.ok(op.responses['401'] && op.responses['403'], `${where}: 401 and 403`);
        if (!auth.includes('device')) assert.ok(op['x-roles'].length > 0, `${where}: roles`);
      }
      for (const m of path.matchAll(/\{(\w+)\}/g)) assert.ok(op.parameters.some((p: any) => p.in === 'path' && p.name === m[1]), `${where}: path param ${m[1]}`);
      if (WRITES.has(method)) {
        assert.ok(op.parameters.some((p: any) => p.$ref?.includes('IdempotencyKey')), `${where}: Idempotency-Key`);
        if (!auth.every((a) => THIRD_PARTY.has(a)) && op['x-items'] && !['testPolicy', 'query', 'verifyAudit', 'switchTenant', 'ciTokenExchange'].includes(op.operationId)) {
          assert.ok(op.parameters.some((p: any) => p.$ref === '#/components/parameters/IdempotencyKey'), `${where}: Idempotency-Key required`);
        }
      }
      const cursor = op.parameters.find((p: any) => p.name === 'cursor');
      if (cursor) {
        const limit = op.parameters.find((p: any) => p.name === 'limit');
        assert.equal(limit?.schema.maximum, 500, `${where}: limit max 500`);
        const okSchema = Object.entries(op.responses).find(([c]) => c.startsWith('2'))![1] as any;
        assert.ok(okSchema.content['application/json'].schema.properties.next_cursor, `${where}: next_cursor`);
      }
    }
  }
  assert.equal(doc.components.securitySchemes.deviceMtls.type, 'mutualTLS');
  assert.ok(ops.size >= 60);
  for (const want of ['enrol', 'buildBundle', 'rolloutBundle', 'createCommand', 'approveCommand', 'ingestEvents', 'shipConsent', 'listConsents', 'shipAuditSegment', 'listApprovals', 'approve', 'stream', 'getDeviceBundles', 'getDeviceCommands'])
    assert.ok(ops.has(want), want);
});

test('contract 5: docs/fleet-openapi.json is up to date (npm run contracts:gen)', () => {
  for (const [file, gen] of Object.entries(GENERATED)) {
    const disk = readFileSync(new URL(`../../${file}`, import.meta.url), 'utf8').replace(/\r\n/g, '\n');
    assert.equal(disk, gen(), `${file} is stale: run npm run contracts:gen`);
  }
});

test('contract 5: request and response schemas round-trip valid fixtures and reject invalid ones', () => {
  const ok = (s: z.ZodType, v: unknown) => { const r = s.safeParse(v); assert.ok(r.success, JSON.stringify(r.error?.issues?.slice(0, 3))); assert.deepEqual(s.parse(JSON.parse(JSON.stringify(r.data))), r.data); };
  const bad = (s: z.ZodType, v: unknown, why: string) => assert.ok(!s.safeParse(v).success, why);

  ok(errorSchema, { error: { code: 'not_found', message: 'no such device', request_id: 'r1' } });
  bad(errorSchema, { error: { code: 'teapot', message: '', request_id: 'r' } }, 'unknown error code');

  const enrol = { token: 'x'.repeat(40), csr_pem: CSR, device: { hostname: 'h', os: 'linux', os_version: '6.8', arch: 'x64', hardware_serial_sha256: H, engine_version: '2.0.0', sensor_version: null } };
  ok(enrolRequest, enrol);
  bad(enrolRequest, { ...enrol, tenant_id: 't-other' }, 'tenant is never taken from the request');
  bad(enrolRequest, { ...enrol, csr_pem: 'not a pem' }, 'csr must be PEM');
  ok(enrolResponse, { certificate_pem: CERT, chain_pem: CERT, serial: '01', not_after: 2, renew_after: 1, device_id: 'd1', tenant_id: 't1', server_keys: [{ key_id: 'k1', alg: 'Ed25519', public_key: 'AAAA', purposes: ['policy_bundle', 'command'], not_after: null }], grpc_endpoint: 'https://fleet.example.com:8443', https_endpoint: 'https://fleet.example.com' });
  bad(enrolResponse, { certificate_pem: CERT, chain_pem: CERT, serial: '01', not_after: 2, renew_after: 1, device_id: 'd1', tenant_id: 't1', server_keys: [], grpc_endpoint: 'http://plain', https_endpoint: 'http://plain' }, 'https only, keys required');

  const ev = makeEvent({ event_type: 'tool_call', source: 'hook', payload: { tool_name: 'Bash' } });
  ok(ingestBatch, { batch_id: KEY, device_seq: 4, events: [ev] });
  bad(ingestBatch, { batch_id: KEY, device_seq: 4, events: [] }, 'empty batch');
  bad(ingestBatch, { batch_id: 'short', device_seq: 4, events: [ev] }, 'batch id = idempotency key format');
  ok(ingestResult, { accepted: 1, duplicates: 0, rejected: [], acknowledged_seq: 4 });
  assert.equal(INGEST_LIMITS.max_wire_bytes, 1024 * 1024);

  ok(commandCreate, { type: 'kill', selector: { agent_types: ['claude-code'] }, reason: 'compromised session' });
  bad(commandCreate, { type: 'kill', selector: {}, reason: 'x' }, 'selector needs a target');
  bad(commandCreate, { type: 'kill', selector: { device_ids: ['d1'] }, reason: '  ' }, 'reason required');
  bad(commandCreate, { type: 'reboot', selector: { device_ids: ['d1'] }, reason: 'x' }, 'unknown type');
  assert.ok(TWO_PERSON_COMMANDS.includes('wipe_selective'));
  ok(fleetCommandSchema, { command_id: 'c1', tenant_id: 't1', type: 'isolate', device_ids: ['d1'], device_tags: [], session_ids: [], agent_types: [], params: { allow_hosts: ['fleet.example.com'] }, issued_by: 'alice', approved_by: null, reason: 'investigation', issued_at: 1, expires_at: 2, nonce: 'n'.repeat(16) });

  const fwd = { approval_id: 'a1', decision_id: 'd1', severity: 'HIGH', risk_score: 70, action: { kind: 'command', target: 'npm publish', tool_name: 'Bash' }, agent_type: 'claude-code', session_id: 's', user_id: null, rule_ids: [], policy_ids: ['p'], approvers: ['group:secops'], explanation: { what: 'publish', why: 'release', next: 'approve or deny' }, expires_at: 9 };
  ok(approvalForward, fwd);
  bad(approvalForward, { ...fwd, device_id: 'forged' }, 'device id comes from the certificate');
  ok(approvalVerdictSchema, { approval_id: 'a1', device_id: 'd1', tenant_id: 't1', verdict: 'deny', approver: 'bob', reason: 'no', decided_at: 1, expires_at: 2, nonce: 'n'.repeat(16) });

  const consent = { consent_id: 'k1', user_id: 'u1', notice_version: '2026-11', notice_sha256: H, language: 'en', choices: { baseline: true, replay: false }, status: 'given', method: 'click', given_at: 1, withdrawn_at: null, app_version: '2.0.0', device_signature: SIG, shared_comment: null };
  ok(consentRecord, consent);
  bad(consentRecord, { ...consent, status: 'deleted' }, 'no delete status');

  const entry = { seq: 1, ts: 1, tenant_id: null, actor: { type: 'system', id: 'x', role: null, via: 'engine' }, action: 'a.b', category: 'system', target: 't', subject: null, before: null, after: null, reason: null, request_id: 'r', links: {}, prev_hash: '0'.repeat(64), hash: H };
  ok(auditSegment, { prev_hash: '0'.repeat(64), entries: [entry], head_signature: SIG });
  bad(auditSegment, { prev_hash: '0'.repeat(64), entries: [{ ...entry, category: 'misc' }], head_signature: SIG }, 'audit category');

  ok(streamClientMessage, { type: 'subscribe', id: '1', topics: [{ topic: 'approvals' }, { topic: 'events', filter: { min_severity: 'HIGH' } }] });
  bad(streamClientMessage, { type: 'subscribe', id: '1', topics: [{ topic: 'secrets' }] }, 'unknown topic');
  ok(streamServerMessage, { type: 'message', topic: 'approvals', seq: 0, data: { approval_id: 'a1' } });
  ok(selectorSchema, { device_tags: ['managed'] });
  ok(rolloutRequest, { stages: [{ percent: 5, selector: { groups: ['canary'] } }, { percent: 100 }] });
  ok(queryRequest, { from: 1, to: 2, filters: { decision: 'deny' } });
  bad(apiKeySchema, { key_id: 'k', name: 'n', scopes: ['ingest'], prefix: 'nope', created_by: 'a', created_at: 1, expires_at: null, last_used_at: null, revoked_at: null }, 'ctk_ prefix');
});

test('contract 5: route table invariants (roles, auth, device routes, two-person commands)', () => {
  for (const r of FLEET_ROUTES) {
    for (const role of r.roles) assert.ok((ROLES as readonly string[]).includes(role), `${r.op}: role ${role}`);
    if (r.path.includes('/devices/self/')) assert.deepEqual(r.auth, ['device'], `${r.op}: self routes are device-only`);
    if (r.auth.includes('device')) assert.ok(r.path.includes('/devices/self/') || r.op === 'ingestEvents', `${r.op}: device routes live under /v2/devices/self`);
    if (/^(create|approve)Command$|^createDeviceAction$|^createApiKey$|^createRoleBinding$|^createTenant$/.test(r.op)) assert.ok(r.step_up, `${r.op}: step-up`);
  }
  for (const op of ['approveCommand', 'approve', 'deny', 'createDeviceAction']) assert.deepEqual(FLEET_ROUTES.find((r) => r.op === op)!.auth, ['user'], `${op}: a person, never an API key`);
});

test('contract 5: fleet protos are structurally valid', () => {
  const files = checkProtoTree(fileURLToPath(new URL('../../proto', import.meta.url)));
  const fleet = files.filter((f) => f.package === 'cortextrace.fleet.v1');
  const services = fleet.flatMap((f) => f.services.map((s) => s.name));
  for (const s of ['EventStream', 'PolicyService', 'CommandService', 'DeviceService', 'GovernanceService']) assert.ok(services.includes(s), s);
  const push = fleet.flatMap((f) => f.services).find((s) => s.name === 'EventStream')!.rpcs[0]!;
  assert.ok(push.clientStream && push.serverStream, 'EventStream.Push is bidirectional');
});

test('contract 5: the proto checker catches broken files', () => {
  const head = 'syntax = "proto3";\npackage a.b;\n';
  assert.throws(() => parseProto('x', `${head}message M { string a = 1; string b = 1; }`), /used twice/);
  assert.throws(() => parseProto('x', `${head}message M { string a = 1; oneof o { string b = 1; } }`), /used twice/);
  assert.throws(() => parseProto('x', `${head}message M { string a = 1;`), /end of file/);
  assert.throws(() => parseProto('x', `${head}enum E { E_A = 1; }`), /first value must be 0/);
  assert.throws(() => parseProto('x', 'syntax = "proto2";\npackage a;'), /proto3/);
  assert.throws(() => parseProto('x', 'syntax = "proto3";\nmessage M {}'), /missing package/);
  assert.throws(() => parseProto('x', `${head}message M { reserved 2; string a = 2; }`), /reserved/);
  assert.doesNotThrow(() => parseProto('x', `${head}message M { map<string, int64> m = 1; repeated M kids = 2; }`));
});
