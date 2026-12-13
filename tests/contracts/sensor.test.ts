import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { generateKeyPairSync, randomBytes, sign, verify } from 'node:crypto';
import { z } from 'zod';
import {
  SENSOR_MIRRORS, SENSOR_EVENT_KINDS, CAPABILITY, ACTIVATION_STATUS, COMMAND_KIND, RESULT_STATUS, PRIVILEGED_CAPABILITY_NAMES, frameSchema,
  frame, splitFrames, helloSigningMessage, MAX_FRAME_BYTES,
} from '../../src/contracts/sensor.ts';
import { PRIVILEGED_CAPABILITIES } from '../../src/contracts/policy.ts';
import { parseProto } from './proto.ts';

const proto = parseProto('cortextrace/sensor/v1/sensor.proto', readFileSync(new URL('../../proto/cortextrace/sensor/v1/sensor.proto', import.meta.url), 'utf8'));
const msg = (n: string) => proto.messages.find((m) => m.name === n)!;
const keys = (s: z.ZodType) => Object.keys((s as unknown as z.ZodObject).shape).sort();
const H = 'a'.repeat(64);
const ENV = { envelope_version: 1, payload_type: 'command', payload: 'e30=', sha256: H, signature: { alg: 'Ed25519', key_id: 'k', value: 'A'.repeat(86) + '==' } };

test('contract 8: the zod mirror matches sensor.proto field for field', () => {
  assert.equal(proto.package, 'cortextrace.sensor.v1');
  for (const [name, schema] of Object.entries(SENSOR_MIRRORS)) {
    const m = msg(name);
    assert.ok(m, `proto message ${name}`);
    assert.deepEqual(keys(schema), m.fields.map((f) => f.name).sort(), name);
  }
  const ev = msg('SensorEvent');
  const kinds = ev.fields.filter((f) => f.oneof === 'kind');
  assert.deepEqual(kinds.map((f) => f.name).sort(), Object.keys(SENSOR_EVENT_KINDS).sort(), 'one oneof member per payload subtype');
  for (const k of kinds) assert.deepEqual(msg(k.type).fields.map((f) => f.name).sort(), keys(SENSOR_EVENT_KINDS[k.name]!), `${k.type} mirrors the ${k.name} payload`);
  const enumValues = (n: string) => proto.enums.find((e) => e.name === n)!.values.slice(1).map((v) => v.name);
  assert.deepEqual(enumValues('Capability'), [...CAPABILITY]);
  assert.deepEqual(enumValues('ActivationStatus'), [...ACTIVATION_STATUS]);
  assert.deepEqual(enumValues('CommandKind'), [...COMMAND_KIND]);
  assert.deepEqual(enumValues('ResultStatus'), [...RESULT_STATUS]);
  assert.deepEqual(PRIVILEGED_CAPABILITY_NAMES, [...CAPABILITY], 'capabilities match the bundle privileged_mode list');
  assert.equal(PRIVILEGED_CAPABILITIES.length, CAPABILITY.length);
  for (const m of proto.messages) assert.ok(SENSOR_MIRRORS[m.name] || kinds.some((k) => k.type === m.name), `${m.name} has a zod mirror`);
});

test('contract 8: frames round-trip and enforce one body, authority and activation inputs', () => {
  const f = (body: Record<string, unknown>) => ({ protocol_version: 1, seq: 1, sent_at_ms: 1, ...body });
  const ok = (v: unknown) => { const r = frameSchema.safeParse(v); assert.ok(r.success, JSON.stringify(r.error?.issues?.slice(0, 2))); };
  const bad = (v: unknown, why: string) => assert.ok(!frameSchema.safeParse(v).success, why);
  ok(f({ hello: { min_protocol_version: 1, max_protocol_version: 1, engine_version: '2.0.0', nonce: randomBytes(32), device_id: 'd', os_user: 'u', engine_pid: 42 } }));
  bad(f({ hello: { min_protocol_version: 1, max_protocol_version: 1, engine_version: '2.0.0', nonce: randomBytes(8), device_id: 'd', os_user: 'u', engine_pid: 42 } }), 'nonce length');
  bad(f({ heartbeat: { events_sent: 0, events_dropped: 0, queue_depth: 0, cpu_percent: 0, rss_bytes: 0, degraded: [] }, goodbye: { reason: 'x' } }), 'exactly one body');
  bad({ protocol_version: 1, seq: 0, sent_at_ms: 1, goodbye: { reason: 'x' } }, 'seq starts at 1');
  ok(f({ event: { event_id: 'e', observed_at_ms: 1, process_start: { pid: 5, ppid: null, exe: '/bin/sh', sha256: null, signer: null, user: 'u', cmdline: 'sh', parent_chain: [] } } }));
  ok(f({ event: { event_id: 'e', observed_at_ms: 1, usb: { action: 'copy', device_class: 'mass_storage', vendor_id: null, product_id: null, serial_sha256: null, files_count: 1, bytes: 10 } } }));
  bad(f({ event: { event_id: 'e', observed_at_ms: 1, dlp: { channel: 'clipboard', rule_id: 'r', action: 'block', file_sha256: null, classification: null, destination: null, justification_given: false, content: 'secret text' } } }), 'no content in DLP events');
  ok(f({ privileged_activation: { bundle: { ...ENV, payload_type: 'policy_bundle' }, consent_record: Buffer.from('{}'), os_user: 'u', requested: ['CAPABILITY_EDR'] } }));
  bad(f({ privileged_activation: { bundle: null, consent_record: Buffer.from('{}'), os_user: 'u', requested: ['CAPABILITY_EDR'] } }), 'activation needs a signed bundle');

  const cmd = (c: Record<string, unknown>) => f({ command: { command_id: 'c1', fleet_command: null, bundle_sha256: '', rule_id: '', ...c } });
  ok(cmd({ kind: 'COMMAND_KIND_ISOLATE_NETWORK', fleet_command: ENV, isolate: { allow_hosts: ['fleet.example.com'] } }));
  bad(cmd({ kind: 'COMMAND_KIND_ISOLATE_NETWORK', bundle_sha256: H, rule_id: 'r', isolate: { allow_hosts: [] } }), 'isolation needs a fleet-signed command');
  ok(cmd({ kind: 'COMMAND_KIND_BLOCK_APP', bundle_sha256: H, rule_id: 'app-1', app: { match_type: 'hash', value: H, action: 'block' } }));
  bad(cmd({ kind: 'COMMAND_KIND_BLOCK_APP', app: { match_type: 'hash', value: H, action: 'block' } }), 'no authority: the user-level engine alone cannot command the sensor');
  bad(cmd({ kind: 'COMMAND_KIND_KILL_PROCESS', fleet_command: ENV, bundle_sha256: H, rule_id: 'r', process: { pid: 1, sha256: null, tree: true } }), 'two authorities');
});

test('contract 8: length-prefixed framing and the signed hello', () => {
  const a = Buffer.from('first'), b = Buffer.from('second frame');
  const wire = Buffer.concat([frame(a), frame(b)]);
  const part = splitFrames(wire.subarray(0, wire.length - 3));
  assert.deepEqual(part.frames.map(String), ['first']);
  const all = splitFrames(Buffer.concat([part.rest, wire.subarray(wire.length - 3)]));
  assert.deepEqual(all.frames.map(String), ['second frame']);
  assert.equal(all.rest.length, 0);
  const huge = Buffer.alloc(4); huge.writeUInt32BE(MAX_FRAME_BYTES + 1);
  assert.throws(() => splitFrames(huge), /exceeds/);

  const { publicKey, privateKey } = generateKeyPairSync('ed25519');
  const en = randomBytes(32), sn = randomBytes(32);
  const sig = sign(null, helloSigningMessage(en, sn, 4242), privateKey);
  assert.ok(verify(null, helloSigningMessage(en, sn, 4242), publicKey, sig));
  assert.ok(!verify(null, helloSigningMessage(en, sn, 4243), publicKey, sig), 'bound to the engine pid the sensor saw');
  assert.ok(!verify(null, helloSigningMessage(randomBytes(32), sn, 4242), publicKey, sig), 'bound to the engine nonce (no replay)');
});
