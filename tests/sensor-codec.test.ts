// WS-H: minimal proto3 codec for contract 8 (no protobuf dependency).
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { randomBytes } from 'node:crypto';
import { parseProto } from './contracts/proto.ts';
import { DESCRIPTORS, ENUMS, encodeFrame, decodeFrame, encodeMessage, decodeMessage } from '../src/sensor/codec.ts';
import { SENSOR_EVENT_KINDS } from '../src/contracts/sensor.ts';
import type { Frame } from '../src/sensor/types.ts';
import { ATOMIC_MAP } from '../src/sensor/attack-map.ts';
import { H } from './sensor-fixtures.ts';

const read = (p: string) => readFileSync(new URL(`../proto/${p}`, import.meta.url), 'utf8');
const sensor = parseProto('cortextrace/sensor/v1/sensor.proto', read('cortextrace/sensor/v1/sensor.proto'));
const common = parseProto('cortextrace/fleet/v1/common.proto', read('cortextrace/fleet/v1/common.proto'));
const ENV = { envelope_version: 1, payload_type: 'command', payload: 'e30=', sha256: H('a'), signature: { alg: 'Ed25519', key_id: 'k', value: Buffer.alloc(64, 7).toString('base64') } } as const;

test('codec descriptors match sensor.proto and common.proto field for field (names, numbers, types, repeated, oneof)', () => {
  const protoMsgs = [...sensor.messages, ...common.messages.filter((m) => m.name === 'SignedEnvelope')];
  assert.deepEqual(Object.keys(DESCRIPTORS).sort(), protoMsgs.map((m) => m.name).sort());
  const typeOf = (t: string) => (t === 'cortextrace.fleet.v1.SignedEnvelope' ? 'msg:SignedEnvelope' : ENUMS[t] ? `enum:${t}` : /^[A-Z]/.test(t) ? `msg:${t}` : t);
  for (const m of protoMsgs) {
    const want = m.fields.map((f) => ({ name: f.name, no: f.number, type: typeOf(f.type), repeated: f.repeated, oneof: f.oneof }));
    const got = DESCRIPTORS[m.name]!.map((d) => ({ name: d.name, no: d.no, type: d.type, repeated: !!d.repeated, oneof: d.oneof ?? null }));
    assert.deepEqual(got, want, m.name);
  }
  for (const e of sensor.enums) assert.deepEqual(ENUMS[e.name], e.values.sort((a, b) => a.number - b.number).map((v) => v.name), e.name);
  // `optional` in the proto <-> nullable in the zod mirror
  const src = read('cortextrace/sensor/v1/sensor.proto');
  for (const [m, fields] of Object.entries(DESCRIPTORS)) for (const d of fields) {
    if (m === 'SignedEnvelope' || d.oneof || d.repeated) continue;
    const block = src.slice(src.indexOf(`message ${m} {`));
    const decl = new RegExp(`\\n\\s*optional\\s+\\S+\\s+${d.name}\\s*=\\s*${d.no};`).test(block.slice(0, block.indexOf('\n}')));
    assert.equal(!!d.optional, decl, `${m}.${d.name} optional`);
  }
});

test('every frame body and every telemetry kind round-trips through the wire and the zod mirror', () => {
  const f = (body: Partial<Frame>, seq = 1): Frame => ({ protocol_version: 1, seq, sent_at_ms: Date.now(), ...body });
  const frames: Frame[] = [
    f({ hello: { min_protocol_version: 1, max_protocol_version: 1, engine_version: '2.0.0', nonce: randomBytes(32), device_id: 'dev-1', os_user: 'dev', engine_pid: 4242 } }),
    f({ hello_ack: { protocol_version: 1, sensor_version: '2.0.0', nonce: randomBytes(32), sensor_key_id: 'sk', signature: randomBytes(64), activation: 'ACTIVATION_STATUS_INACTIVE' } }),
    f({ heartbeat: { events_sent: 2 ** 40, events_dropped: 0, queue_depth: 3, cpu_percent: 1.25, rss_bytes: 1, degraded: ['compat_mode'] } }),
    f({ capability_report: { available: ['CAPABILITY_EDR', 'CAPABILITY_ISOLATION'], active: [], missing_approvals: [{ approval: 'driver', detail: 'attestation signing pending' }], compat_mode: true, other_edr: 'Microsoft Defender for Endpoint' } }),
    f({ privileged_activation: { bundle: { ...ENV, payload_type: 'policy_bundle' }, consent_record: Buffer.from('{}'), os_user: 'dev', requested: ['CAPABILITY_EDR'] } }),
    f({ activation_state: { status: 'ACTIVATION_STATUS_ACTIVE', active: ['CAPABILITY_EDR'], reason: '' } }),
    f({ command: { command_id: 'c1', kind: 'COMMAND_KIND_ISOLATE_NETWORK', fleet_command: { ...ENV }, bundle_sha256: '', rule_id: '', isolate: { allow_hosts: ['fleet.acme.example'] } } }),
    f({ command: { command_id: 'c2', kind: 'COMMAND_KIND_SET_USB_POLICY', fleet_command: null, bundle_sha256: H('b'), rule_id: 'usb-1', usb: { device_class: 'mass_storage', mode: 'read_only', vendor_id: null, product_id: null, expires_at_ms: -5 } } }),
    f({ command_result: { command_id: 'c1', status: 'RESULT_STATUS_REJECTED_UNAUTHORISED', detail: 'no' } }),
    f({ goodbye: { reason: 'bye' } }),
    ...ATOMIC_MAP.map((m, i) => f({ event: { event_id: `e${i}`, observed_at_ms: 5, [m.rule.kind]: m.sample } }, i + 2)),
  ];
  const kinds = new Set(ATOMIC_MAP.map((m) => m.rule.kind));
  for (const k of Object.keys(SENSOR_EVENT_KINDS)) if (!kinds.has(k as never)) frames.push(f({ event: { event_id: 'x', observed_at_ms: 1, ...sample(k) } }));
  for (const fr of frames) {
    const back = decodeFrame(encodeFrame(fr));
    assert.deepEqual(norm(back), norm(fr));
  }
});

const sample = (k: string): Record<string, unknown> => ({
  process_exit: { process_exit: { pid: 9, exit_code: -1 } },
  network_connect: { network_connect: { pid: 9, direction: 'outbound', remote_ip: '203.0.113.9', remote_port: 443, protocol: 'tcp', host: null, bytes_out: 12 } },
  dlp: { dlp: { channel: 'clipboard', rule_id: 'dlp-1', action: 'warn', file_sha256: null, classification: 'confidential', destination: 'chat.example', justification_given: true } },
  posture_check: { posture_check: { check_id: 'firewall', status: 'pass', evidence: 'on' } },
  quarantine_record: { quarantine_record: { quarantine_id: 'q1', sha256: H('b'), original_path: '/home/a/x.exe', reason: 'ep.rule', quarantined_at_ms: 5, restored_at_ms: null, restored_by: null } },
  mail_verdict: { mail_verdict: { message_id_hash: 'h'.repeat(16), sender_domain: 'x.test', verdict: 'phishing', signals: ['a', 'b'], action: 'tag', target_user: null, banner: 'careful' } },
  extension_record: { extension_record: { browser: 'chrome', ext_id: 'abc', name: 'N', version: '1', permissions: ['cookies'], install_source: 'sideload', publisher_verified: false, recent_owner_change: true, threat_intel_hit: false, sends_page_content_to_ai: true } },
  ransomware_signal: { ransomware_signal: { pid: 9, signal: 'mass_rename', files_affected: 3, cached_files: 3, process_chain: ['a.exe', 'b.exe'] } },
  app_control: { app_control: { pid: 9, ppid: null, exe: '/x', sha256: H('a'), signer: null, user: null, rule_id: 'app-1', action: 'blocked', mode: 'block' } },
} as Record<string, Record<string, unknown>>)[k] ?? (() => { throw new Error(`no sample for ${k}`); })();

const norm = (v: unknown): unknown => (v instanceof Uint8Array ? Buffer.from(v).toString('hex') : Array.isArray(v) ? v.map(norm) : v && typeof v === 'object' ? Object.fromEntries(Object.entries(v).map(([k, x]) => [k, norm(x)])) : v);

test('codec: negative int64, packed repeated enums, unknown fields, and hostile input', () => {
  const back = decodeMessage('ProcessExit', encodeMessage('ProcessExit', { pid: -7, exit_code: -1 }));
  assert.deepEqual(back, { pid: -7, exit_code: -1 });
  // packed repeated enum (what prost/protoc emit): field 1, wire type 2, values 1 and 4
  assert.deepEqual(decodeMessage('ActivationState', Buffer.from([0x12, 0x02, 0x01, 0x04])).active, ['CAPABILITY_EDR', 'CAPABILITY_ISOLATION']);
  // unknown field 99 (varint) is skipped: additive changes stay readable
  assert.deepEqual(decodeMessage('Goodbye', Buffer.concat([Buffer.from([0x98, 0x06, 0x01]), encodeMessage('Goodbye', { reason: 'x' })])), { reason: 'x' });
  assert.throws(() => decodeMessage('Goodbye', Buffer.from([0x0a, 0x05, 0x61])), /truncated/);
  assert.throws(() => decodeMessage('Heartbeat', Buffer.from([0x08, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0x7f])), /safe integer/);
  assert.throws(() => decodeFrame(encodeMessage('Frame', { protocol_version: 1, seq: 1, sent_at_ms: 1 })), /exactly one body/);
  assert.throws(() => encodeFrame({ protocol_version: 1, seq: 1, sent_at_ms: 1, event: { event_id: 'e', observed_at_ms: 1, dlp: { channel: 'clipboard', rule_id: 'r', action: 'block', file_sha256: null, classification: null, destination: null, justification_given: false, content: 'secret' } as never } }), /invalid frame/);
  // proto3 defaults are not sent; an explicit optional 0 is
  assert.equal(encodeMessage('ProcessExit', { pid: 0, exit_code: null }).length, 0);
  assert.deepEqual(decodeMessage('ProcessExit', encodeMessage('ProcessExit', { pid: 0, exit_code: 0 })), { pid: 0, exit_code: 0 });
});
