// Minimal proto3 wire codec for the sensor protocol (proto/cortextrace/sensor/v1/sensor.proto), no protobuf dependency.
// Decoded values take exactly the shape of the zod mirrors in src/contracts/sensor.ts: proto field names, 64-bit
// integers as numbers (refused above 2^53), bytes as Uint8Array, enums by value name, `optional` scalars and singular
// messages as null when absent, oneof members only when present. The SignedEnvelope wire message is converted to and
// from signedEnvelopeSchema (base64 payload, nested signature). tests/sensor-codec.test.ts checks DESCRIPTORS against
// the .proto field for field, so this table cannot drift from the frozen contract.
import { frameSchema } from '../contracts/sensor.ts';
import type { Frame } from './types.ts';

type Scalar = 'uint32' | 'uint64' | 'int32' | 'int64' | 'double' | 'bool' | 'string' | 'bytes';
export interface FieldDesc { name: string; no: number; type: Scalar | `enum:${string}` | `msg:${string}`; repeated?: true; optional?: true; oneof?: string }

const f = (name: string, no: number, type: FieldDesc['type'], extra: Partial<FieldDesc> = {}): FieldDesc => ({ name, no, type, ...extra });
const opt = { optional: true } as const;
const rep = { repeated: true } as const;
const one = (oneof: string) => ({ oneof });

export const ENUMS: Record<string, string[]> = {
  Capability: ['CAPABILITY_UNSPECIFIED', 'CAPABILITY_EDR', 'CAPABILITY_DEVICE_CONTROL', 'CAPABILITY_DLP_CONTENT_INSPECTION', 'CAPABILITY_ISOLATION', 'CAPABILITY_RANSOMWARE_PROTECTION'],
  ActivationStatus: ['ACTIVATION_STATUS_UNSPECIFIED', 'ACTIVATION_STATUS_INACTIVE', 'ACTIVATION_STATUS_AWAITING_CONSENT', 'ACTIVATION_STATUS_AWAITING_OS_APPROVAL', 'ACTIVATION_STATUS_ACTIVE', 'ACTIVATION_STATUS_DEGRADED', 'ACTIVATION_STATUS_DISABLED'],
  CommandKind: ['COMMAND_KIND_UNSPECIFIED', 'COMMAND_KIND_ISOLATE_NETWORK', 'COMMAND_KIND_RELEASE_ISOLATION', 'COMMAND_KIND_BLOCK_APP', 'COMMAND_KIND_UNBLOCK_APP', 'COMMAND_KIND_SET_USB_POLICY', 'COMMAND_KIND_KILL_PROCESS', 'COMMAND_KIND_QUARANTINE_FILE', 'COMMAND_KIND_RESTORE_FILE', 'COMMAND_KIND_SUSPEND_WRITES'],
  ResultStatus: ['RESULT_STATUS_UNSPECIFIED', 'RESULT_STATUS_APPLIED', 'RESULT_STATUS_FAILED', 'RESULT_STATUS_REJECTED_UNAUTHORISED', 'RESULT_STATUS_REJECTED_INACTIVE', 'RESULT_STATUS_UNSUPPORTED'],
};

const proc = [f('pid', 1, 'int64'), f('ppid', 2, 'int64', opt), f('exe', 3, 'string'), f('sha256', 4, 'string', opt), f('signer', 5, 'string', opt), f('user', 6, 'string', opt)];

export const DESCRIPTORS: Record<string, FieldDesc[]> = {
  Frame: [
    f('protocol_version', 1, 'uint32'), f('seq', 2, 'uint64'), f('sent_at_ms', 3, 'int64'),
    f('hello', 10, 'msg:Hello', one('body')), f('hello_ack', 11, 'msg:HelloAck', one('body')), f('heartbeat', 12, 'msg:Heartbeat', one('body')),
    f('capability_report', 13, 'msg:CapabilityReport', one('body')), f('privileged_activation', 14, 'msg:PrivilegedActivation', one('body')),
    f('activation_state', 15, 'msg:ActivationState', one('body')), f('event', 20, 'msg:SensorEvent', one('body')),
    f('command', 30, 'msg:EnforcementCommand', one('body')), f('command_result', 31, 'msg:CommandResult', one('body')), f('goodbye', 40, 'msg:Goodbye', one('body')),
  ],
  Hello: [f('min_protocol_version', 1, 'uint32'), f('max_protocol_version', 2, 'uint32'), f('engine_version', 3, 'string'), f('nonce', 4, 'bytes'), f('device_id', 5, 'string'), f('os_user', 6, 'string'), f('engine_pid', 7, 'uint32')],
  HelloAck: [f('protocol_version', 1, 'uint32'), f('sensor_version', 2, 'string'), f('nonce', 3, 'bytes'), f('sensor_key_id', 4, 'string'), f('signature', 5, 'bytes'), f('activation', 6, 'enum:ActivationStatus')],
  Heartbeat: [f('events_sent', 1, 'uint64'), f('events_dropped', 2, 'uint64'), f('queue_depth', 3, 'uint32'), f('cpu_percent', 4, 'double'), f('rss_bytes', 5, 'uint64'), f('degraded', 6, 'string', rep)],
  CapabilityReport: [f('available', 1, 'enum:Capability', rep), f('active', 2, 'enum:Capability', rep), f('missing_approvals', 3, 'msg:MissingApproval', rep), f('compat_mode', 4, 'bool'), f('other_edr', 5, 'string')],
  MissingApproval: [f('approval', 1, 'string'), f('detail', 2, 'string')],
  PrivilegedActivation: [f('bundle', 1, 'msg:SignedEnvelope'), f('consent_record', 2, 'bytes'), f('os_user', 3, 'string'), f('requested', 4, 'enum:Capability', rep)],
  ActivationState: [f('status', 1, 'enum:ActivationStatus'), f('active', 2, 'enum:Capability', rep), f('reason', 3, 'string')],
  SensorEvent: [
    f('event_id', 1, 'string'), f('observed_at_ms', 2, 'int64'),
    ...([
      ['process_start', 10, 'ProcessStart'], ['process_exit', 11, 'ProcessExit'], ['image_load', 12, 'ImageLoad'], ['file_activity', 13, 'FileActivity'],
      ['registry_change', 14, 'RegistryChange'], ['network_connect', 15, 'NetworkConnect'], ['dns_query', 16, 'DnsQuery'], ['privilege_change', 17, 'PrivilegeChange'],
      ['script_activity', 18, 'ScriptActivity'], ['dlp', 19, 'DlpEvent'], ['posture_check', 20, 'PostureCheck'], ['app_control', 21, 'AppControl'],
      ['ransomware_signal', 22, 'RansomwareSignal'], ['extension_change', 23, 'ExtensionChange'], ['usb', 24, 'UsbEvent'],
      ['quarantine_record', 25, 'QuarantineRecord'], ['mail_verdict', 26, 'MailVerdictRecord'], ['extension_record', 27, 'ExtensionRecord'],
    ] as const).map(([n, no, t]) => f(n, no, `msg:${t}`, one('kind'))),
  ],
  ProcessStart: [...proc, f('cmdline', 7, 'string'), f('parent_chain', 8, 'string', rep)],
  ProcessExit: [f('pid', 1, 'int64'), f('exit_code', 2, 'int32', opt)],
  ImageLoad: [f('pid', 1, 'int64'), f('path', 2, 'string'), f('sha256', 3, 'string', opt), f('signer', 4, 'string', opt)],
  FileActivity: [f('pid', 1, 'int64'), f('op', 2, 'string'), f('path', 3, 'string'), f('new_path', 4, 'string', opt), f('sha256', 5, 'string', opt), f('entropy', 6, 'double', opt)],
  RegistryChange: [f('pid', 1, 'int64'), f('key', 2, 'string'), f('value_name', 3, 'string', opt), f('op', 4, 'string')],
  NetworkConnect: [f('pid', 1, 'int64'), f('direction', 2, 'string'), f('remote_ip', 3, 'string'), f('remote_port', 4, 'uint32'), f('protocol', 5, 'string'), f('host', 6, 'string', opt), f('bytes_out', 7, 'uint64', opt)],
  DnsQuery: [f('pid', 1, 'int64', opt), f('name', 2, 'string'), f('qtype', 3, 'string'), f('answers', 4, 'string', rep)],
  PrivilegeChange: [f('pid', 1, 'int64'), f('from_user', 2, 'string', opt), f('to_user', 3, 'string'), f('method', 4, 'string')],
  ScriptActivity: [f('pid', 1, 'int64'), f('engine', 2, 'string'), f('content_sha256', 3, 'string'), f('length', 4, 'uint64'), f('verdict', 5, 'string')],
  DlpEvent: [f('channel', 1, 'string'), f('rule_id', 2, 'string'), f('action', 3, 'string'), f('file_sha256', 4, 'string', opt), f('classification', 5, 'string', opt), f('destination', 6, 'string', opt), f('justification_given', 7, 'bool')],
  PostureCheck: [f('check_id', 1, 'string'), f('status', 2, 'string'), f('evidence', 3, 'string')],
  AppControl: [...proc, f('rule_id', 7, 'string', opt), f('action', 8, 'string'), f('mode', 9, 'string')],
  RansomwareSignal: [f('pid', 1, 'int64'), f('signal', 2, 'string'), f('files_affected', 3, 'uint64'), f('cached_files', 4, 'uint64'), f('process_chain', 5, 'string', rep)],
  QuarantineRecord: [f('quarantine_id', 1, 'string'), f('sha256', 2, 'string'), f('original_path', 3, 'string'), f('reason', 4, 'string'), f('quarantined_at_ms', 5, 'int64'), f('restored_at_ms', 6, 'int64', opt), f('restored_by', 7, 'string', opt)],
  MailVerdictRecord: [f('message_id_hash', 1, 'string'), f('sender_domain', 2, 'string'), f('verdict', 3, 'string'), f('signals', 4, 'string', rep), f('action', 5, 'string'), f('target_user', 6, 'string', opt), f('banner', 7, 'string', opt)],
  ExtensionRecord: [f('browser', 1, 'string'), f('ext_id', 2, 'string'), f('name', 3, 'string'), f('version', 4, 'string'), f('permissions', 5, 'string', rep), f('install_source', 6, 'string'), f('publisher_verified', 7, 'bool'), f('recent_owner_change', 8, 'bool'), f('threat_intel_hit', 9, 'bool'), f('sends_page_content_to_ai', 10, 'bool')],
  ExtensionChange: [f('browser', 1, 'string'), f('ext_id', 2, 'string'), f('version', 3, 'string'), f('change', 4, 'string'), f('permissions', 5, 'string', rep)],
  UsbEvent: [f('action', 1, 'string'), f('device_class', 2, 'string'), f('vendor_id', 3, 'string', opt), f('product_id', 4, 'string', opt), f('serial_sha256', 5, 'string', opt), f('files_count', 6, 'uint64'), f('bytes', 7, 'uint64')],
  EnforcementCommand: [
    f('command_id', 1, 'string'), f('kind', 2, 'enum:CommandKind'), f('fleet_command', 3, 'msg:SignedEnvelope'), f('bundle_sha256', 4, 'string'), f('rule_id', 5, 'string'),
    f('isolate', 10, 'msg:IsolateParams', one('params')), f('app', 11, 'msg:AppRule', one('params')), f('usb', 12, 'msg:UsbPolicy', one('params')),
    f('process', 13, 'msg:ProcessTarget', one('params')), f('file', 14, 'msg:FileTarget', one('params')),
  ],
  IsolateParams: [f('allow_hosts', 1, 'string', rep)],
  AppRule: [f('match_type', 1, 'string'), f('value', 2, 'string'), f('action', 3, 'string')],
  UsbPolicy: [f('device_class', 1, 'string'), f('mode', 2, 'string'), f('vendor_id', 3, 'string', opt), f('product_id', 4, 'string', opt), f('expires_at_ms', 5, 'int64', opt)],
  ProcessTarget: [f('pid', 1, 'int64'), f('sha256', 2, 'string', opt), f('tree', 3, 'bool')],
  FileTarget: [f('path', 1, 'string'), f('sha256', 2, 'string', opt), f('quarantine_id', 3, 'string', opt)],
  CommandResult: [f('command_id', 1, 'string'), f('status', 2, 'enum:ResultStatus'), f('detail', 3, 'string')],
  Goodbye: [f('reason', 1, 'string')],
  // cortextrace.fleet.v1.SignedEnvelope (common.proto)
  SignedEnvelope: [f('envelope_version', 1, 'uint32'), f('payload_type', 2, 'string'), f('payload', 3, 'bytes'), f('sha256', 4, 'string'), f('key_id', 5, 'string'), f('signature', 6, 'bytes')],
};

// ---------- wire primitives ----------
class Writer {
  private parts: Buffer[] = [];
  varint(v: bigint) {
    if (v < 0n) v = BigInt.asUintN(64, v); // two's complement, 10 bytes, as protobuf does for negative int32/int64
    const out: number[] = [];
    while (v > 0x7fn) { out.push(Number(v & 0x7fn) | 0x80); v >>= 7n; }
    out.push(Number(v));
    this.parts.push(Buffer.from(out));
  }
  tag(no: number, wire: number) { this.varint(BigInt((no << 3) | wire)); }
  bytes(b: Uint8Array) { this.varint(BigInt(b.length)); this.parts.push(Buffer.from(b)); }
  double(d: number) { const b = Buffer.alloc(8); b.writeDoubleLE(d); this.parts.push(b); }
  done() { return Buffer.concat(this.parts); }
}

class Reader {
  pos = 0;
  private buf: Buffer;
  constructor(buf: Buffer) { this.buf = buf; }
  get eof() { return this.pos >= this.buf.length; }
  varint(): bigint {
    let v = 0n, shift = 0n;
    for (let i = 0; i < 10; i++) {
      if (this.pos >= this.buf.length) throw new Error('truncated varint');
      const b = this.buf[this.pos++]!;
      v |= BigInt(b & 0x7f) << shift;
      if (!(b & 0x80)) return v;
      shift += 7n;
    }
    throw new Error('varint too long');
  }
  take(n: number) {
    if (n < 0 || this.pos + n > this.buf.length) throw new Error('truncated field');
    const s = this.buf.subarray(this.pos, this.pos + n);
    this.pos += n;
    return s;
  }
  skip(wire: number) {
    if (wire === 0) this.varint();
    else if (wire === 1) this.take(8);
    else if (wire === 2) this.take(Number(this.varint()));
    else if (wire === 5) this.take(4);
    else throw new Error(`unsupported wire type ${wire}`);
  }
}

const toNumber = (v: bigint, type: Scalar | string) => {
  let x = v;
  if (type === 'int64') x = BigInt.asIntN(64, v);
  else if (type === 'int32') x = BigInt.asIntN(32, v);
  else if (type === 'uint32') x = BigInt.asUintN(32, v);
  if (x > BigInt(Number.MAX_SAFE_INTEGER) || x < BigInt(Number.MIN_SAFE_INTEGER)) throw new Error(`${type} value out of safe integer range`);
  return Number(x);
};

const isVarint = (t: string) => t.startsWith('enum:') || ['uint32', 'uint64', 'int32', 'int64', 'bool'].includes(t);

// ---------- encode ----------
function envelopeToWire(e: Record<string, any>) {
  return { envelope_version: e.envelope_version, payload_type: e.payload_type, payload: Buffer.from(e.payload, 'base64'), sha256: e.sha256, key_id: e.signature.key_id, signature: Buffer.from(e.signature.value, 'base64') };
}

function encodeValue(w: Writer, d: FieldDesc, v: unknown) {
  const t = d.type;
  if (t.startsWith('msg:')) {
    const name = t.slice(4);
    const obj = name === 'SignedEnvelope' ? envelopeToWire(v as Record<string, any>) : v;
    w.tag(d.no, 2); w.bytes(encodeMessage(name, obj as Record<string, unknown>));
  } else if (t.startsWith('enum:')) {
    const idx = ENUMS[t.slice(5)]!.indexOf(v as string);
    if (idx < 0) throw new Error(`${d.name}: unknown enum value ${String(v)}`);
    w.tag(d.no, 0); w.varint(BigInt(idx));
  } else if (t === 'string') { w.tag(d.no, 2); w.bytes(Buffer.from(v as string, 'utf8')); }
  else if (t === 'bytes') { w.tag(d.no, 2); w.bytes(v as Uint8Array); }
  else if (t === 'double') { w.tag(d.no, 1); w.double(v as number); }
  else if (t === 'bool') { w.tag(d.no, 0); w.varint(v ? 1n : 0n); }
  else {
    if (!Number.isSafeInteger(v)) throw new Error(`${d.name}: not a safe integer`);
    w.tag(d.no, 0); w.varint(BigInt(v as number));
  }
}

const isDefault = (d: FieldDesc, v: unknown) =>
  v === 0 || v === '' || v === false || (v instanceof Uint8Array && v.length === 0) || (d.type.startsWith('enum:') && v === ENUMS[d.type.slice(5)]![0]);

export function encodeMessage(name: string, obj: Record<string, unknown>): Buffer {
  const desc = DESCRIPTORS[name];
  if (!desc) throw new Error(`unknown message ${name}`);
  const w = new Writer();
  for (const d of desc) {
    const v = obj[d.name];
    if (v === undefined || v === null) continue;
    if (d.repeated) { for (const x of v as unknown[]) encodeValue(w, d, x); continue; } // unpacked; decoders accept both
    // proto3 implicit presence: defaults are not sent, except optional fields, messages and oneof members
    if (!d.optional && !d.oneof && !d.type.startsWith('msg:') && isDefault(d, v)) continue;
    encodeValue(w, d, v);
  }
  return w.done();
}

// ---------- decode ----------
function defaultOf(d: FieldDesc): unknown {
  if (d.repeated) return [];
  if (d.optional || d.type.startsWith('msg:')) return null;
  if (d.type.startsWith('enum:')) return ENUMS[d.type.slice(5)]![0];
  return ({ string: '', bytes: new Uint8Array(0), bool: false } as Record<string, unknown>)[d.type] ?? 0;
}

function decodeScalar(r: Reader, d: FieldDesc, wire: number): unknown {
  const t = d.type;
  if (t.startsWith('msg:')) {
    if (wire !== 2) throw new Error(`${d.name}: wrong wire type`);
    const name = t.slice(4);
    const m = decodeMessage(name, r.take(Number(r.varint())));
    if (name !== 'SignedEnvelope') return m;
    return { envelope_version: m.envelope_version, payload_type: m.payload_type, payload: Buffer.from(m.payload as Uint8Array).toString('base64'), sha256: m.sha256, signature: { alg: 'Ed25519', key_id: m.key_id, value: Buffer.from(m.signature as Uint8Array).toString('base64') } };
  }
  if (t === 'string' || t === 'bytes') {
    if (wire !== 2) throw new Error(`${d.name}: wrong wire type`);
    const b = r.take(Number(r.varint()));
    return t === 'string' ? b.toString('utf8') : new Uint8Array(b);
  }
  if (t === 'double') { if (wire !== 1) throw new Error(`${d.name}: wrong wire type`); return r.take(8).readDoubleLE(0); }
  if (wire !== 0) throw new Error(`${d.name}: wrong wire type`);
  const v = r.varint();
  if (t === 'bool') return v !== 0n;
  if (t.startsWith('enum:')) return ENUMS[t.slice(5)]![Number(v)] ?? `UNKNOWN_${v}`;
  return toNumber(v, t);
}

export function decodeMessage(name: string, buf: Buffer): Record<string, unknown> {
  const desc = DESCRIPTORS[name];
  if (!desc) throw new Error(`unknown message ${name}`);
  const byNo = new Map(desc.map((d) => [d.no, d]));
  const out: Record<string, unknown> = {};
  for (const d of desc) if (!d.oneof) out[d.name] = defaultOf(d);
  const r = new Reader(buf);
  while (!r.eof) {
    const key = r.varint();
    const no = Number(key >> 3n), wire = Number(key & 7n);
    const d = byNo.get(no);
    if (!d) { r.skip(wire); continue; } // unknown fields are additive: ignore
    if (d.repeated && wire === 2 && isVarint(d.type)) { // packed
      const inner = new Reader(r.take(Number(r.varint())));
      while (!inner.eof) (out[d.name] as unknown[]).push(decodeScalar(inner, d, 0));
      continue;
    }
    const v = decodeScalar(r, d, wire);
    if (d.repeated) (out[d.name] as unknown[]).push(v);
    else {
      if (d.oneof) for (const o of desc) if (o.oneof === d.oneof && o !== d) delete out[o.name]; // last oneof member wins
      out[d.name] = v;
    }
  }
  return out;
}

/** Encodes and validates a frame; throws if it does not satisfy the frozen zod mirror. */
export function encodeFrame(frame: Frame): Buffer {
  const r = frameSchema.safeParse(frame);
  if (!r.success) throw new Error(`invalid frame: ${r.error.issues.slice(0, 3).map((i) => `${i.path.join('.')}: ${i.message}`).join('; ')}`);
  return encodeMessage('Frame', frame as Record<string, unknown>);
}

/** Decodes one frame body and validates it against the frozen zod mirror. Throws on any problem: the caller closes the connection. */
export function decodeFrame(buf: Buffer): Frame {
  const r = frameSchema.safeParse(decodeMessage('Frame', buf));
  if (!r.success) throw new Error(`invalid frame: ${r.error.issues.slice(0, 3).map((i) => `${i.path.join('.')}: ${i.message}`).join('; ')}`);
  return r.data as unknown as Frame;
}
