// Contract 8: privileged sensor <-> engine message format (items 62 to 75). The wire format is
// proto/cortextrace/sensor/v1/sensor.proto; these zod schemas mirror each message as the engine's decoder returns it
// (proto field names, int64 as number, bytes as Uint8Array, enums by value name) so the TypeScript side validates
// every decoded frame before acting on it. tests/contracts/sensor.test.ts checks the mirror against the proto.
import { z } from 'zod';
import { sensorEventPayloadSchema, PAYLOAD_SCHEMAS } from '../core/schema/payloads.ts';
import { PRIVILEGED_CAPABILITIES, signedEnvelopeSchema, type PrivilegedCapability } from './policy.ts';

export const SENSOR_PROTOCOL_VERSION = 1;
export const MAX_FRAME_BYTES = 4 * 1024 * 1024;
export const HEARTBEAT_INTERVAL_MS = 5000;
/** missed sensor heartbeats before the engine raises protection_disabled (route heartbeat_lost) */
export const HEARTBEAT_MISSES = 3;
export const SENSOR_ENDPOINTS = { linux: '/run/cortextrace/sensor.sock', macos: '/var/run/cortextrace/sensor.sock', windows: '\\\\.\\pipe\\cortextrace-sensor' } as const;

const bytes = z.instanceof(Uint8Array);
const int = z.number().int();

// ---------- enums (proto value names) ----------
export const CAPABILITY = ['CAPABILITY_EDR', 'CAPABILITY_DEVICE_CONTROL', 'CAPABILITY_DLP_CONTENT_INSPECTION', 'CAPABILITY_ISOLATION', 'CAPABILITY_RANSOMWARE_PROTECTION'] as const;
export const capabilityName = (c: PrivilegedCapability) => `CAPABILITY_${c.toUpperCase()}` as (typeof CAPABILITY)[number];
export const ACTIVATION_STATUS = ['ACTIVATION_STATUS_INACTIVE', 'ACTIVATION_STATUS_AWAITING_CONSENT', 'ACTIVATION_STATUS_AWAITING_OS_APPROVAL', 'ACTIVATION_STATUS_ACTIVE', 'ACTIVATION_STATUS_DEGRADED', 'ACTIVATION_STATUS_DISABLED'] as const;
export const COMMAND_KIND = [
  'COMMAND_KIND_ISOLATE_NETWORK', 'COMMAND_KIND_RELEASE_ISOLATION', 'COMMAND_KIND_BLOCK_APP', 'COMMAND_KIND_UNBLOCK_APP', 'COMMAND_KIND_SET_USB_POLICY',
  'COMMAND_KIND_KILL_PROCESS', 'COMMAND_KIND_QUARANTINE_FILE', 'COMMAND_KIND_RESTORE_FILE', 'COMMAND_KIND_SUSPEND_WRITES',
] as const;
/** Kinds the sensor accepts only with a fleet-signed command envelope, never from a bundle rule. */
export const FLEET_ONLY_KINDS: readonly (typeof COMMAND_KIND)[number][] = ['COMMAND_KIND_ISOLATE_NETWORK', 'COMMAND_KIND_RELEASE_ISOLATION', 'COMMAND_KIND_RESTORE_FILE'];
export const RESULT_STATUS = ['RESULT_STATUS_APPLIED', 'RESULT_STATUS_FAILED', 'RESULT_STATUS_REJECTED_UNAUTHORISED', 'RESULT_STATUS_REJECTED_INACTIVE', 'RESULT_STATUS_UNSUPPORTED'] as const;

// ---------- control messages ----------
const hello = z.strictObject({ min_protocol_version: int.min(1), max_protocol_version: int.min(1), engine_version: z.string().max(32), nonce: bytes.refine((b) => b.length === 32, '32-byte nonce'), device_id: z.string().max(128), os_user: z.string().min(1).max(200), engine_pid: int.positive() })
  .refine((h) => h.min_protocol_version <= h.max_protocol_version, 'min <= max');
const helloAck = z.strictObject({ protocol_version: int.min(1), sensor_version: z.string().max(32), nonce: bytes.refine((b) => b.length === 32, '32-byte nonce'), sensor_key_id: z.string().min(1).max(128), signature: bytes.refine((b) => b.length === 64, 'Ed25519 signature'), activation: z.enum(ACTIVATION_STATUS) });
const heartbeat = z.strictObject({ events_sent: int.nonnegative(), events_dropped: int.nonnegative(), queue_depth: int.nonnegative(), cpu_percent: z.number().min(0), rss_bytes: int.nonnegative(), degraded: z.array(z.string().max(200)).max(32) });
const missingApproval = z.strictObject({ approval: z.enum(['system_extension', 'network_extension', 'full_disk_access', 'driver', 'root_service', 'btf_kernel']), detail: z.string().max(500) });
const capabilityReport = z.strictObject({ available: z.array(z.enum(CAPABILITY)), active: z.array(z.enum(CAPABILITY)), missing_approvals: z.array(missingApproval).max(16), compat_mode: z.boolean(), other_edr: z.string().max(100) });
const privilegedActivation = z.strictObject({ bundle: signedEnvelopeSchema, consent_record: bytes, os_user: z.string().min(1).max(200), requested: z.array(z.enum(CAPABILITY)).min(1) });
const activationState = z.strictObject({ status: z.enum(ACTIVATION_STATUS), active: z.array(z.enum(CAPABILITY)), reason: z.string().max(500) });
const isolateParams = z.strictObject({ allow_hosts: z.array(z.string().min(1).max(253)).max(50) });
const appRule = z.strictObject({ match_type: z.enum(['hash', 'signer', 'path', 'bundle_id', 'package', 'category']), value: z.string().min(1).max(1024), action: z.enum(['allow', 'block', 'audit']) });
const usbPolicy = z.strictObject({ device_class: z.enum(['mass_storage', 'mtp', 'bluetooth', 'thunderbolt', 'hid', 'other']), mode: z.enum(['allow', 'read_only', 'block', 'encrypted_only']), vendor_id: z.string().max(8).nullable(), product_id: z.string().max(8).nullable(), expires_at_ms: int.nullable() });
const processTarget = z.strictObject({ pid: int.positive(), sha256: z.string().regex(/^[0-9a-f]{64}$/).nullable(), tree: z.boolean() });
const fileTarget = z.strictObject({ path: z.string().min(1).max(4096), sha256: z.string().regex(/^[0-9a-f]{64}$/).nullable(), quarantine_id: z.string().max(128).nullable() });
const enforcementCommand = z.strictObject({
  command_id: z.string().min(1).max(128), kind: z.enum(COMMAND_KIND),
  fleet_command: signedEnvelopeSchema.nullable(), bundle_sha256: z.string().regex(/^([0-9a-f]{64})?$/), rule_id: z.string().max(200),
  isolate: isolateParams.optional(), app: appRule.optional(), usb: usbPolicy.optional(), process: processTarget.optional(), file: fileTarget.optional(),
}).superRefine((c, ctx) => {
  const bundleRule = c.bundle_sha256 !== '' && c.rule_id !== '';
  if (!!c.fleet_command === bundleRule) ctx.addIssue({ code: 'custom', message: 'exactly one authority: a fleet-signed command or a bundle rule' });
  if (!c.fleet_command && FLEET_ONLY_KINDS.includes(c.kind)) ctx.addIssue({ code: 'custom', message: `${c.kind} needs a fleet-signed command` });
  if ([c.isolate, c.app, c.usb, c.process, c.file].filter(Boolean).length > 1) ctx.addIssue({ code: 'custom', message: 'one params block' });
});
const commandResult = z.strictObject({ command_id: z.string().min(1).max(128), status: z.enum(RESULT_STATUS), detail: z.string().max(2000) });
const goodbye = z.strictObject({ reason: z.string().max(500) });

// ---------- telemetry: each SensorEvent oneof member mirrors a payload subtype ----------
const subtypes = Object.fromEntries((sensorEventPayloadSchema.options as unknown as z.ZodObject[]).map((o) => [(o.shape.subtype as z.ZodLiteral<string>).value, o.omit({ subtype: true })]));
/** SensorEvent oneof field -> payload schema (minus `subtype`); `usb` becomes a removable_media event. */
export const SENSOR_EVENT_KINDS: Record<string, z.ZodObject> = { ...subtypes, usb: PAYLOAD_SCHEMAS.removable_media };
const sensorEvent = z.strictObject({ event_id: z.string().min(1).max(128), observed_at_ms: int.nonnegative(), ...Object.fromEntries(Object.entries(SENSOR_EVENT_KINDS).map(([k, s]) => [k, s.optional()])) })
  .refine((e) => Object.keys(SENSOR_EVENT_KINDS).filter((k) => (e as Record<string, unknown>)[k] !== undefined).length === 1, 'exactly one event kind');

const frameBodies = {
  hello, hello_ack: helloAck, heartbeat, capability_report: capabilityReport, privileged_activation: privilegedActivation,
  activation_state: activationState, event: sensorEvent, command: enforcementCommand, command_result: commandResult, goodbye,
};
export const frameSchema = z.strictObject({
  protocol_version: int.min(1), seq: int.positive(), sent_at_ms: int.nonnegative(),
  ...Object.fromEntries(Object.entries(frameBodies).map(([k, s]) => [k, (s as z.ZodType).optional()])),
}).refine((f) => Object.keys(frameBodies).filter((k) => (f as Record<string, unknown>)[k] !== undefined).length === 1, 'exactly one body');
export type SensorFrame = z.infer<typeof frameSchema>;

/** Proto message name -> zod mirror (field names must match the proto exactly). */
export const SENSOR_MIRRORS: Record<string, z.ZodType> = {
  Frame: frameSchema, Hello: hello, HelloAck: helloAck, Heartbeat: heartbeat, CapabilityReport: capabilityReport, MissingApproval: missingApproval,
  PrivilegedActivation: privilegedActivation, ActivationState: activationState, SensorEvent: sensorEvent, EnforcementCommand: enforcementCommand,
  IsolateParams: isolateParams, AppRule: appRule, UsbPolicy: usbPolicy, ProcessTarget: processTarget, FileTarget: fileTarget, CommandResult: commandResult, Goodbye: goodbye,
};

export const PRIVILEGED_CAPABILITY_NAMES = PRIVILEGED_CAPABILITIES.map(capabilityName);

// ---------- framing ----------
export const helloSigningMessage = (engineNonce: Uint8Array, sensorNonce: Uint8Array, enginePid: number) => {
  const pid = Buffer.alloc(4);
  pid.writeUInt32BE(enginePid);
  return Buffer.concat([Buffer.from('cortextrace/sensor-hello/v1\n', 'utf8'), engineNonce, sensorNonce, pid]);
};

/** Prefixes one encoded Frame with its 4-byte big-endian length. */
export function frame(body: Uint8Array): Buffer {
  if (body.length > MAX_FRAME_BYTES) throw new Error('frame too large');
  const head = Buffer.alloc(4);
  head.writeUInt32BE(body.length);
  return Buffer.concat([head, body]);
}

/** Splits a receive buffer into complete frames; `rest` is kept for the next read. Throws on an oversize frame (close the connection). */
export function splitFrames(buf: Buffer): { frames: Buffer[]; rest: Buffer } {
  const frames: Buffer[] = [];
  let off = 0;
  while (buf.length - off >= 4) {
    const len = buf.readUInt32BE(off);
    if (len > MAX_FRAME_BYTES) throw new Error(`frame of ${len} bytes exceeds ${MAX_FRAME_BYTES}`);
    if (buf.length - off - 4 < len) break;
    frames.push(buf.subarray(off + 4, off + 4 + len));
    off += 4 + len;
  }
  return { frames, rest: buf.subarray(off) };
}
