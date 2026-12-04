// Static types of the decoded sensor frames. frameSchema (src/contracts/sensor.ts) is built with Object.fromEntries,
// so z.infer loses the bodies; these interfaces restate the same shapes for the compiler. Runtime validation is still
// frameSchema (codec.ts encodeFrame / decodeFrame), and tests/sensor-codec.test.ts round-trips every body through it.
import type { z } from 'zod';
import type { SignedEnvelope } from '../contracts/policy.ts';
import type { ACTIVATION_STATUS, CAPABILITY, COMMAND_KIND, RESULT_STATUS } from '../contracts/sensor.ts';
import type { SensorEventPayload, PAYLOAD_SCHEMAS } from '../core/schema/payloads.ts';

export type CapabilityName = (typeof CAPABILITY)[number];
export type ActivationStatus = (typeof ACTIVATION_STATUS)[number];
export type CommandKind = (typeof COMMAND_KIND)[number];
export type ResultStatus = (typeof RESULT_STATUS)[number];

export interface Hello { min_protocol_version: number; max_protocol_version: number; engine_version: string; nonce: Uint8Array; device_id: string; os_user: string; engine_pid: number }
export interface HelloAck { protocol_version: number; sensor_version: string; nonce: Uint8Array; sensor_key_id: string; signature: Uint8Array; activation: ActivationStatus }
export interface Heartbeat { events_sent: number; events_dropped: number; queue_depth: number; cpu_percent: number; rss_bytes: number; degraded: string[] }
export type Approval = 'system_extension' | 'network_extension' | 'full_disk_access' | 'driver' | 'root_service' | 'btf_kernel';
export interface CapabilityReport { available: CapabilityName[]; active: CapabilityName[]; missing_approvals: { approval: Approval; detail: string }[]; compat_mode: boolean; other_edr: string }
export interface PrivilegedActivation { bundle: SignedEnvelope; consent_record: Uint8Array; os_user: string; requested: CapabilityName[] }
export interface ActivationState { status: ActivationStatus; active: CapabilityName[]; reason: string }

type Sub<S extends SensorEventPayload['subtype']> = Omit<Extract<SensorEventPayload, { subtype: S }>, 'subtype'>;
export type EventBodies = { [S in SensorEventPayload['subtype']]: Sub<S> } & { usb: z.infer<(typeof PAYLOAD_SCHEMAS)['removable_media']> };
export type TelemetryKind = keyof EventBodies;
export type SensorEventFrame = { event_id: string; observed_at_ms: number } & { [K in TelemetryKind]?: EventBodies[K] };

export interface EnforcementCommand {
  command_id: string; kind: CommandKind; fleet_command: SignedEnvelope | null; bundle_sha256: string; rule_id: string;
  isolate?: { allow_hosts: string[] };
  app?: { match_type: 'hash' | 'signer' | 'path' | 'bundle_id' | 'package' | 'category'; value: string; action: 'allow' | 'block' | 'audit' };
  usb?: { device_class: 'mass_storage' | 'mtp' | 'bluetooth' | 'thunderbolt' | 'hid' | 'other'; mode: 'allow' | 'read_only' | 'block' | 'encrypted_only'; vendor_id: string | null; product_id: string | null; expires_at_ms: number | null };
  process?: { pid: number; sha256: string | null; tree: boolean };
  file?: { path: string; sha256: string | null; quarantine_id: string | null };
}
export interface CommandResult { command_id: string; status: ResultStatus; detail: string }

export interface Bodies {
  hello: Hello; hello_ack: HelloAck; heartbeat: Heartbeat; capability_report: CapabilityReport; privileged_activation: PrivilegedActivation;
  activation_state: ActivationState; event: SensorEventFrame; command: EnforcementCommand; command_result: CommandResult; goodbye: { reason: string };
}
/** Exactly one body is present (frameSchema enforces it at runtime). */
export type Body = { [K in keyof Bodies]?: Bodies[K] };
export type Frame = { protocol_version: number; seq: number; sent_at_ms: number } & Body;
