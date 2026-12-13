// Authority checks of the privileged sensor (C-30, items 75 and 76). The sensor never trusts the user-level engine:
//  - activation needs a fleet-signed policy bundle whose privileged_mode is enabled, plus the user's consent record
//    for exactly that notice version, signed by the device key;
//  - every enforcement command needs a fleet-signed command envelope addressed to this device, or a rule of the
//    applied bundle; isolate, release and restore need the fleet-signed command.
// The Rust sensor implements the same checks (sensor/core/src/authority.rs); the simulator and the engine-side
// pre-check (gateActivation) use this module, so tests exercise one definition of the rules.
import { createHash, createPublicKey, verify, type KeyObject } from 'node:crypto';
import { z } from 'zod';
import { policyBundleSchema, signedEnvelopeSchema, signingMessage, type PolicyBundle, type PrivilegedCapability, type SignedEnvelope, type SignedPayloadType } from '../contracts/policy.ts';
import { consentRecord, fleetCommandSchema, type FleetCommand } from '../contracts/fleet.ts';
import { capabilityName, FLEET_ONLY_KINDS } from '../contracts/sensor.ts';
import type { CapabilityName, CommandKind, EnforcementCommand } from './types.ts';
import { PRIVILEGED_CAPABILITIES } from '../contracts/policy.ts';
import { canonical } from '../storage/audit.ts';

export type { CapabilityName } from './types.ts';
export type ConsentRecord = z.infer<typeof consentRecord>;
type Command = EnforcementCommand;
type Kind = CommandKind;

/** Fleet keys pinned at enrolment (key_id -> Ed25519 public key), with the payload types each may sign. */
export interface PinnedKey { key: KeyObject; purposes: readonly SignedPayloadType[] }
export type PinnedKeys = ReadonlyMap<string, PinnedKey>;

export const ed25519Key = (k: KeyObject | string): KeyObject =>
  typeof k === 'string' ? createPublicKey({ key: Buffer.from(k, 'base64'), format: 'der', type: 'spki' }) : k;

export type Verified<T> = { ok: true; value: T } | { ok: false; reason: string };
const no = (reason: string) => ({ ok: false as const, reason });

/** Verifies a signed envelope (C-7): known key allowed for this payload type, Ed25519 over the domain-separated payload, content address. */
export function verifyEnvelope(env: SignedEnvelope, type: SignedPayloadType, keys: PinnedKeys): Verified<unknown> {
  const parsed = signedEnvelopeSchema.safeParse(env);
  if (!parsed.success) return no('envelope malformed');
  if (env.payload_type !== type) return no(`expected a ${type} envelope`);
  const pin = keys.get(env.signature.key_id);
  if (!pin) return no('unknown signing key');
  if (!pin.purposes.includes(type)) return no('key not allowed to sign this payload type');
  const payload = Buffer.from(env.payload, 'base64');
  if (createHash('sha256').update(payload).digest('hex') !== env.sha256) return no('sha256 mismatch');
  if (!verify(null, signingMessage(type, payload), pin.key, Buffer.from(env.signature.value, 'base64'))) return no('bad signature');
  try { return { ok: true, value: JSON.parse(payload.toString('utf8')) }; } catch { return no('payload is not JSON'); }
}

/** Canonical bytes the device key signs for a consent record (fleet.ts consentRecord: everything but device_signature). */
export const consentSigningBytes = (r: Omit<ConsentRecord, 'device_signature'> & { device_signature?: string }) => {
  const { device_signature: _, ...rest } = r;
  return Buffer.from(canonical(rest), 'utf8');
};

/** Capabilities in the optional consent tier (spec N: DLP content inspection needs explicit consent, not only the notice). */
export const OPTIONAL_TIER: readonly PrivilegedCapability[] = ['dlp_content_inspection'];

export interface ActivationInput { bundle: SignedEnvelope; consent_record: Uint8Array; os_user: string; requested: readonly CapabilityName[] }
export interface ActivationGrant { bundle: PolicyBundle; bundle_sha256: string; consent: ConsentRecord; capabilities: CapabilityName[] }

/**
 * Item 75 + 76 gate: privileged mode activates only with a fleet-signed bundle that enables it AND an acknowledged
 * notice of the bundle's notice version for this OS user, signed by this device's key. Optional-tier capabilities
 * need their own ticked choice. Anything else is refused and nothing is collected.
 */
export function verifyActivation(a: ActivationInput, fleetKeys: PinnedKeys, deviceKey: KeyObject, now = Date.now()): Verified<ActivationGrant> {
  const env = verifyEnvelope(a.bundle, 'policy_bundle', fleetKeys);
  if (!env.ok) return env;
  const b = policyBundleSchema.safeParse(env.value);
  if (!b.success) return no('bundle does not match the bundle schema');
  const bundle = b.data;
  if (bundle.expires_at !== null && bundle.expires_at <= now) return no('bundle expired');
  const pm = bundle.privileged_mode;
  if (!pm?.enabled) return no('privileged mode is not enabled in the signed bundle');
  if (!bundle.notice || bundle.notice.version !== pm.notice_version) return no('the bundle does not carry the notice version privileged mode requires');
  let raw: unknown;
  try { raw = JSON.parse(Buffer.from(a.consent_record).toString('utf8')); } catch { return no('awaiting consent: no readable consent record'); }
  const c = consentRecord.safeParse(raw);
  if (!c.success) return no('awaiting consent: consent record malformed');
  const consent = c.data;
  if (!verify(null, consentSigningBytes(consent), deviceKey, Buffer.from(consent.device_signature, 'base64'))) return no('awaiting consent: consent record not signed by this device');
  if (consent.user_id !== a.os_user) return no('awaiting consent: consent record is for another user');
  if (consent.status !== 'given') return no(`awaiting consent: consent ${consent.status}`);
  if (consent.notice_version !== pm.notice_version || consent.notice_sha256 !== bundle.notice.sha256) return no('awaiting consent: the notice acknowledged is not the current one');
  const allowed = new Set<CapabilityName>(pm.capabilities.map(capabilityName));
  for (const r of a.requested) {
    if (!allowed.has(r)) return no(`capability ${r} is not enabled for this group`);
    const cap = PRIVILEGED_CAPABILITIES.find((x) => capabilityName(x) === r)!;
    if (OPTIONAL_TIER.includes(cap) && consent.choices[cap] !== true) return no(`awaiting consent: ${cap} needs its own consent choice`);
  }
  if (!a.requested.length) return no('no capability requested');
  return { ok: true, value: { bundle, bundle_sha256: a.bundle.sha256, consent, capabilities: [...new Set(a.requested)] } };
}

/** Capability each command kind needs to be active. */
export const KIND_CAPABILITY: Record<Kind, CapabilityName> = {
  COMMAND_KIND_ISOLATE_NETWORK: 'CAPABILITY_ISOLATION', COMMAND_KIND_RELEASE_ISOLATION: 'CAPABILITY_ISOLATION',
  COMMAND_KIND_BLOCK_APP: 'CAPABILITY_EDR', COMMAND_KIND_UNBLOCK_APP: 'CAPABILITY_EDR', COMMAND_KIND_KILL_PROCESS: 'CAPABILITY_EDR', COMMAND_KIND_QUARANTINE_FILE: 'CAPABILITY_EDR',
  COMMAND_KIND_SET_USB_POLICY: 'CAPABILITY_DEVICE_CONTROL',
  COMMAND_KIND_RESTORE_FILE: 'CAPABILITY_RANSOMWARE_PROTECTION', COMMAND_KIND_SUSPEND_WRITES: 'CAPABILITY_RANSOMWARE_PROTECTION',
};

/** Fleet command type -> the sensor kind it authorises. Fleet types without a sensor kind (lock, wipe, kill) never authorise a sensor command. */
const FLEET_TYPE_KIND: Partial<Record<FleetCommand['type'], Kind>> = { isolate: 'COMMAND_KIND_ISOLATE_NETWORK', release: 'COMMAND_KIND_RELEASE_ISOLATION', process_kill: 'COMMAND_KIND_KILL_PROCESS', restore_files: 'COMMAND_KIND_RESTORE_FILE' };

/** Bundle sections whose items authorise a kind, and the item action that must match. */
const RULE_SECTION: Partial<Record<Kind, { section: 'app_rules' | 'device_control_rules' | 'rule_packs'; matches: (item: Record<string, unknown>, c: Command) => boolean }>> = {
  COMMAND_KIND_BLOCK_APP: { section: 'app_rules', matches: (i, c) => i.action === 'block' && i.match_type === c.app?.match_type && i.value === c.app?.value },
  COMMAND_KIND_UNBLOCK_APP: { section: 'app_rules', matches: (i, c) => i.action === 'allow' && i.match_type === c.app?.match_type && i.value === c.app?.value },
  COMMAND_KIND_SET_USB_POLICY: { section: 'device_control_rules', matches: (i, c) => i.device_class === c.usb?.device_class && i.mode === c.usb?.mode },
  COMMAND_KIND_KILL_PROCESS: { section: 'rule_packs', matches: (i) => Array.isArray(i.response) && i.response.includes('kill_tree') },
  COMMAND_KIND_QUARANTINE_FILE: { section: 'rule_packs', matches: (i) => Array.isArray(i.response) && i.response.includes('quarantine') },
  COMMAND_KIND_SUSPEND_WRITES: { section: 'rule_packs', matches: (i) => Array.isArray(i.response) && i.response.includes('suspend_writes') },
};

export interface SensorAuthorityState { deviceId: string; deviceTags: readonly string[]; fleetKeys: PinnedKeys; grant: ActivationGrant | null; seenCommands: Set<string> }
export type CommandVerdict = { status: 'RESULT_STATUS_APPLIED' } | { status: 'RESULT_STATUS_REJECTED_UNAUTHORISED' | 'RESULT_STATUS_REJECTED_INACTIVE'; detail: string };

/** Decides whether the sensor may apply a command. Never trusts the engine: authority is a fleet signature or a signed bundle rule. */
export function authorizeCommand(c: Command, s: SensorAuthorityState, now = Date.now()): CommandVerdict {
  const unauth = (detail: string) => ({ status: 'RESULT_STATUS_REJECTED_UNAUTHORISED' as const, detail });
  if (!s.grant) return { status: 'RESULT_STATUS_REJECTED_INACTIVE', detail: 'privileged mode is not active' };
  if (!s.grant.capabilities.includes(KIND_CAPABILITY[c.kind])) return { status: 'RESULT_STATUS_REJECTED_INACTIVE', detail: `${KIND_CAPABILITY[c.kind]} is not active` };
  if (c.fleet_command) {
    const env = verifyEnvelope(c.fleet_command, 'command', s.fleetKeys);
    if (!env.ok) return unauth(env.reason);
    const p = fleetCommandSchema.safeParse(env.value);
    if (!p.success) return unauth('command payload malformed');
    const cmd = p.data;
    if (cmd.tenant_id !== s.grant.bundle.tenant_id) return unauth('command for another tenant');
    const targeted = cmd.device_ids.includes(s.deviceId) || (cmd.device_ids.length === 0 && cmd.device_tags.some((t) => s.deviceTags.includes(t)));
    if (!targeted) return unauth('command not addressed to this device');
    if (cmd.expires_at <= now) return unauth('command expired');
    if (FLEET_TYPE_KIND[cmd.type] !== c.kind) return unauth(`a ${cmd.type} command does not authorise ${c.kind}`);
    if (c.kind === 'COMMAND_KIND_KILL_PROCESS' && cmd.params.pid !== undefined && cmd.params.pid !== c.process?.pid) return unauth('pid differs from the signed command');
    if (s.seenCommands.has(cmd.command_id)) return unauth('command replayed');
    s.seenCommands.add(cmd.command_id);
    return { status: 'RESULT_STATUS_APPLIED' };
  }
  if (FLEET_ONLY_KINDS.includes(c.kind)) return unauth(`${c.kind} needs a fleet-signed command`);
  if (c.bundle_sha256 !== s.grant.bundle_sha256) return unauth('bundle is not the applied bundle');
  const spec = RULE_SECTION[c.kind];
  if (!spec) return unauth(`${c.kind} cannot be authorised by a bundle rule`);
  const items = (s.grant.bundle.sections[spec.section]?.items ?? []) as Record<string, unknown>[];
  const rule = items.find((i) => i && typeof i === 'object' && i.rule_id === c.rule_id);
  if (!rule) return unauth('rule not in the applied bundle');
  if (typeof rule.expires_at === 'number' && rule.expires_at <= now) return unauth('rule expired');
  if (!spec.matches(rule, c)) return unauth('rule does not call for this action');
  return { status: 'RESULT_STATUS_APPLIED' };
}

/**
 * Engine-side gate before anything is sent to the sensor (items 75, 76): builds the PrivilegedActivation from the
 * applied signed bundle and the user's consent record, requesting only capabilities the bundle enables and the user
 * consented to (optional-tier ones need their ticked choice). Refuses, and sends nothing, when the same checks the
 * sensor runs would fail. The sensor re-checks everything itself.
 */
export function gateActivation(bundle: SignedEnvelope, consentBytes: Uint8Array | null, osUser: string, fleetKeys: PinnedKeys, deviceKey: KeyObject, now = Date.now()): Verified<{ bundle: SignedEnvelope; consent_record: Uint8Array; os_user: string; requested: CapabilityName[] }> {
  if (!consentBytes) return no('awaiting consent: the notice has not been acknowledged');
  const env = verifyEnvelope(bundle, 'policy_bundle', fleetKeys);
  if (!env.ok) return env;
  const pm = policyBundleSchema.safeParse(env.value);
  if (!pm.success || !pm.data.privileged_mode?.enabled) return no('privileged mode is not enabled in the signed bundle');
  let choices: Record<string, boolean> = {};
  try { choices = consentRecord.parse(JSON.parse(Buffer.from(consentBytes).toString('utf8'))).choices; } catch { return no('awaiting consent: consent record malformed'); }
  const requested = pm.data.privileged_mode.capabilities.filter((c) => !OPTIONAL_TIER.includes(c) || choices[c] === true).map(capabilityName);
  const a = { bundle, consent_record: consentBytes, os_user: osUser, requested };
  const v = verifyActivation(a, fleetKeys, deviceKey, now);
  return v.ok ? { ok: true, value: a } : v;
}
