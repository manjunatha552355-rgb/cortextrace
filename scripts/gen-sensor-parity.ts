// Writes sensor/core/tests/fixtures/authority.json: signed bundles, consent records and commands with the verdicts the
// TypeScript authority rules (src/sensor/authority.ts) give. The Rust core's authority.rs must give the same verdicts
// (sensor/core/tests/authority_parity.rs, a manual check on a machine with cargo). Run: node scripts/gen-sensor-parity.ts
import { mkdirSync, writeFileSync } from 'node:fs';
import { dirname } from 'node:path';
import { authorizeCommand, verifyActivation, type SensorAuthorityState } from '../src/sensor/authority.ts';
import { cacheRangeId, parseCacheRange } from '../src/sensor/ransomware.ts';
import type { EnforcementCommand } from '../src/sensor/types.ts';
import { bundle, consent, envelope, fleet, fleetCommand, H } from '../tests/sensor-fixtures.ts';

const k = fleet();
const NOW = 1_800_000_000_000;
const raw = (key: import('node:crypto').KeyObject) => (key.export({ format: 'der', type: 'spki' }) as Buffer).subarray(-32).toString('base64');
const env = (e: ReturnType<typeof envelope>) => ({ payload_type: e.payload_type, payload_b64: e.payload, sha256: e.sha256, key_id: e.signature.key_id, signature_b64: e.signature.value });
const signedBundle = envelope('policy_bundle', bundle({ created_at: NOW - 1000 }), k.fleetPriv);
const goodConsent = consent(k.devicePriv);
const ACT = { bundle: signedBundle, consent_record: goodConsent, os_user: 'dev', requested: ['CAPABILITY_EDR', 'CAPABILITY_ISOLATION', 'CAPABILITY_DEVICE_CONTROL', 'CAPABILITY_RANSOMWARE_PROTECTION'] as never };

const activation = [
  { name: 'valid', consent: goodConsent, os_user: 'dev' },
  { name: 'wrong user', consent: goodConsent, os_user: 'someone-else' },
  { name: 'unsigned consent', consent: consent(k.devicePriv, { device_signature: 'AAAA' }), os_user: 'dev' },
  { name: 'withdrawn consent', consent: consent(k.devicePriv, { status: 'withdrawn' }), os_user: 'dev' },
  { name: 'old notice', consent: consent(k.devicePriv, { notice_version: 'n-1' }), os_user: 'dev' },
].map((c) => {
  const r = verifyActivation({ ...ACT, consent_record: c.consent, os_user: c.os_user }, k.fleetKeys, k.devicePub, NOW);
  return { name: c.name, consent_b64: c.consent.toString('base64'), os_user: c.os_user, expected: r.ok ? 'ok' : r.reason };
});

const grant = verifyActivation(ACT, k.fleetKeys, k.devicePub, NOW);
if (!grant.ok) throw new Error(grant.reason);
const cmd = (over: Record<string, unknown> = {}, key = k.fleetPriv) => fleetCommand(key, { device_ids: ['dev-1'], expires_at: NOW + 3_600_000, ...over });
const base = { bundle_sha256: '', rule_id: '' };
type Case = { name: string; c: EnforcementCommand; twice?: boolean };
const cases: Case[] = [
  { name: 'isolate signed', c: { command_id: 'x1', kind: 'COMMAND_KIND_ISOLATE_NETWORK', fleet_command: cmd(), ...base, isolate: { allow_hosts: [] } } },
  { name: 'isolate replayed', twice: true, c: { command_id: 'x2', kind: 'COMMAND_KIND_ISOLATE_NETWORK', fleet_command: cmd({ command_id: 'replay-1' }), ...base, isolate: { allow_hosts: [] } } },
  { name: 'isolate other tenant', c: { command_id: 'x3', kind: 'COMMAND_KIND_ISOLATE_NETWORK', fleet_command: cmd({ tenant_id: 'evil' }), ...base, isolate: { allow_hosts: [] } } },
  { name: 'isolate other device', c: { command_id: 'x4', kind: 'COMMAND_KIND_ISOLATE_NETWORK', fleet_command: cmd({ device_ids: ['other'] }), ...base, isolate: { allow_hosts: [] } } },
  { name: 'isolate expired', c: { command_id: 'x5', kind: 'COMMAND_KIND_ISOLATE_NETWORK', fleet_command: cmd({ expires_at: NOW - 1 }), ...base, isolate: { allow_hosts: [] } } },
  { name: 'isolate unknown key', c: { command_id: 'x6', kind: 'COMMAND_KIND_ISOLATE_NETWORK', fleet_command: cmd({}, fleet().fleetPriv), ...base, isolate: { allow_hosts: [] } } },
  { name: 'kill with wrong type', c: { command_id: 'x7', kind: 'COMMAND_KIND_KILL_PROCESS', fleet_command: cmd({ type: 'isolate' }), ...base, process: { pid: 5, sha256: null, tree: true } } },
  { name: 'kill pid mismatch', c: { command_id: 'x8', kind: 'COMMAND_KIND_KILL_PROCESS', fleet_command: cmd({ type: 'process_kill', params: { pid: 6 } }), ...base, process: { pid: 5, sha256: null, tree: true } } },
  { name: 'kill signed', c: { command_id: 'x9', kind: 'COMMAND_KIND_KILL_PROCESS', fleet_command: cmd({ type: 'process_kill', params: { pid: 5 } }), ...base, process: { pid: 5, sha256: null, tree: true } } },
  { name: 'restore signed', c: { command_id: 'x15', kind: 'COMMAND_KIND_RESTORE_FILE', fleet_command: cmd({ type: 'restore_files', params: { quarantine_id: 'q1' } }), ...base, file: { path: '/home/u/a.doc', sha256: null, quarantine_id: 'q1' } } },
  { name: 'restore with wrong type', c: { command_id: 'x16', kind: 'COMMAND_KIND_RESTORE_FILE', fleet_command: cmd({ type: 'process_kill', params: { pid: 5 } }), ...base, file: { path: '/home/u/a.doc', sha256: null, quarantine_id: 'q1' } } },
  { name: 'restore range signed', c: { command_id: 'x18', kind: 'COMMAND_KIND_RESTORE_FILE', fleet_command: cmd({ type: 'restore_files', params: { from: 1000, to: 2000 } }), ...base, file: { path: '*', sha256: null, quarantine_id: 'cache:1000-2000' } } },
  { name: 'restore range replayed', twice: true, c: { command_id: 'x19', kind: 'COMMAND_KIND_RESTORE_FILE', fleet_command: cmd({ type: 'restore_files', command_id: 'replay-2', params: { from: 1000, to: 2000 } }), ...base, file: { path: '*', sha256: null, quarantine_id: 'cache:1000-2000' } } },
  { name: 'restore range other tenant', c: { command_id: 'x20', kind: 'COMMAND_KIND_RESTORE_FILE', fleet_command: cmd({ type: 'restore_files', tenant_id: 'evil', params: { from: 1000, to: 2000 } }), ...base, file: { path: '*', sha256: null, quarantine_id: 'cache:1000-2000' } } },
  { name: 'restore range other device', c: { command_id: 'x21', kind: 'COMMAND_KIND_RESTORE_FILE', fleet_command: cmd({ type: 'restore_files', device_ids: ['other'], params: { from: 1000, to: 2000 } }), ...base, file: { path: '*', sha256: null, quarantine_id: 'cache:1000-2000' } } },
  { name: 'restore range expired', c: { command_id: 'x22', kind: 'COMMAND_KIND_RESTORE_FILE', fleet_command: cmd({ type: 'restore_files', expires_at: NOW - 1, params: { from: 1000, to: 2000 } }), ...base, file: { path: '*', sha256: null, quarantine_id: 'cache:1000-2000' } } },
  { name: 'restore by bundle rule', c: { command_id: 'x17', kind: 'COMMAND_KIND_RESTORE_FILE', fleet_command: null, bundle_sha256: signedBundle.sha256, rule_id: 'app-1', file: { path: '/home/u/a.doc', sha256: null, quarantine_id: 'q1' } } },
  { name: 'isolate by bundle rule', c: { command_id: 'x10', kind: 'COMMAND_KIND_ISOLATE_NETWORK', fleet_command: null, bundle_sha256: signedBundle.sha256, rule_id: 'app-1', isolate: { allow_hosts: [] } } },
  { name: 'block app by bundle rule', c: { command_id: 'x11', kind: 'COMMAND_KIND_BLOCK_APP', fleet_command: null, bundle_sha256: signedBundle.sha256, rule_id: 'app-1', app: { match_type: 'hash', value: H('a'), action: 'block' } } },
  { name: 'block app wrong hash', c: { command_id: 'x12', kind: 'COMMAND_KIND_BLOCK_APP', fleet_command: null, bundle_sha256: signedBundle.sha256, rule_id: 'app-1', app: { match_type: 'hash', value: H('b'), action: 'block' } } },
  { name: 'block app other bundle', c: { command_id: 'x13', kind: 'COMMAND_KIND_BLOCK_APP', fleet_command: null, bundle_sha256: H('9'), rule_id: 'app-1', app: { match_type: 'hash', value: H('a'), action: 'block' } } },
  { name: 'kill by rule pack', c: { command_id: 'x14', kind: 'COMMAND_KIND_KILL_PROCESS', fleet_command: null, bundle_sha256: signedBundle.sha256, rule_id: 'ep.t1486', process: { pid: 9, sha256: null, tree: true } } },
];
const out = cases.map(({ name, c, twice }) => {
  const st: SensorAuthorityState = { deviceId: 'dev-1', deviceTags: [], fleetKeys: k.fleetKeys, grant: grant.value, seenCommands: new Set() };
  if (twice) authorizeCommand(c, st, NOW);
  const v = authorizeCommand(c, st, NOW);
  return { name, twice: !!twice, command: { ...c, fleet_command: c.fleet_command ? env(c.fleet_command) : null }, expected: v.status === 'RESULT_STATUS_APPLIED' ? 'Applied' : v.status === 'RESULT_STATUS_REJECTED_UNAUTHORISED' ? 'RejectedUnauthorised' : 'RejectedInactive', detail: 'detail' in v ? v.detail : '' };
});

// the range id a restore carries: both sides must parse the same strings to the same range
const rangeInputs = ['cache:100-200', 'cache:5-5', 'cache:200-100', 'cache:-1-5', 'cache:a-b', 'cache:1', 'q1', 'cache:', 'cache:1-2-3', 'CACHE:1-2'];
const restore_ranges = rangeInputs.map((id) => ({ id, expected: parseCacheRange(id) }));
if (cacheRangeId(100, 200) !== 'cache:100-200') throw new Error('cacheRangeId drifted');

const file = 'sensor/core/tests/fixtures/authority.json';
mkdirSync(dirname(file), { recursive: true });
writeFileSync(file, `${JSON.stringify({ generated_by: 'scripts/gen-sensor-parity.ts', now_ms: NOW, device_id: 'dev-1', tenant_id: 'acme', fleet_public_key_b64: raw(k.fleetKeys.get('fleet-1')!.key), device_public_key_b64: raw(k.devicePub), bundle: env(signedBundle), requested: ACT.requested, activation, commands: out, restore_ranges }, null, 2)}\n`);
console.log(`wrote ${file}: ${activation.length} activation and ${out.length} command cases`);
