// Fixtures for the WS-H sensor tests: a fleet signing key, signed bundles and commands, device-signed consent records.
import { createHash, generateKeyPairSync, randomBytes, sign, type KeyObject } from 'node:crypto';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { canonical } from '../src/storage/audit.ts';
import { signingMessage, type PolicyBundle, type SignedEnvelope, type SignedPayloadType } from '../src/contracts/policy.ts';
import { consentSigningBytes, type ConsentRecord, type PinnedKeys } from '../src/sensor/authority.ts';

export const H = (c: string) => c.repeat(64);

export function keypair() { return generateKeyPairSync('ed25519'); }

export function envelope(type: SignedPayloadType, payload: unknown, key: KeyObject, keyId = 'fleet-1'): SignedEnvelope {
  const bytes = Buffer.from(canonical(payload), 'utf8');
  return {
    envelope_version: 1, payload_type: type, payload: bytes.toString('base64'), sha256: createHash('sha256').update(bytes).digest('hex'),
    signature: { alg: 'Ed25519', key_id: keyId, value: sign(null, signingMessage(type, bytes), key).toString('base64') },
  };
}

export const NOTICE_SHA = H('e');

export function bundle(over: Partial<PolicyBundle> = {}): PolicyBundle {
  return {
    apiVersion: 'cortextrace.io/v2', kind: 'PolicyBundle', bundle_id: 'b-1', tenant_id: 'acme', sequence: 1, scope: { type: 'group', id: 'laptops' }, priority: 1,
    created_at: 1, created_by: 'admin@acme', expires_at: null, min_engine_version: '0.1.0', policies: [], settings: { values: {}, locked: [] },
    notice: { version: 'n-2', sha256: NOTICE_SHA, texts: { en: 'We monitor processes, files and network on this company laptop.' } },
    privileged_mode: { enabled: true, capabilities: ['edr', 'device_control', 'isolation', 'ransomware_protection', 'dlp_content_inspection'], notice_version: 'n-2' },
    sections: {
      app_rules: { schema_version: 1, items: [{ rule_id: 'app-1', match_type: 'hash', value: H('a'), action: 'block', mode: 'block', expires_at: null }] },
      device_control_rules: { schema_version: 1, items: [{ rule_id: 'usb-1', device_class: 'mass_storage', mode: 'read_only', expires_at: null }] },
      rule_packs: { schema_version: 1, items: [{ rule_id: 'ep.t1486', response: ['kill_tree', 'suspend_writes'] }] },
    },
    ...over,
  };
}

export function consent(deviceKey: KeyObject, over: Partial<ConsentRecord> = {}): Buffer {
  const r = {
    consent_id: 'c-1', user_id: 'dev', notice_version: 'n-2', notice_sha256: NOTICE_SHA, language: 'en', choices: { baseline: true, dlp_content_inspection: false },
    status: 'given' as const, method: 'click' as const, given_at: 1, withdrawn_at: null, app_version: '2.0.0', shared_comment: null, device_signature: '', ...over,
  };
  if (!over.device_signature) r.device_signature = sign(null, consentSigningBytes(r), deviceKey).toString('base64');
  return Buffer.from(JSON.stringify(r));
}

export function fleetCommand(key: KeyObject, over: Record<string, unknown> = {}) {
  return envelope('command', {
    command_id: `cmd-${randomBytes(4).toString('hex')}`, tenant_id: 'acme', type: 'isolate', device_ids: ['dev-1'], device_tags: [], session_ids: [], agent_types: [],
    params: { allow_hosts: ['fleet.acme.example'] }, issued_by: 'alice', approved_by: null, reason: 'compromised', issued_at: 1, expires_at: Date.now() + 60_000, nonce: randomBytes(16).toString('hex'), ...over,
  }, key);
}

export function fleet() {
  const f = keypair(), d = keypair(), s = keypair();
  const fleetKeys: PinnedKeys = new Map([['fleet-1', { key: f.publicKey, purposes: ['policy_bundle', 'command', 'approval_verdict'] as const }]]);
  return { fleetPriv: f.privateKey, fleetKeys, devicePriv: d.privateKey, devicePub: d.publicKey, sensorPriv: s.privateKey, sensorPub: s.publicKey };
}

let n = 0;
export const endpoint = () => (process.platform === 'win32' ? `\\\\.\\pipe\\cortextrace-sim-${process.pid}-${randomBytes(4).toString('hex')}-${n++}` : join(tmpdir(), `ct-sim-${process.pid}-${n++}.sock`));
