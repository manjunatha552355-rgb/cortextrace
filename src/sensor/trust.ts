// Builds the trust material SensorManager.start() needs, from what the device already holds (items 62, 75, 76; WSH-20, WSH-22):
// the fleet keys pinned at enrolment, the applied privileged-mode bundle, the user's signed consent record and the sensor install
// keys pinned at install time. Anything missing means "no trust": the sensor channel is not started (fail closed, personal mode untouched).
import { createPublicKey, type KeyObject } from 'node:crypto';
import { existsSync, readFileSync } from 'node:fs';
import { join } from 'node:path';
import { ed25519FromRaw } from '../fleet/envelope.ts';
import { SIGNED_PAYLOAD_TYPES, type SignedEnvelope, type SignedPayloadType } from '../contracts/policy.ts';
import type { PinnedKey } from './authority.ts';
import type { DeviceMode, SensorTrust } from './manager.ts';

/** file written by the fleet link when an applied bundle enables privileged mode */
export const PRIVILEGED_BUNDLE_FILE = 'privileged-bundle.json';
/** `<data>/sensor/install-keys.json`: { keys: [{ key_id, public_key (base64 raw Ed25519) }] }, laid down by the sensor installer (manual, native) */
export const SENSOR_KEYS_FILE = join('sensor', 'install-keys.json');

export interface TrustSources {
  dataDir: string;
  fleetDir: string;
  /** consent.device_mode */
  deviceMode: string;
  osUser: string;
  engineVersion: string;
  /** PEM of the key that signs consent records (governance signing key) */
  consentKeyPem: string;
  /** the user's current consent record as stored (JSON text), or null */
  consentRecord: string | null;
}
export type TrustResult = { ok: true; trust: SensorTrust } | { ok: false; reason: string };

const readJson = (f: string): unknown => { try { return JSON.parse(readFileSync(f, 'utf8')); } catch { return null; } };

export function loadSensorTrust(s: TrustSources, now = Date.now()): TrustResult {
  const no = (reason: string) => ({ ok: false as const, reason });
  const fleet = readJson(join(s.fleetDir, 'fleet.json')) as { tenant_id?: string; server_keys?: { key_id: string; public_key: string; purposes: string[]; not_after: number | null }[] } | null;
  if (!fleet?.tenant_id || !Array.isArray(fleet.server_keys)) return no('the device is not enrolled to a fleet server');
  const sensorFile = readJson(join(s.dataDir, SENSOR_KEYS_FILE)) as { keys?: { key_id: string; public_key: string }[] } | null;
  const sensorKeys = new Map<string, KeyObject>();
  try { for (const k of sensorFile?.keys ?? []) sensorKeys.set(k.key_id, ed25519FromRaw(k.public_key)); } catch { return no('the sensor install keys file is malformed'); }
  if (!sensorKeys.size) return no('no sensor install key is pinned (the native sensor is not installed)');
  const fleetKeys = new Map<string, PinnedKey>();
  try {
    for (const k of fleet.server_keys) if (k.not_after == null || k.not_after > now)
      fleetKeys.set(k.key_id, { key: ed25519FromRaw(k.public_key), purposes: k.purposes.filter((p): p is SignedPayloadType => (SIGNED_PAYLOAD_TYPES as readonly string[]).includes(p)) });
  } catch { return no('the pinned fleet keys are malformed'); }
  const bundle = existsSync(join(s.fleetDir, PRIVILEGED_BUNDLE_FILE)) ? (readJson(join(s.fleetDir, PRIVILEGED_BUNDLE_FILE)) as SignedEnvelope | null) : null;
  let consent: Uint8Array | null = null;
  if (s.consentRecord) { try { if ((JSON.parse(s.consentRecord) as { status?: string }).status === 'given') consent = Buffer.from(s.consentRecord, 'utf8'); } catch { /* no usable consent */ } }
  const mode: DeviceMode = s.deviceMode === 'managed' ? 'managed' : s.deviceMode === 'work_profile' ? 'work_profile' : 'personal';
  return { ok: true, trust: { sensorKeys, fleetKeys, deviceKey: createPublicKey(s.consentKeyPem), tenantId: fleet.tenant_id, osUser: s.osUser, engineVersion: s.engineVersion, bundle, consent, mode } };
}
