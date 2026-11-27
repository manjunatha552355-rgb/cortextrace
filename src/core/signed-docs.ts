// Signed documents made on or for an endpoint: community rule packs and their index (item 36) and evidence-pack
// manifests (item 29). Same envelope as contract C-7 (src/contracts/policy.ts): base64 canonical JSON payload, SHA-256
// content address, Ed25519 over `cortextrace/<payload_type>/v1\n` + payload.
// Local stub until contract change request WSI-CR1 adds `rule_pack` and `evidence_pack` to SIGNED_PAYLOAD_TYPES:
// the frozen schema's enum does not have them yet, so the type field is overridden here and nothing else changes.
import { createHash, createPrivateKey, createPublicKey, generateKeyPairSync, sign, verify, type KeyObject } from 'node:crypto';
import { z } from 'zod';
import { signedEnvelopeSchema } from '../contracts/policy.ts';
import { canonical } from '../storage/audit.ts';

export const LOCAL_PAYLOAD_TYPES = ['rule_pack', 'evidence_pack'] as const;
export type LocalPayloadType = (typeof LOCAL_PAYLOAD_TYPES)[number];

export const localEnvelopeSchema = signedEnvelopeSchema.extend({ payload_type: z.enum(LOCAL_PAYLOAD_TYPES) });
export type LocalEnvelope = z.infer<typeof localEnvelopeSchema>;

const b64 = z.string().regex(/^[A-Za-z0-9+/]+={0,2}$/);
/** A public key travels as base64 of the 32 raw Ed25519 bytes; its id is derived from it, so an id cannot point at another key. */
export const publicKeySchema = z.strictObject({ key_id: z.string().regex(/^ed25519-[0-9a-f]{32}$/), public_key: b64.length(44) });
export type PublicKeyRef = z.infer<typeof publicKeySchema>;

/** Same domain prefix format as signingMessage() in src/contracts/policy.ts. */
export const localSigningMessage = (type: LocalPayloadType, payload: Uint8Array) => Buffer.concat([Buffer.from(`cortextrace/${type}/v1\n`, 'utf8'), payload]);

export const keyIdOf = (rawPublicKeyB64: string) => `ed25519-${createHash('sha256').update(Buffer.from(rawPublicKeyB64, 'base64')).digest('hex').slice(0, 32)}`;
/** Full SHA-256 fingerprint of the raw public key, shown to people who confirm a key out of band. */
export const fingerprintOf = (rawPublicKeyB64: string) => createHash('sha256').update(Buffer.from(rawPublicKeyB64, 'base64')).digest('hex');

const toB64 = (b64url: string) => Buffer.from(b64url, 'base64url').toString('base64');

export function generateSigningKey(): { privatePem: string; publicKey: PublicKeyRef } {
  const { privateKey, publicKey } = generateKeyPairSync('ed25519');
  return { privatePem: privateKey.export({ format: 'pem', type: 'pkcs8' }).toString(), publicKey: publicRef(publicKey) };
}

export function publicRef(k: KeyObject): PublicKeyRef {
  const pub = k.type === 'private' ? createPublicKey(k) : k;
  const raw = toB64(String(pub.export({ format: 'jwk' }).x));
  return { key_id: keyIdOf(raw), public_key: raw };
}

export const loadPrivateKey = (pem: string) => createPrivateKey(pem);

export function signDocument(type: LocalPayloadType, inner: unknown, privateKey: KeyObject): { envelope: LocalEnvelope; publisher_key: PublicKeyRef } {
  const bytes = Buffer.from(canonical(inner), 'utf8');
  const key = publicRef(privateKey);
  return {
    envelope: {
      envelope_version: 1, payload_type: type, payload: bytes.toString('base64'), sha256: createHash('sha256').update(bytes).digest('hex'),
      signature: { alg: 'Ed25519', key_id: key.key_id, value: sign(null, localSigningMessage(type, bytes), privateKey).toString('base64') },
    },
    publisher_key: key,
  };
}

/**
 * Verifies an envelope against a trusted key (never against a key the document names for itself unless the caller
 * decided to trust it). Returns the decoded inner object, or a reason. The payload must be canonical JSON, so the
 * signed bytes and what is parsed cannot differ.
 */
export function verifyDocument(env: unknown, type: LocalPayloadType, trusted: PublicKeyRef): { ok: true; inner: unknown; envelope: LocalEnvelope } | { ok: false; reason: string } {
  const e = localEnvelopeSchema.safeParse(env);
  if (!e.success) return { ok: false, reason: 'not a signed envelope' };
  if (e.data.payload_type !== type) return { ok: false, reason: `expected a ${type} document, got ${e.data.payload_type}` };
  if (keyIdOf(trusted.public_key) !== trusted.key_id) return { ok: false, reason: 'key id does not match the public key' };
  if (e.data.signature.key_id !== trusted.key_id) return { ok: false, reason: `signed by ${e.data.signature.key_id}, not by trusted key ${trusted.key_id}` };
  const bytes = Buffer.from(e.data.payload, 'base64');
  if (createHash('sha256').update(bytes).digest('hex') !== e.data.sha256) return { ok: false, reason: 'sha256 does not match the payload' };
  const pub = createPublicKey({ key: { kty: 'OKP', crv: 'Ed25519', x: Buffer.from(trusted.public_key, 'base64').toString('base64url') }, format: 'jwk' });
  if (!verify(null, localSigningMessage(type, bytes), pub, Buffer.from(e.data.signature.value, 'base64'))) return { ok: false, reason: 'bad signature' };
  let inner: unknown;
  try { inner = JSON.parse(bytes.toString('utf8')); } catch { return { ok: false, reason: 'payload is not JSON' }; }
  if (canonical(inner) !== bytes.toString('utf8')) return { ok: false, reason: 'payload is not canonical JSON' };
  return { ok: true, inner, envelope: e.data };
}
