// Signed envelopes (C-7): everything the fleet server tells an endpoint to do. Used by the server to sign and by the
// engine to verify; the domain prefix in signingMessage() stops a command being replayed as a bundle.
import { createHash, createPrivateKey, createPublicKey, sign, verify, type KeyObject } from 'node:crypto';
import { canonical } from '../storage/audit.ts';
import { signedEnvelopeSchema, signingMessage, type SignedEnvelope, type SignedPayloadType } from '../contracts/policy.ts';

const wrap = (type: SignedPayloadType, bytes: Buffer, keyId: string, sig: Buffer): SignedEnvelope => ({
  envelope_version: 1, payload_type: type, payload: bytes.toString('base64'), sha256: createHash('sha256').update(bytes).digest('hex'),
  signature: { alg: 'Ed25519', key_id: keyId, value: sig.toString('base64') },
});

export function signEnvelope(type: SignedPayloadType, payload: unknown, keyId: string, privateKey: KeyObject): SignedEnvelope {
  const bytes = Buffer.from(canonical(payload), 'utf8');
  return wrap(type, bytes, keyId, sign(null, signingMessage(type, bytes), privateKey));
}

/** Same envelope signed by a key that may live elsewhere (KMS, HSM, command): the server's path (server/signer.ts). */
export async function signEnvelopeWith(type: SignedPayloadType, payload: unknown, key: { key_id: string; sign(message: Buffer): Promise<Buffer> }): Promise<SignedEnvelope> {
  const bytes = Buffer.from(canonical(payload), 'utf8');
  return wrap(type, bytes, key.key_id, await key.sign(signingMessage(type, bytes)));
}

/** The `sha256` an envelope of this payload will carry (a hash of the content, independent of the signature). */
export const envelopeSha256 = (payload: unknown) => createHash('sha256').update(Buffer.from(canonical(payload), 'utf8')).digest('hex');

export type OpenResult = { ok: true; payload: unknown; sha256: string } | { ok: false; error: 'signature_invalid' | 'sha256_mismatch' };

/** Checks shape, payload type, pinned key id, Ed25519 signature and content hash. The caller checks the payload's own rules. */
export function openEnvelope(env: unknown, type: SignedPayloadType, keys: Map<string, KeyObject>): OpenResult {
  const e = signedEnvelopeSchema.safeParse(env);
  if (!e.success || e.data.payload_type !== type) return { ok: false, error: 'signature_invalid' };
  const key = keys.get(e.data.signature.key_id);
  if (!key) return { ok: false, error: 'signature_invalid' };
  const bytes = Buffer.from(e.data.payload, 'base64');
  if (!verify(null, signingMessage(type, bytes), key, Buffer.from(e.data.signature.value, 'base64'))) return { ok: false, error: 'signature_invalid' };
  if (createHash('sha256').update(bytes).digest('hex') !== e.data.sha256) return { ok: false, error: 'sha256_mismatch' };
  try { return { ok: true, payload: JSON.parse(bytes.toString('utf8')), sha256: e.data.sha256 }; } catch { return { ok: false, error: 'signature_invalid' }; }
}

/** Raw 32-byte Ed25519 public key (base64, as serverKey.public_key) to a KeyObject and back. */
const ED_SPKI_PREFIX = Buffer.from('302a300506032b6570032100', 'hex');
export const ed25519FromRaw = (b64: string) => createPublicKey({ key: Buffer.concat([ED_SPKI_PREFIX, Buffer.from(b64, 'base64')]), format: 'der', type: 'spki' });
export const ed25519Raw = (k: KeyObject) => (k.type === 'public' ? k : createPublicKey(k)).export({ format: 'der', type: 'spki' }).subarray(ED_SPKI_PREFIX.length).toString('base64');
export const privateFromPem = (pem: string) => createPrivateKey(pem);
