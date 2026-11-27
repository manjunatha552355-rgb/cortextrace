/**
 * Item 46: signed offline bundles. A bundle is one JSON document signed with Ed25519; the verifying keys are pinned in
 * `offline.trusted_keys` at install. Nothing in a bundle is executed: it is data (rules, intel, OSV, price tables).
 * ponytail: JSON instead of tar.zst (no new dependency); a tar.zst wrapper around the same signed manifest is the upgrade path.
 */
import { createHash, createPrivateKey, createPublicKey, sign as edSign, verify as edVerify } from 'node:crypto';
import { z } from 'zod';
import { canonical } from '../storage/audit.ts';

export const BUNDLE_TYPES = ['rules', 'intel', 'osv', 'price_table', 'app'] as const;
export type BundleType = (typeof BUNDLE_TYPES)[number];
export const BUNDLE_MAX_BYTES = 16 * 1024 * 1024;

const body = z.strictObject({
  format: z.literal('cortextrace-bundle/1'),
  type: z.enum(BUNDLE_TYPES),
  version: z.number().int().positive(),
  created_at: z.number().int().positive(),
  key_id: z.string().min(1).max(128).regex(/^[A-Za-z0-9._:-]+$/),
  content: z.record(z.string(), z.unknown()),
});
export const bundleSchema = body.extend({ signature: z.string().min(80).max(200) });
export type Bundle = z.infer<typeof bundleSchema>;

const signedPart = (b: z.infer<typeof body>) => Buffer.from(canonical({ format: b.format, type: b.type, version: b.version, created_at: b.created_at, key_id: b.key_id, content: b.content }));

export function signBundle(privateKeyPem: string, input: Omit<z.infer<typeof body>, 'format'>): Bundle {
  const b = { format: 'cortextrace-bundle/1' as const, ...input };
  return { ...b, signature: edSign(null, signedPart(b), createPrivateKey(privateKeyPem)).toString('base64') };
}

export class BundleError extends Error {}

/** Parses and verifies; throws BundleError with a safe message. Returns the bundle and its sha256. */
export function verifyBundle(text: string, trusted: { key_id: string; public_key: string }[]): { bundle: Bundle; sha256: string } {
  if (Buffer.byteLength(text) > BUNDLE_MAX_BYTES) throw new BundleError('bundle is too large');
  let raw: unknown;
  try { raw = JSON.parse(text); } catch { throw new BundleError('bundle is not valid JSON'); }
  const parsed = bundleSchema.safeParse(raw);
  if (!parsed.success) throw new BundleError(`bundle structure is invalid: ${parsed.error.issues[0]?.path.join('.')} ${parsed.error.issues[0]?.message}`);
  const b = parsed.data;
  const k = trusted.find((t) => t.key_id === b.key_id);
  if (!k) throw new BundleError(`signing key ${b.key_id} is not pinned on this device`);
  let ok = false;
  try { ok = edVerify(null, signedPart(b), createPublicKey({ key: Buffer.from(k.public_key, 'base64'), format: 'der', type: 'spki' }), Buffer.from(b.signature, 'base64')); } catch { ok = false; }
  if (!ok) throw new BundleError('bundle signature does not verify (tampered or signed by another key)');
  return { bundle: b, sha256: createHash('sha256').update(signedPart(b)).digest('hex') };
}
