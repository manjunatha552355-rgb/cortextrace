// Release artefact verification (item 32): `cortextrace verify <file>` and the updater use the same check.
// A release ships `<file>.provenance.json` = { sha256, version, sequence, builder, sbom_sha256 } plus a detached Ed25519
// signature over its canonical form. Refused: bad signature, hash mismatch, a lower sequence (downgrade) unless the
// provenance is explicitly signed as a downgrade, and a missing SBOM digest when provenance is required.
// Platform code signing (Authenticode, notarisation, cosign, SLSA L3 attestations) is checked by the platform tools: see V2_MANUAL_CHECKS.
import { createHash, sign, verify, type KeyObject } from 'node:crypto';
import { readFileSync } from 'node:fs';
import { canonical } from '../storage/audit.ts';

export interface Provenance { sha256: string; version: string; sequence: number; builder: string; sbom_sha256: string | null; downgrade?: boolean }
export interface SignedProvenance { provenance: Provenance; signature: string }

export const signProvenance = (p: Provenance, key: KeyObject): SignedProvenance => ({ provenance: p, signature: sign(null, Buffer.from(`cortextrace/release/v1\n${canonical(p)}`), key).toString('base64') });

export function verifyArtifact(file: string | Buffer, sp: SignedProvenance, o: { publisher: KeyObject; current_sequence: number; require_provenance?: boolean }): { ok: true } | { ok: false; error: 'signature_invalid' | 'sha256_mismatch' | 'downgrade' | 'sbom_missing' } {
  if (!verify(null, Buffer.from(`cortextrace/release/v1\n${canonical(sp.provenance)}`), o.publisher, Buffer.from(sp.signature, 'base64'))) return { ok: false, error: 'signature_invalid' };
  const bytes = typeof file === 'string' ? readFileSync(file) : file;
  if (createHash('sha256').update(bytes).digest('hex') !== sp.provenance.sha256) return { ok: false, error: 'sha256_mismatch' };
  if (sp.provenance.sequence < o.current_sequence && !sp.provenance.downgrade) return { ok: false, error: 'downgrade' };
  if ((o.require_provenance ?? true) && !sp.provenance.sbom_sha256) return { ok: false, error: 'sbom_missing' };
  return { ok: true };
}
