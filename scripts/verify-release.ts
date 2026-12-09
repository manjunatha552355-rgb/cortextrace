// Release gate (item 32): fails when any release artefact lacks a signature, an SBOM or provenance.
//   node scripts/verify-release.ts <dir>
// <dir> holds what the release workflow gathers: installers (and checksum files), `<file>.sigstore.json` (cosign bundle per
// file), `sbom.cdx.json` and `sbom.spdx.json`, and `*.intoto.jsonl` (SLSA provenance, DSSE envelopes). This checks presence,
// shape and that the provenance names every file with its real SHA-256. The cryptographic checks (cosign verify-blob,
// slsa-verifier) run as separate steps in release.yml: they need the Sigstore trust root and the network.
import { createHash } from 'node:crypto';
import { readdirSync, readFileSync, statSync } from 'node:fs';
import { join } from 'node:path';
import { pathToFileURL } from 'node:url';

const SIG = '.sigstore.json';
const PROV = '.intoto.jsonl';
const INSTALLER = /\.(exe|msi|dmg|pkg|AppImage|deb|rpm)$/;

const sha256 = (b: Buffer) => createHash('sha256').update(b).digest('hex');
const readJson = (f: string): unknown => { try { return JSON.parse(readFileSync(f, 'utf8')); } catch { return undefined; } };

export function verifyRelease(dir: string): { ok: boolean; problems: string[]; artefacts: string[] } {
  const problems: string[] = [];
  const names = readdirSync(dir).filter((n) => statSync(join(dir, n)).isFile());
  const artefacts = names.filter((n) => !n.endsWith(SIG) && !n.endsWith(PROV)).sort();
  if (!artefacts.some((n) => INSTALLER.test(n))) problems.push('no installer found: nothing to release');

  // SBOMs: both formats must exist and describe components
  const cdx = readJson(join(dir, 'sbom.cdx.json')) as { bomFormat?: string; components?: unknown[] } | undefined;
  if (!cdx) problems.push('SBOM missing or not JSON: sbom.cdx.json');
  else if (cdx.bomFormat !== 'CycloneDX' || !Array.isArray(cdx.components) || !cdx.components.length) problems.push('SBOM sbom.cdx.json is not a CycloneDX document with components');
  const spdx = readJson(join(dir, 'sbom.spdx.json')) as { spdxVersion?: string; packages?: unknown[] } | undefined;
  if (!spdx) problems.push('SBOM missing or not JSON: sbom.spdx.json');
  else if (!/^SPDX-/.test(spdx.spdxVersion ?? '') || !Array.isArray(spdx.packages) || !spdx.packages.length) problems.push('SBOM sbom.spdx.json is not an SPDX document with packages');

  // provenance: DSSE envelopes carrying in-toto statements; the subjects are the files and their digests
  const subjects = new Map<string, Set<string>>();
  const provFiles = names.filter((n) => n.endsWith(PROV));
  if (!provFiles.length) problems.push('provenance missing: no *.intoto.jsonl');
  for (const pf of provFiles) {
    const lines = readFileSync(join(dir, pf), 'utf8').split('\n').filter(Boolean);
    if (!lines.length) problems.push(`provenance ${pf} is empty`);
    for (const line of lines) {
      try {
        // slsa-github-generator v2 wraps the DSSE envelope in a Sigstore bundle (v0.3: { mediaType, verificationMaterial, dsseEnvelope });
        // a bare envelope is the older form. Both carry the same signed in-toto statement.
        const raw = JSON.parse(line) as { mediaType?: string; verificationMaterial?: unknown; dsseEnvelope?: unknown };
        if (raw.mediaType !== undefined && (!raw.mediaType.startsWith('application/vnd.dev.sigstore.bundle') || !raw.verificationMaterial || !raw.dsseEnvelope)) throw new Error('not a Sigstore bundle with a DSSE envelope');
        const env = (raw.dsseEnvelope ?? raw) as { payloadType?: string; payload?: string; signatures?: unknown[] };
        if (env.payloadType !== 'application/vnd.in-toto+json' || !env.payload || !Array.isArray(env.signatures) || !env.signatures.length) throw new Error('not a signed in-toto envelope');
        const st = JSON.parse(Buffer.from(env.payload, 'base64').toString('utf8')) as { _type?: string; predicateType?: string; subject?: { name?: string; digest?: { sha256?: string } }[] };
        if (!/^https:\/\/in-toto\.io\/Statement\//.test(st._type ?? '') || !/^https:\/\/slsa\.dev\/provenance\//.test(st.predicateType ?? '')) throw new Error('not a SLSA provenance statement');
        for (const s of st.subject ?? []) if (s.name && s.digest?.sha256) (subjects.get(s.name) ?? subjects.set(s.name, new Set()).get(s.name)!).add(s.digest.sha256);
      } catch (e) { problems.push(`provenance ${pf} is malformed: ${(e as Error).message}`); }
    }
  }

  for (const a of artefacts) {
    // signature: either a Sigstore protobuf bundle, or the bundle `cosign sign-blob --bundle` writes by default
    // ({ base64Signature, cert, rekorBundle }). Both must carry the signature, the certificate and the transparency-log entry;
    // `cosign verify-blob` in the workflow then checks them cryptographically.
    type Sig = { mediaType?: string; messageSignature?: { signature?: string }; verificationMaterial?: unknown; base64Signature?: string; cert?: string; rekorBundle?: { SignedEntryTimestamp?: string; Payload?: unknown } };
    const sig = names.includes(a + SIG) ? (readJson(join(dir, a + SIG)) as Sig | undefined) : undefined;
    const sigOk = !!sig && (sig.mediaType !== undefined
      ? sig.mediaType.startsWith('application/vnd.dev.sigstore.bundle') && !!sig.messageSignature?.signature && !!sig.verificationMaterial
      : !!sig.base64Signature && !!sig.cert && !!sig.rekorBundle?.SignedEntryTimestamp && !!sig.rekorBundle?.Payload);
    if (!names.includes(a + SIG)) problems.push(`${a}: signature missing (${a + SIG})`);
    else if (!sigOk) problems.push(`${a}: signature bundle is malformed`);
    // provenance: the artefact is a subject with its real digest
    const want = subjects.get(a);
    if (!want) problems.push(`${a}: provenance does not cover this file`);
    else if (!want.has(sha256(readFileSync(join(dir, a))))) problems.push(`${a}: provenance digest does not match the file`);
  }
  for (const n of names.filter((x) => x.endsWith(SIG))) if (!names.includes(n.slice(0, -SIG.length))) problems.push(`${n}: signature without an artefact`);
  return { ok: problems.length === 0, problems, artefacts };
}

if (import.meta.url === `file:///${process.argv[1]?.replaceAll('\\', '/')}` || import.meta.url === `file://${process.argv[1]}`) {
  const dir = process.argv[2];
  if (!dir) { console.error('usage: node scripts/verify-release.ts <dir>'); process.exit(2); }
  const r = verifyRelease(dir);
  for (const p of r.problems) console.error(`FAIL ${p}`);
  console.log(r.ok ? `release verified: ${r.artefacts.length} artefacts, each signed, with SBOM and provenance` : `release REFUSED: ${r.problems.length} problem(s)`);
  process.exit(r.ok ? 0 : 1);
}
