// Item 32: the release gate script refuses a release in which any artefact lacks a signature, SBOM or provenance.
import test from 'node:test';
import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import { execFileSync, spawnSync } from 'node:child_process';
import { mkdtempSync, writeFileSync, rmSync, readFileSync, readdirSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { verifyRelease } from '../scripts/verify-release.ts';

const sha = (b: Buffer | string) => createHash('sha256').update(b).digest('hex');
const bundle = () => JSON.stringify({ mediaType: 'application/vnd.dev.sigstore.bundle.v0.3+json', verificationMaterial: { certificate: { rawBytes: 'AAAA' } }, messageSignature: { messageDigest: {}, signature: 'MEUCIQ==' } });
const envelope = (subjects: { name: string; sha256: string }[]) => JSON.stringify({
  payloadType: 'application/vnd.in-toto+json', signatures: [{ keyid: '', sig: 'AAAA' }],
  payload: Buffer.from(JSON.stringify({ _type: 'https://in-toto.io/Statement/v0.1', predicateType: 'https://slsa.dev/provenance/v0.2', subject: subjects.map((s) => ({ name: s.name, digest: { sha256: s.sha256 } })) })).toString('base64'),
});

/** A complete, valid release directory; tests then break one thing. */
function release(): { dir: string; files: string[] } {
  const dir = mkdtempSync(join(tmpdir(), 'ct-release-'));
  const content: Record<string, string> = {
    'Cortextrace-2.0.0.exe': 'win installer', 'Cortextrace-2.0.0.dmg': 'mac installer', 'Cortextrace-2.0.0.AppImage': 'linux installer', 'SHA256SUMS-Linux.txt': 'sums',
    'sbom.cdx.json': JSON.stringify({ bomFormat: 'CycloneDX', specVersion: '1.6', components: [{ name: 'zod' }] }),
    'sbom.spdx.json': JSON.stringify({ spdxVersion: 'SPDX-2.3', packages: [{ name: 'zod' }] }),
  };
  for (const [n, c] of Object.entries(content)) { writeFileSync(join(dir, n), c); writeFileSync(join(dir, n + '.sigstore.json'), bundle()); }
  writeFileSync(join(dir, 'cortextrace.intoto.jsonl'), Object.entries(content).map(([n, c]) => envelope([{ name: n, sha256: sha(c) }])).join('\n') + '\n');
  return { dir, files: Object.keys(content) };
}
const run = (dir: string) => verifyRelease(dir);
const broken = (mutate: (dir: string, files: string[]) => void) => { const r = release(); try { mutate(r.dir, r.files); return run(r.dir); } finally { rmSync(r.dir, { recursive: true, force: true }); } };

test('release gate: a complete release (signature, SBOMs, provenance for every file) passes', () => {
  const r = release();
  try {
    const v = run(r.dir);
    assert.deepEqual(v.problems, []);
    assert.equal(v.ok, true);
    assert.equal(v.artefacts.length, 6);
  } finally { rmSync(r.dir, { recursive: true, force: true }); }
});

test('release gate: an artefact without a signature fails the release', () => {
  const v = broken((d) => rmSync(join(d, 'Cortextrace-2.0.0.dmg.sigstore.json')));
  assert.equal(v.ok, false);
  assert.match(v.problems.join('\n'), /Cortextrace-2\.0\.0\.dmg: signature missing/);
});

test('release gate: an empty or malformed signature bundle fails the release', () => {
  assert.match(broken((d) => writeFileSync(join(d, 'Cortextrace-2.0.0.exe.sigstore.json'), '')).problems.join('\n'), /exe: signature bundle is malformed/);
  assert.match(broken((d) => writeFileSync(join(d, 'Cortextrace-2.0.0.exe.sigstore.json'), JSON.stringify({ mediaType: 'x' }))).problems.join('\n'), /exe: signature bundle is malformed/);
});

test('release gate: a missing, empty, or wrong-format SBOM fails the release', () => {
  assert.match(broken((d) => rmSync(join(d, 'sbom.cdx.json'))).problems.join('\n'), /SBOM missing or not JSON: sbom\.cdx\.json/);
  assert.match(broken((d) => rmSync(join(d, 'sbom.spdx.json'))).problems.join('\n'), /SBOM missing or not JSON: sbom\.spdx\.json/);
  assert.match(broken((d) => writeFileSync(join(d, 'sbom.cdx.json'), JSON.stringify({ bomFormat: 'CycloneDX', components: [] }))).problems.join('\n'), /not a CycloneDX document with components/);
  assert.match(broken((d) => writeFileSync(join(d, 'sbom.spdx.json'), JSON.stringify({ spdxVersion: 'SPDX-2.3', packages: [] }))).problems.join('\n'), /not an SPDX document with packages/);
  assert.match(broken((d) => writeFileSync(join(d, 'sbom.cdx.json'), '<bom/>')).problems.join('\n'), /SBOM missing or not JSON/);
});

test('release gate: no provenance, an empty or malformed provenance file fails the release', () => {
  assert.match(broken((d) => rmSync(join(d, 'cortextrace.intoto.jsonl'))).problems.join('\n'), /provenance missing/);
  assert.match(broken((d) => writeFileSync(join(d, 'cortextrace.intoto.jsonl'), '')).problems.join('\n'), /provenance cortextrace\.intoto\.jsonl is empty/);
  assert.match(broken((d) => writeFileSync(join(d, 'cortextrace.intoto.jsonl'), 'not json\n')).problems.join('\n'), /malformed/);
  const unsigned = JSON.stringify({ payloadType: 'application/vnd.in-toto+json', signatures: [], payload: Buffer.from('{}').toString('base64') });
  assert.match(broken((d) => writeFileSync(join(d, 'cortextrace.intoto.jsonl'), unsigned + '\n')).problems.join('\n'), /not a signed in-toto envelope/);
});

test('release gate: provenance that omits a file, or carries the wrong digest, fails the release', () => {
  const missing = broken((d, files) => writeFileSync(join(d, 'cortextrace.intoto.jsonl'), files.filter((f) => f !== 'Cortextrace-2.0.0.AppImage').map((f) => envelope([{ name: f, sha256: sha(readFileSync(join(d, f))) }])).join('\n')));
  assert.match(missing.problems.join('\n'), /AppImage: provenance does not cover this file/);
  const tampered = broken((d) => writeFileSync(join(d, 'Cortextrace-2.0.0.exe'), 'swapped after the build'));
  assert.match(tampered.problems.join('\n'), /exe: provenance digest does not match the file/);
  const wrongStatement = broken((d) => writeFileSync(join(d, 'cortextrace.intoto.jsonl'), JSON.stringify({ payloadType: 'application/vnd.in-toto+json', signatures: [{ sig: 'x' }], payload: Buffer.from(JSON.stringify({ _type: 'https://in-toto.io/Statement/v0.1', predicateType: 'https://example.test/other', subject: [] })).toString('base64') })));
  assert.match(wrongStatement.problems.join('\n'), /not a SLSA provenance statement/);
});

// The formats the v2.0.0-beta.1 release run actually produced: `cosign sign-blob --bundle` (cosign-installer v3.10.1) writes
// cosign's own bundle, and slsa-github-generator v2.1.0 wraps each DSSE envelope in a Sigstore v0.3 bundle.
const cosignBundle = () => JSON.stringify({ base64Signature: 'MEUCIQ==', cert: 'LS0tLS1CRUdJTg==', rekorBundle: { SignedEntryTimestamp: 'MEQCIA==', Payload: { body: 'e30=', integratedTime: 1, logIndex: 1, logID: 'x' } } });
const wrapped = (env: string) => JSON.stringify({ mediaType: 'application/vnd.dev.sigstore.bundle.v0.3+json', verificationMaterial: { certificate: { rawBytes: 'AAAA' } }, dsseEnvelope: JSON.parse(env) });
const generatorShaped = (mutate?: (dir: string, files: string[]) => void) => broken((d, files) => {
  for (const f of files) writeFileSync(join(d, f + '.sigstore.json'), cosignBundle());
  writeFileSync(join(d, 'cortextrace.intoto.jsonl'), wrapped(envelope(files.map((f) => ({ name: f, sha256: sha(readFileSync(join(d, f))) })))) + '\n');
  mutate?.(d, files);
});

test('release gate: cosign bundles and bundle-wrapped SLSA provenance (what the real release produces) pass', () => {
  const v = generatorShaped();
  assert.deepEqual(v.problems, []);
  assert.equal(v.ok, true);
});

test('release gate: an incomplete cosign bundle or a bundle-wrapped provenance without a signed envelope fails', () => {
  const noRekor = JSON.stringify({ base64Signature: 'MEUCIQ==', cert: 'LS0t' });
  assert.match(generatorShaped((d) => writeFileSync(join(d, 'Cortextrace-2.0.0.exe.sigstore.json'), noRekor)).problems.join('\n'), /exe: signature bundle is malformed/);
  const noCert = JSON.stringify({ base64Signature: 'MEUCIQ==', rekorBundle: { SignedEntryTimestamp: 'x', Payload: {} } });
  assert.match(generatorShaped((d) => writeFileSync(join(d, 'Cortextrace-2.0.0.exe.sigstore.json'), noCert)).problems.join('\n'), /exe: signature bundle is malformed/);
  const noEnvelope = JSON.stringify({ mediaType: 'application/vnd.dev.sigstore.bundle.v0.3+json', verificationMaterial: {} });
  assert.match(generatorShaped((d) => writeFileSync(join(d, 'cortextrace.intoto.jsonl'), noEnvelope + '\n')).problems.join('\n'), /not a Sigstore bundle with a DSSE envelope/);
  const unsignedWrapped = wrapped(JSON.stringify({ payloadType: 'application/vnd.in-toto+json', signatures: [], payload: Buffer.from('{}').toString('base64') }));
  assert.match(generatorShaped((d) => writeFileSync(join(d, 'cortextrace.intoto.jsonl'), unsignedWrapped + '\n')).problems.join('\n'), /not a signed in-toto envelope/);
  const tampered = generatorShaped((d) => writeFileSync(join(d, 'Cortextrace-2.0.0.dmg'), 'swapped after the build'));
  assert.match(tampered.problems.join('\n'), /dmg: provenance digest does not match the file/);
});

test('release gate: nothing to release, or a signature with no artefact, fails', () => {
  assert.match(broken((d, files) => { for (const f of files.filter((x) => /\.(exe|dmg|AppImage)$/.test(x))) { rmSync(join(d, f)); rmSync(join(d, f + '.sigstore.json')); } }).problems.join('\n'), /no installer found/);
  assert.match(broken((d) => writeFileSync(join(d, 'ghost.deb.sigstore.json'), bundle())).problems.join('\n'), /ghost\.deb\.sigstore\.json: signature without an artefact/);
});

test('release gate CLI: exit 0 on a complete release, exit 1 with FAIL lines otherwise, exit 2 without a directory', () => {
  const r = release();
  try {
    assert.equal(execFileSync(process.execPath, ['scripts/verify-release.ts', r.dir], { encoding: 'utf8' }).includes('release verified'), true);
    rmSync(join(r.dir, 'Cortextrace-2.0.0.exe.sigstore.json'));
    const bad = spawnSync(process.execPath, ['scripts/verify-release.ts', r.dir], { encoding: 'utf8' });
    assert.equal(bad.status, 1);
    assert.match(bad.stderr, /FAIL Cortextrace-2\.0\.0\.exe: signature missing/);
    assert.equal(spawnSync(process.execPath, ['scripts/verify-release.ts'], { encoding: 'utf8' }).status, 2);
    assert.ok(readdirSync(r.dir).length > 0);
  } finally { rmSync(r.dir, { recursive: true, force: true }); }
});
