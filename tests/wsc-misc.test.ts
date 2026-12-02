// WS-C: OIDC ID token checks, uninstall tokens and silent devices (item 31), artefact verification (item 32), fleet config rules.
import test from 'node:test';
import assert from 'node:assert/strict';
import { createHash, generateKeyPairSync, sign, constants } from 'node:crypto';
import { verifyIdToken } from '../server/routes/identity.ts';
import { issueUninstallToken, consumeUninstallToken } from '../server/routes/devices.ts';
import { signProvenance, verifyArtifact } from '../src/fleet/artifact.ts';
import { defaultConfig, weakenings, configSchema } from '../src/core/config.ts';
import { fixture } from './wsc-fixture.ts';

const b64 = (x: object) => Buffer.from(JSON.stringify(x)).toString('base64url');
const O = { issuer: 'https://idp.test', audience: 'cid', nonce: 'n1', now: Date.now() };

function jwt(alg: 'RS256' | 'ES256', claims: object, tamper = false) {
  const { privateKey, publicKey } = alg === 'RS256' ? generateKeyPairSync('rsa', { modulusLength: 2048 }) : generateKeyPairSync('ec', { namedCurve: 'P-256' });
  const head = b64({ alg, kid: 'k1' });
  const body = b64({ iss: O.issuer, aud: O.audience, exp: Math.floor(O.now / 1000) + 600, nonce: O.nonce, sub: 's', email: 'a@b.c', ...claims });
  const data = Buffer.from(`${head}.${body}`);
  const sig = alg === 'RS256' ? sign('sha256', data, { key: privateKey, padding: constants.RSA_PKCS1_PADDING }) : sign('sha256', data, { key: privateKey, dsaEncoding: 'ieee-p1363' });
  if (tamper) sig[0]! ^= 1;
  return { token: `${head}.${body}.${sig.toString('base64url')}`, jwks: { keys: [{ ...publicKey.export({ format: 'jwk' }), kid: 'k1', use: 'sig' }] } };
}

test('oidc: ID token signature (RS256, ES256), issuer, audience, nonce and expiry are all checked', () => {
  for (const alg of ['RS256', 'ES256'] as const) {
    const ok = jwt(alg, {});
    assert.equal(verifyIdToken(ok.token, ok.jwks, O).email, 'a@b.c');
    const bad = jwt(alg, {}, true);
    assert.throws(() => verifyIdToken(bad.token, bad.jwks, O), /signature/);
    for (const over of [{ iss: 'https://evil' }, { aud: 'other' }, { nonce: 'replayed' }, { exp: 1 }]) {
      const t = jwt(alg, over);
      assert.throws(() => verifyIdToken(t.token, t.jwks, O), /claims invalid/);
    }
  }
  // alg "none" is refused
  const t = `${b64({ alg: 'none', kid: 'k1' })}.${b64({ iss: O.issuer, aud: O.audience, exp: 9e9, nonce: 'n1' })}.x`;
  assert.throws(() => verifyIdToken(t, jwt('ES256', {}).jwks, O), /not accepted/);
});

test('item 31: uninstall token is one-time, device-bound, time-limited and stored hashed; a silent device is flagged once and clears', async () => {
  const fx = await fixture();
  try {
    const admin = await fx.user(fx.tenants.a, ['owner']);
    const d = await fx.device(fx.tenants.a);
    const d2 = await fx.device(fx.tenants.a);
    const principal = { kind: 'user', id: 'user:u', tenant_id: fx.tenants.a } as never;
    const tok = await fx.db.tx(fx.tenants.a, (q) => issueUninstallToken({ q, principal, app: fx.srv.app, audit: async () => {} } as never, d.device_id, 'laptop refresh'));
    const use = (id: string, t: string, at = fx.clock.now) => fx.db.tx(fx.tenants.a, (q) => consumeUninstallToken(q, id, t, at));
    assert.equal(await use(d2.device_id, tok.token), false, 'bound to its device');
    assert.equal(await use(d.device_id, 'ctu_wrong'), false);
    assert.equal(await use(d.device_id, tok.token, tok.expires_at + 1), false, 'expired');
    assert.equal(await use(d.device_id, tok.token), true);
    assert.equal(await use(d.device_id, tok.token), false, 'single use');
    const stored = await fx.db.tx(fx.tenants.a, (q) => q('SELECT token_hash FROM uninstall_tokens'));
    assert.ok(!stored[0]!.token_hash.includes(tok.token.slice(4)));
    fx.clock.now += 16 * 60_000;
    await fx.srv.tick();
    await fx.srv.tick();
    const a = await fx.api('GET', '/v2/audit?action=device.silent', { token: admin.token });
    assert.equal(a.body.items.length, 2, 'one entry per silent device, not per tick');
    await fx.db.tx(fx.tenants.a, (q) => q('UPDATE devices SET last_seen = $1 WHERE device_id = $2', [fx.clock.now, d.device_id]));
    await fx.srv.tick();
    const r = await fx.db.tx(fx.tenants.a, (q) => q('SELECT device_id, protection FROM devices'));
    assert.equal(r.find((x) => x.device_id === d.device_id)!.protection, 'protected');
    assert.equal(r.find((x) => x.device_id === d2.device_id)!.protection, 'degraded');
  } finally { await fx.close(); }
});

test('item 32: artefact verification refuses a re-signed tampered build, a hash mismatch, a downgrade and a missing SBOM', () => {
  const pub = generateKeyPairSync('ed25519');
  const evil = generateKeyPairSync('ed25519');
  const file = Buffer.from('release bytes');
  const sha = (b: Buffer) => createHash('sha256').update(b).digest('hex');
  const p = { sha256: sha(file), version: '2.0.0', sequence: 5, builder: 'gha', sbom_sha256: 'a'.repeat(64) };
  const o = { publisher: pub.publicKey, current_sequence: 5 };
  assert.deepEqual(verifyArtifact(file, signProvenance(p, pub.privateKey), o), { ok: true });
  assert.deepEqual(verifyArtifact(Buffer.from('tampered'), signProvenance(p, pub.privateKey), o), { ok: false, error: 'sha256_mismatch' });
  assert.deepEqual(verifyArtifact(Buffer.from('tampered'), signProvenance({ ...p, sha256: sha(Buffer.from('tampered')) }, evil.privateKey), o), { ok: false, error: 'signature_invalid' });
  assert.deepEqual(verifyArtifact(file, signProvenance({ ...p, sequence: 4 }, pub.privateKey), o), { ok: false, error: 'downgrade' });
  assert.deepEqual(verifyArtifact(file, signProvenance({ ...p, sequence: 4, downgrade: true }, pub.privateKey), o), { ok: true });
  assert.deepEqual(verifyArtifact(file, signProvenance({ ...p, sbom_sha256: null }, pub.privateKey), o), { ok: false, error: 'sbom_missing' });
});

test('fleet config: secure by default and weakening needs the admin role', () => {
  const a = configSchema.parse({ fleet: { server_url: 'https://fleet.example' }, self_protect: { level: 'strict' } });
  assert.equal(defaultConfig().kill.fleet_requires_second_approver, true);
  assert.ok(weakenings(a, configSchema.parse({ ...a, fleet: { ...a.fleet, server_url: null } })).includes('change or remove the fleet server'));
  assert.ok(weakenings(a, configSchema.parse({ ...a, self_protect: { level: 'standard' } })).includes('lower the self-protection level'));
  assert.ok(weakenings(a, configSchema.parse({ ...a, kill: { ...a.kill, fleet_requires_second_approver: false } })).length > 0);
  assert.ok(weakenings(a, configSchema.parse({ ...a, fleet: { ...a.fleet, rollout: { canary_percent: 5, auto_rollback_multiplier: 10 } } })).length > 0);
  assert.throws(() => configSchema.parse({ fleet: { server_url: 'http://plain.example' } }));
});
