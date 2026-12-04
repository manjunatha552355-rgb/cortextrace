// WS-C items 18 and 32: signing keys outside the server (decision WSC-22): local, external command, AWS KMS (against a fake).
import test from 'node:test';
import assert from 'node:assert/strict';
import { generateKeyPairSync, verify } from 'node:crypto';
import { fileURLToPath } from 'node:url';
import { fixture, enrolDevice, serverKeys } from './wsc-fixture.ts';
import { fakeKms, KMS_TEST_CREDS } from './kms-fake.ts';
import { awsKmsSigner, commandSigner, localSigner, sigv4, type CommandSignerConfig } from '../server/signer.ts';
import { openEnvelope, ed25519FromRaw } from '../src/fleet/envelope.ts';
import { serverConfigSchema } from '../server/config.ts';
import { policyBundleSchema } from '../src/contracts/policy.ts';

const STUB = fileURLToPath(new URL('./signer-command-stub.ts', import.meta.url));
const SEED = '07'.repeat(32);
const cmd = (mode = 'normal', over: Partial<CommandSignerConfig> = {}): CommandSignerConfig => ({ path: process.execPath, args: [STUB, SEED, mode], env: [], timeout_s: 20, ...over });
const msg = Buffer.from('bundle bytes to sign');
const YAML = `apiVersion: cortextrace.io/v2\nkind: Policy\nmetadata: { id: p1, name: p1 }\nspec: { mode: enforce, decision: deny, match: { action: [command] } }\n`;

test('sigv4 matches the AWS test-suite vector (get-vanilla) and signs a body and a session token', () => {
  const h = sigv4({ method: 'GET', url: new URL('https://example.amazonaws.com/'), region: 'us-east-1', service: 'service', now: Date.UTC(2015, 7, 30, 12, 36, 0),
    creds: { accessKeyId: 'AKIDEXAMPLE', secretAccessKey: 'wJalrXUtnFEMI/K7MDENG+bPxRfiCYEXAMPLEKEY' } });
  assert.equal(h.authorization, 'AWS4-HMAC-SHA256 Credential=AKIDEXAMPLE/20150830/us-east-1/service/aws4_request, SignedHeaders=host;x-amz-date, Signature=5fa00fa31553b73ebf1942676e86291e8372ff2a2260956d9b8aae1d763fbf31');
  const t = sigv4({ method: 'POST', url: new URL('https://kms.eu-west-1.amazonaws.com/'), region: 'eu-west-1', service: 'kms', body: '{"a":1}', headers: { 'Content-Type': 'application/x-amz-json-1.1', 'X-Amz-Target': 'TrentService.Sign' }, now: 0, creds: { ...KMS_TEST_CREDS, sessionToken: 'tok' } });
  assert.match(t.authorization!, /SignedHeaders=content-type;host;x-amz-date;x-amz-security-token;x-amz-target,/);
  assert.equal(t['x-amz-security-token'], 'tok');
  // the signature depends on the body and the date
  const t2 = sigv4({ method: 'POST', url: new URL('https://kms.eu-west-1.amazonaws.com/'), region: 'eu-west-1', service: 'kms', body: '{"a":2}', headers: { 'Content-Type': 'application/x-amz-json-1.1', 'X-Amz-Target': 'TrentService.Sign' }, now: 0, creds: { ...KMS_TEST_CREDS, sessionToken: 'tok' } });
  assert.notEqual(t.authorization, t2.authorization);
});

test('local signer produces Ed25519 signatures that verify with the published public key', async () => {
  const { privateKey } = generateKeyPairSync('ed25519');
  const s = localSigner(privateKey);
  assert.equal(s.provider, 'local');
  assert.ok(verify(null, msg, ed25519FromRaw(s.public_b64), await s.sign(msg)));
});

test('command signer: public key and signatures over stdin/stdout, and every failure is an error, never a bad signature', async () => {
  const s = await commandSigner(cmd(), 't_a');
  assert.equal(s.provider, 'command');
  assert.ok(verify(null, msg, ed25519FromRaw(s.public_b64), await s.sign(msg)));
  assert.ok(verify(null, Buffer.alloc(0), ed25519FromRaw(s.public_b64), await s.sign(Buffer.alloc(0))), 'empty message');
  assert.ok(verify(null, Buffer.alloc(100_000, 7), ed25519FromRaw(s.public_b64), await s.sign(Buffer.alloc(100_000, 7))), '100 kB message');
  // a wrapper that signs with a different key than it reports is caught by the verification inside the signer
  const wrong = await commandSigner(cmd('wrong-key'), 't_a');
  await assert.rejects(wrong.sign(msg), /does not verify/);
  await assert.rejects(commandSigner(cmd('fail'), 't_a'), /exit 3.*HSM is locked/);
  // a command that never answers is killed at timeout_s and is an error (runCommand serves both verbs, so one hang covers both)
  const t0 = Date.now();
  await assert.rejects(commandSigner(cmd('hang', { timeout_s: 1 }), 't_a'), /timed out after 1 s/);
  assert.ok(Date.now() - t0 < 10_000, 'the timeout fires instead of waiting for the command');
  await assert.rejects((await commandSigner(cmd('big'), 't_a')).sign(msg), /too much/);
  await assert.rejects(commandSigner({ ...cmd(), path: 'does-not-exist-hsm-wrapper' }, 't_a'), /could not start/);
  // environment: only PATH-like basics, CT_TENANT_ID and the variables named in the config reach the command
  process.env.CT_NOT_LISTED_SECRET = 'should-not-leak';
  process.env.CT_PIN = '4711';
  try {
    assert.ok(await commandSigner(cmd('leak-check'), 't_a'), 'an unlisted variable is not passed');
    // a variable named in the config is passed; without it the command does not see it
    await assert.rejects((await commandSigner(cmd('require-pin'), 't_a')).sign(msg), /exit 5.*PIN missing/);
    assert.ok(await (await commandSigner(cmd('require-pin', { env: ['CT_PIN'] }), 't_a')).sign(msg));
  } finally { delete process.env.CT_NOT_LISTED_SECRET; delete process.env.CT_PIN; }
  // CT_TENANT_ID is set, and {tenant_id} in args is replaced
  assert.ok(await commandSigner({ ...cmd(), args: [STUB, SEED, 'tenant:t_b'] }, 't_b'));
  await assert.rejects(commandSigner({ ...cmd(), args: [STUB, SEED, 'tenant:t_b'] }, 't_other'), /wrong tenant/);
  assert.ok(await commandSigner({ ...cmd(), args: [STUB, SEED, 'tenant:{tenant_id}'] }, 't_c'));
});

test('aws kms signer against the fake: SigV4 accepted, Ed25519 signature verifies, wrong credentials, missing key, wrong key type and tampering are errors', async () => {
  const kms = await fakeKms({ autoCreate: true });
  try {
    const base = { region: 'eu-west-1', keyId: 'alias/ct-t_a', credentials: () => KMS_TEST_CREDS, endpoint: kms.url };
    const s = await awsKmsSigner(base);
    assert.equal(s.provider, 'aws_kms');
    assert.equal(s.key_ref, 'alias/ct-t_a');
    assert.equal(s.public_b64, kms.publicRaw('alias/ct-t_a'));
    assert.ok(verify(null, msg, ed25519FromRaw(s.public_b64), await s.sign(msg)));
    assert.deepEqual(kms.calls.map((c) => c.target), ['GetPublicKey', 'Sign']);
    // session tokens (temporary credentials) are signed too
    const withToken = await fakeKms({ autoCreate: true, sessionToken: 'sess-token' });
    try {
      assert.ok(await awsKmsSigner({ ...base, endpoint: withToken.url, credentials: () => ({ ...KMS_TEST_CREDS, sessionToken: 'sess-token' }) }));
      await assert.rejects(awsKmsSigner({ ...base, endpoint: withToken.url }), /InvalidSignatureException/);
    } finally { await withToken.close(); }
    await assert.rejects(awsKmsSigner({ ...base, credentials: () => ({ ...KMS_TEST_CREDS, secretAccessKey: 'wrong' }) }), /InvalidSignatureException/);
    await assert.rejects(awsKmsSigner({ ...base, now: () => Date.now() - 3_600_000 }), /Signature expired/);
    await assert.rejects(awsKmsSigner({ ...base, credentials: () => { throw new Error('AWS credentials are not set'); } }), /credentials are not set/);
    kms.keySpec = 'RSA_2048';
    await assert.rejects(awsKmsSigner({ ...base, keyId: 'alias/rsa' }), /not an Ed25519 signing key/);
    kms.keySpec = 'ECC_NIST_EDWARDS25519';
    // a KMS that answers with a signature from another key is caught locally
    kms.corruptSignatures = true;
    await assert.rejects(s.sign(msg), /does not verify/);
    kms.corruptSignatures = false;
    const strict = await fakeKms();
    try { await assert.rejects(awsKmsSigner({ ...base, endpoint: strict.url }), /NotFoundException/); } finally { await strict.close(); }
    // errors never contain the credentials or the message
    await awsKmsSigner({ ...base, credentials: () => ({ ...KMS_TEST_CREDS, secretAccessKey: 'wrong-secret-xyz' }) }).catch((e: Error) => assert.ok(!e.message.includes('wrong-secret-xyz') && !e.message.includes(KMS_TEST_CREDS.accessKeyId)));
  } finally { await kms.close(); }
});

test('server config: signing providers are validated', () => {
  assert.equal(serverConfigSchema.parse({}).signing.provider, 'local');
  assert.throws(() => serverConfigSchema.parse({ signing: { provider: 'command' } }), /signing\.command/);
  assert.throws(() => serverConfigSchema.parse({ signing: { provider: 'aws_kms' } }), /signing\.aws_kms/);
  assert.throws(() => serverConfigSchema.parse({ signing: { provider: 'aws_kms', aws_kms: { region: 'nowhere', key_id: 'k' } } }));
  assert.throws(() => serverConfigSchema.parse({ signing: { provider: 'pkcs11' } }));
  assert.throws(() => serverConfigSchema.parse({ signing: { provider: 'command', command: { path: 'x', password: 'inline' } } }));
  assert.ok(serverConfigSchema.parse({ signing: { provider: 'aws_kms', aws_kms: { region: 'eu-west-1', key_id: 'alias/ct-{tenant_id}' } } }));
});

test('fleet server with AWS KMS signing: bundles, commands, approval verdicts and audit exports verify on the endpoint with the KMS public key; the private key is nowhere in Postgres', async () => {
  const kms = await fakeKms({ autoCreate: true });
  process.env.CT_TEST_AKID = KMS_TEST_CREDS.accessKeyId;
  process.env.CT_TEST_SECRET = KMS_TEST_CREDS.secretAccessKey;
  const fx = await fixture({ signing: { provider: 'aws_kms', aws_kms: { region: 'eu-west-1', key_id: 'alias/ct-{tenant_id}', endpoint: kms.url, access_key_id_env: 'CT_TEST_AKID', secret_access_key_env: 'CT_TEST_SECRET' } } });
  try {
    const a = fx.tenants.a;
    const admin = await fx.user(a, ['owner'], 'u_admin');
    const row = (await fx.db.tx(a, (q) => q('SELECT * FROM signing_keys')))[0]!;
    assert.equal(row.provider, 'aws_kms');
    assert.equal(row.key_ref, `alias/ct-${a}`);
    assert.equal(row.private_sealed, null, 'no private key material stored');
    assert.equal(row.public_key, kms.publicRaw(`alias/ct-${a}`));
    assert.notEqual(row.public_key, kms.publicRaw(`alias/ct-${fx.tenants.b}`), 'a key per tenant');

    const e = await enrolDevice(fx, a, admin.token);
    assert.equal(e.res.status, 201);
    const keys = serverKeys(e.res.body);
    assert.equal(e.res.body.server_keys[0].public_key, row.public_key, 'endpoints pin the KMS public key');

    // bundle: built and verified like any other
    await fx.api('POST', '/v2/policies', { token: admin.token, body: { yaml: YAML, comment: 'c' } });
    const before = kms.calls.filter((c) => c.target === 'Sign').length;
    const b1 = await fx.api('POST', '/v2/bundles/build', { token: admin.token, body: { scope: { type: 'tenant', id: 'all' }, priority: 1, comment: 'v1' } });
    assert.equal(b1.status, 201, JSON.stringify(b1.body));
    assert.equal(kms.calls.filter((c) => c.target === 'Sign').length - before, 1, 'one KMS call per bundle');
    await fx.api('POST', `/v2/bundles/${b1.body.bundle_id}/rollout`, { token: admin.token, body: { stages: [{ percent: 100 }] } });
    const got = await fx.api('GET', '/v2/devices/self/bundles', { device: e.dev! });
    const opened = openEnvelope(got.body.bundles[0], 'policy_bundle', keys);
    assert.ok(opened.ok, 'the endpoint verifies the KMS-made signature');
    assert.equal(policyBundleSchema.parse((opened as { payload: unknown }).payload).bundle_id, b1.body.bundle_id);
    assert.equal(openEnvelope({ ...got.body.bundles[0], payload: Buffer.from('{}').toString('base64') }, 'policy_bundle', keys).ok, false);

    // commands: one signature per device, run concurrently
    const d2 = await fx.device(a), d3 = await fx.device(a);
    const s0 = kms.calls.filter((c) => c.target === 'Sign').length;
    const cmdRes = await fx.api('POST', '/v2/commands', { token: admin.token, body: { type: 'kill', selector: { device_ids: [e.dev!.device_id, d2.device_id, d3.device_id] }, reason: 'rogue agent' } });
    assert.equal(cmdRes.status, 202, JSON.stringify(cmdRes.body));
    assert.equal(kms.calls.filter((c) => c.target === 'Sign').length - s0, 3);
    const mine = await fx.api('GET', '/v2/devices/self/commands', { device: e.dev! });
    assert.ok(openEnvelope(mine.body.commands[0], 'command', keys).ok);

    // audit export trailer
    const exp = await fx.srv.app.handle({ method: 'GET', url: `/v2/audit/export?from=0&to=${fx.clock.now + 1000}`, headers: { authorization: `Bearer ${admin.token}` }, body: Buffer.alloc(0), client_cert_fingerprint: null, client_cert_authorized: false, remote: '127.0.0.1' });
    assert.equal(exp.status, 200);
    const trailer = JSON.parse(exp.body.trim().split(String.fromCharCode(10)).at(-1)!);
    assert.ok(verify(null, Buffer.from(`cortextrace/audit_export/v1${String.fromCharCode(10)}${trailer.sha256}`), ed25519FromRaw(row.public_key), Buffer.from(trailer.signature, 'base64')), 'audit export signature verifies with the KMS key');

    // tenant switch of provider is a rotation: the old key stays published, the new one is used
    const row0 = (await fx.db.tx(a, (q) => q('SELECT count(*)::int AS n FROM signing_keys')))[0]!.n;
    await fx.db.tx(a, (q) => fx.srv.tenancy.rotateSigningKey(q, a));
    assert.equal((await fx.db.tx(a, (q) => q('SELECT count(*)::int AS n FROM signing_keys')))[0]!.n, row0 + 1);
    assert.equal((await fx.db.tx(a, (q) => fx.srv.tenancy.publicKeys(q))).length, row0 + 1);

    // the alias is re-pointed at another key (or the KMS key was replaced): signing refuses instead of signing with an unpublished key
    kms.rekey(`alias/ct-${a}`);
    fx.srv.tenancy['cache'].clear();
    const b2 = await fx.api('POST', '/v2/bundles/build', { token: admin.token, body: { scope: { type: 'tenant', id: 'all' }, priority: 1, comment: 'v2' } });
    assert.equal(b2.status, 500);
    assert.doesNotMatch(JSON.stringify(b2.body), /AKIA|secret/i);
    // KMS unreachable: an error, not an unsigned or locally signed envelope
    await kms.close();
    fx.srv.tenancy['cache'].clear();
    assert.equal((await fx.api('POST', '/v2/bundles/build', { token: admin.token, body: { scope: { type: 'tenant', id: 'all' }, priority: 1, comment: 'v3' } })).status, 500);
  } finally { await fx.close(); await kms.close().catch(() => {}); delete process.env.CT_TEST_AKID; delete process.env.CT_TEST_SECRET; }
});

test('fleet server with the command signer: tenants get a key from the wrapper, bundles verify, a shredded tenant cannot sign', async () => {
  const fx = await fixture({ signing: { provider: 'command', command: { path: process.execPath, args: [STUB, SEED, 'normal'], timeout_s: 20 } } });
  try {
    const a = fx.tenants.a;
    const admin = await fx.user(a, ['owner'], 'u_admin');
    const row = (await fx.db.tx(a, (q) => q('SELECT * FROM signing_keys')))[0]!;
    assert.equal(row.provider, 'command');
    assert.equal(row.private_sealed, null);
    const e = await enrolDevice(fx, a, admin.token);
    const keys = serverKeys(e.res.body);
    await fx.api('POST', '/v2/policies', { token: admin.token, body: { yaml: YAML, comment: 'c' } });
    const b = await fx.api('POST', '/v2/bundles/build', { token: admin.token, body: { scope: { type: 'tenant', id: 'all' }, priority: 1, comment: 'v1' } });
    assert.equal(b.status, 201, JSON.stringify(b.body));
    await fx.api('POST', `/v2/bundles/${b.body.bundle_id}/rollout`, { token: admin.token, body: { stages: [{ percent: 100 }] } });
    const got = await fx.api('GET', '/v2/devices/self/bundles', { device: e.dev! });
    assert.ok(openEnvelope(got.body.bundles[0], 'policy_bundle', keys).ok);
    await fx.srv.tenancy.shred(fx.db, a);
    fx.srv.tenancy['cache'].clear();
    await assert.rejects(fx.db.tx(a, (q) => fx.srv.tenancy.signingKey(q, a)), /destroyed|not_found|tenant keys/i);
  } finally { await fx.close(); }
});
