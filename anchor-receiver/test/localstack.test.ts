// Runs the receiver against LocalStack's S3 (Object Lock) and KMS (ECC_NIST_P256). Skipped when LocalStack is not running:
//   docker run --rm -p 4566:4566 localstack/localstack   then   npm test
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { verify, createPublicKey, randomBytes } from 'node:crypto';
import { S3Client, CreateBucketCommand, PutObjectCommand, GetObjectRetentionCommand } from '@aws-sdk/client-s3';
import { KMSClient, CreateKeyCommand } from '@aws-sdk/client-kms';
import { handle, canonical, sha256, keyFingerprint, type SignedAnchor } from '../src/core.ts';
import { S3Store, KmsSigner } from '../src/aws.ts';

const endpoint = process.env.LOCALSTACK_URL ?? 'http://localhost:4566';
const up = await fetch(`${endpoint}/_localstack/health`, { signal: AbortSignal.timeout(1500) }).then((r) => r.ok, () => false);
const common = { endpoint, region: 'ap-south-1', credentials: { accessKeyId: 'test', secretAccessKey: 'test' } };

test('LocalStack: signed anchors land in S3 with COMPLIANCE retention; replays are rejected', { skip: up ? false : `LocalStack not reachable at ${endpoint}` }, async () => {
  const s3 = new S3Client({ ...common, forcePathStyle: true });
  const kms = new KMSClient(common);
  const bucket = `ct-anchors-test-${Date.now()}`;
  await s3.send(new CreateBucketCommand({ Bucket: bucket, ObjectLockEnabledForBucket: true, CreateBucketConfiguration: { LocationConstraint: 'ap-south-1' } }));
  const key = await kms.send(new CreateKeyCommand({ KeySpec: 'ECC_NIST_P256', KeyUsage: 'SIGN_VERIFY' }));
  const store = new S3Store({ bucket, retentionDays: 1, client: s3 });
  const signer = new KmsSigner(key.KeyMetadata!.KeyId!, kms);
  const token = randomBytes(32).toString('hex');
  await s3.send(new PutObjectCommand({ Bucket: bucket, Key: 'devices/ls-dev.json', Body: JSON.stringify({ token_sha256: sha256(token) }), ChecksumAlgorithm: 'SHA256' }));

  const post = (seq: number, hash: string) => handle({
    method: 'POST', path: '/v1/anchors', query: new URLSearchParams(), headers: { authorization: `Bearer ${token}` },
    body: JSON.stringify({ device_id: 'ls-dev', seq, head_hash: hash, ts: Date.now() }),
  }, { store, signer });

  const r1 = await post(1, 'a'.repeat(64));
  assert.equal(r1.status, 201, JSON.stringify(r1.body));
  assert.equal((await post(2, 'b'.repeat(64))).status, 201);
  assert.equal((await post(1, 'a'.repeat(64))).status, 409, 'replay of an older anchor');

  const a = r1.body as SignedAnchor;
  const pem = await signer.publicKeyPem();
  assert.equal(a.key_sha256, keyFingerprint(pem));
  assert.ok(verify('sha256', Buffer.from(canonical(a.anchor)), { key: createPublicKey(pem), dsaEncoding: 'der' }, Buffer.from(a.signature, 'base64')));

  const ret = await s3.send(new GetObjectRetentionCommand({ Bucket: bucket, Key: `anchors/ls-dev/${'1'.padStart(20, '0')}.json` }));
  assert.equal(ret.Retention?.Mode, 'COMPLIANCE');
  assert.ok(ret.Retention!.RetainUntilDate!.getTime() > Date.now());

  const listed = await store.listAnchors('ls-dev', 0, 10);
  assert.deepEqual(listed.map((x) => x.anchor.seq), [1, 2]);
});
