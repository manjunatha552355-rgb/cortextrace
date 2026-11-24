// Enrols or revokes a device. Run with admin AWS credentials (not the Lambda role, which can only read device records).
//   node scripts/provision.ts --bucket <bucket> --key <kms key arn> --device <device_id> [--url <api_url>] [--out token.json]
//   node scripts/provision.ts --bucket <bucket> --device <device_id> --revoke
// <device_id> is the endpoint's own random id: run `cortextrace device-id` on the device.
// The token is printed or written once; only its SHA-256 is stored. Tokens are 256-bit random, so a fast hash is enough.
// The signing-key fingerprint is read from KMS here, on the admin's side, and is what the endpoint pins: the endpoint
// never fetches a key and trusts it.
import { randomBytes, createHash } from 'node:crypto';
import { writeFileSync } from 'node:fs';
import { parseArgs } from 'node:util';
import { S3Client, PutObjectCommand } from '@aws-sdk/client-s3';
import { KmsSigner } from '../src/aws.ts';
import { keyFingerprint } from '../src/core.ts';

const { values } = parseArgs({ options: { bucket: { type: 'string' }, key: { type: 'string' }, device: { type: 'string' }, url: { type: 'string' }, out: { type: 'string' }, revoke: { type: 'boolean', default: false } } });
if (!values.bucket || !values.device || !/^[A-Za-z0-9._-]{1,128}$/.test(values.device) || (!values.revoke && !values.key)) {
  console.error('usage: provision.ts --bucket BUCKET --key KMS_KEY_ARN --device DEVICE_ID [--url API_URL] [--out FILE] | --bucket BUCKET --device DEVICE_ID --revoke');
  process.exit(1);
}
const s3 = new S3Client({ forcePathStyle: process.env.S3_FORCE_PATH_STYLE === '1' });
if (values.revoke) {
  await s3.send(new PutObjectCommand({ Bucket: values.bucket, Key: `devices/${values.device}.json`, Body: JSON.stringify({ disabled: true, revoked_at: new Date().toISOString() }), ContentType: 'application/json', ChecksumAlgorithm: 'SHA256' }));
  console.log(`device ${values.device} revoked`);
} else {
  const fingerprint = keyFingerprint(await new KmsSigner(values.key!).publicKeyPem());
  const token = randomBytes(32).toString('hex');
  await s3.send(new PutObjectCommand({
    Bucket: values.bucket, Key: `devices/${values.device}.json`, ContentType: 'application/json', ChecksumAlgorithm: 'SHA256',
    Body: JSON.stringify({ token_sha256: createHash('sha256').update(token).digest('hex'), created_at: new Date().toISOString() }),
  }));
  const file = JSON.stringify({ device_id: values.device, token });
  if (values.out) {
    writeFileSync(values.out, file, { mode: 0o600 });
    console.log(`token written to ${values.out} (mode 600)`);
  } else {
    console.log(`token file contents (save with chmod 600):\n${file}`);
  }
  const tokenPath = values.out ?? '<path to the token file>';
  console.log(`\nCortextrace config (Settings > Security, or config.json): set the token file and fingerprint first, then the URL.
"audit": {
  "remote_anchor_token_file": ${JSON.stringify(tokenPath)},
  "remote_anchor_key_sha256": "${fingerprint}",
  "remote_anchor_url": ${JSON.stringify(values.url ?? '<api_url from terraform output>')}
}`);
}
