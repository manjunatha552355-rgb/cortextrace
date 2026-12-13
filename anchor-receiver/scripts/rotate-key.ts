// Rotates the signing key. Endpoints accept the new key only because this record is signed by the old, already-pinned key.
//   node scripts/rotate-key.ts --bucket <bucket> --old-key <kms key arn> --new-key <kms key arn> [--retention-days N]
// Then point the Lambda at the new key (Terraform: signing_key_arn = "<new arn>") and keep the old key until its
// anchors no longer need verifying: old anchors stay signed by it. Run with admin AWS credentials.
import { parseArgs } from 'node:util';
import { KMSClient } from '@aws-sdk/client-kms';
import { S3Client } from '@aws-sdk/client-s3';
import { KmsSigner, S3Store } from '../src/aws.ts';
import { makeRotation } from '../src/core.ts';

const { values } = parseArgs({ options: { bucket: { type: 'string' }, 'old-key': { type: 'string' }, 'new-key': { type: 'string' }, 'retention-days': { type: 'string', default: '2555' } } });
if (!values.bucket || !values['old-key'] || !values['new-key'] || values['old-key'] === values['new-key']) {
  console.error('usage: rotate-key.ts --bucket BUCKET --old-key OLD_KMS_ARN --new-key NEW_KMS_ARN [--retention-days N]');
  process.exit(1);
}
const kms = new KMSClient({});
const oldSigner = new KmsSigner(values['old-key'], kms);
const newPem = await new KmsSigner(values['new-key'], kms).publicKeyPem();
const record = await makeRotation(oldSigner, newPem);
const store = new S3Store({ bucket: values.bucket, retentionDays: Number(values['retention-days']), client: new S3Client({ forcePathStyle: process.env.S3_FORCE_PATH_STYLE === '1' }) });
if (!(await store.putRotation(record))) throw new Error('a rotation record with this timestamp already exists; retry');
console.log(`rotation stored: ${record.rotation.old_key_sha256} -> ${record.rotation.new_key_sha256}
Endpoints keep their pinned fingerprint (${record.rotation.old_key_sha256}); they follow this signed record automatically.
Next: set signing_key_arn = "${values['new-key']}" in Terraform and apply. Do not delete the old key while its anchors must stay verifiable.`);
