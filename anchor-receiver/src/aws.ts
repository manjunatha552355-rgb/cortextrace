import { S3Client, GetObjectCommand, PutObjectCommand, ListObjectsV2Command } from '@aws-sdk/client-s3';
import { KMSClient, SignCommand, GetPublicKeyCommand } from '@aws-sdk/client-kms';
import { createPublicKey } from 'node:crypto';
import type { AnchorStore, Head, Signer, SignedAnchor, RotationRecord } from './core.ts';

/**
 * S3 layout (one bucket, Object Lock enabled, versioning on):
 *   devices/<device_id>.json          {token_sha256, disabled?}  written by scripts/provision.ts, read-only to the Lambda
 *   anchors/<device_id>/<seq:020>.json  SignedAnchor, write-once, Object Lock COMPLIANCE retention set per object
 *   heads/<device_id>.json            {seq, head_hash}, replaced with compare-and-swap (If-Match / If-None-Match)
 *   keys/rotations/<issued_at:020>.json RotationRecord signed by the old key, write-once, Object Lock COMPLIANCE
 * Anchors get their own per-object retention, so device records stay revocable and heads stay updatable.
 */
const pad = (n: number) => String(n).padStart(20, '0');
const isStatus = (e: unknown, ...codes: number[]) => codes.includes((e as any)?.$metadata?.httpStatusCode);
const notFound = (e: unknown) => (e as any)?.name === 'NoSuchKey' || isStatus(e, 404);

export interface S3StoreOptions { bucket: string; retentionDays: number; client?: S3Client }

export class S3Store implements AnchorStore {
  private s3: S3Client;
  private bucket: string;
  private retentionDays: number;
  constructor(o: S3StoreOptions) {
    this.s3 = o.client ?? new S3Client({ forcePathStyle: process.env.S3_FORCE_PATH_STYLE === '1' });
    this.bucket = o.bucket;
    this.retentionDays = o.retentionDays;
  }

  private async getJson(key: string): Promise<{ body: any; etag: string } | null> {
    try {
      const r = await this.s3.send(new GetObjectCommand({ Bucket: this.bucket, Key: key }));
      return { body: JSON.parse(await r.Body!.transformToString()), etag: r.ETag! };
    } catch (e) {
      if (notFound(e)) return null;
      throw e;
    }
  }

  async deviceTokenHash(id: string) {
    const d = await this.getJson(`devices/${id}.json`);
    return d && !d.body.disabled && typeof d.body.token_sha256 === 'string' ? d.body.token_sha256 : null;
  }

  async getHead(id: string) {
    const h = await this.getJson(`heads/${id}.json`);
    return h ? { head: h.body as Head, version: h.etag } : null;
  }

  async putHead(id: string, head: Head, expected: string | null) {
    try {
      await this.s3.send(new PutObjectCommand({
        Bucket: this.bucket, Key: `heads/${id}.json`, Body: JSON.stringify(head), ContentType: 'application/json', ChecksumAlgorithm: 'SHA256',
        ...(expected ? { IfMatch: expected } : { IfNoneMatch: '*' }),
      }));
      return true;
    } catch (e) {
      if (isStatus(e, 409, 412)) return false;
      throw e;
    }
  }

  async putAnchor(a: SignedAnchor) {
    try {
      await this.s3.send(new PutObjectCommand({
        Bucket: this.bucket, Key: `anchors/${a.anchor.device_id}/${pad(a.anchor.seq)}.json`, Body: JSON.stringify(a), ContentType: 'application/json',
        IfNoneMatch: '*', ChecksumAlgorithm: 'SHA256', // a checksum is mandatory for uploads with Object Lock retention
        ObjectLockMode: 'COMPLIANCE', ObjectLockRetainUntilDate: new Date(Date.now() + this.retentionDays * 86400_000),
      }));
      return true;
    } catch (e) {
      if (isStatus(e, 409, 412)) return false;
      throw e;
    }
  }

  async putRotation(r: RotationRecord) {
    try {
      await this.s3.send(new PutObjectCommand({
        Bucket: this.bucket, Key: `keys/rotations/${pad(r.rotation.issued_at)}.json`, Body: JSON.stringify(r), ContentType: 'application/json',
        IfNoneMatch: '*', ChecksumAlgorithm: 'SHA256',
        ObjectLockMode: 'COMPLIANCE', ObjectLockRetainUntilDate: new Date(Date.now() + this.retentionDays * 86400_000),
      }));
      return true;
    } catch (e) {
      if (isStatus(e, 409, 412)) return false;
      throw e;
    }
  }

  async listRotations() {
    const r = await this.s3.send(new ListObjectsV2Command({ Bucket: this.bucket, Prefix: 'keys/rotations/', MaxKeys: 1000 }));
    const out: RotationRecord[] = [];
    for (const o of r.Contents ?? []) {
      const x = await this.getJson(o.Key!);
      if (x) out.push(x.body as RotationRecord);
    }
    return out.sort((a, b) => a.rotation.issued_at - b.rotation.issued_at);
  }

  async listAnchors(id: string, after: number, limit: number) {
    const prefix = `anchors/${id}/`;
    const r = await this.s3.send(new ListObjectsV2Command({ Bucket: this.bucket, Prefix: prefix, StartAfter: `${prefix}${pad(after)}.json`, MaxKeys: limit }));
    // ponytail: one GET per anchor; batch into per-day manifests if verification of very long histories gets slow
    const out: SignedAnchor[] = [];
    for (const o of r.Contents ?? []) {
      const a = await this.getJson(o.Key!);
      if (a) out.push(a.body as SignedAnchor);
    }
    return out;
  }
}

/** Signs with an asymmetric KMS key (ECC_NIST_P256, SIGN_VERIFY). The private key never leaves KMS. */
export class KmsSigner implements Signer {
  readonly keyId: string;
  private kms: KMSClient;
  private pem: string | null = null;
  constructor(keyId: string, client?: KMSClient) {
    this.keyId = keyId;
    this.kms = client ?? new KMSClient({});
  }
  async sign(message: Buffer) {
    const r = await this.kms.send(new SignCommand({ KeyId: this.keyId, Message: message, MessageType: 'RAW', SigningAlgorithm: 'ECDSA_SHA_256' }));
    return Buffer.from(r.Signature!);
  }
  async publicKeyPem() {
    if (!this.pem) {
      const r = await this.kms.send(new GetPublicKeyCommand({ KeyId: this.keyId }));
      this.pem = createPublicKey({ key: Buffer.from(r.PublicKey!), format: 'der', type: 'spki' }).export({ type: 'spki', format: 'pem' }).toString();
    }
    return this.pem;
  }
}

export function fromEnv() {
  const bucket = process.env.ANCHOR_BUCKET;
  const keyId = process.env.KMS_KEY_ID;
  if (!bucket || !keyId) throw new Error('ANCHOR_BUCKET and KMS_KEY_ID must be set');
  const retentionDays = Number(process.env.RETENTION_DAYS ?? 2555);
  if (!Number.isInteger(retentionDays) || retentionDays < 1) throw new Error('RETENTION_DAYS must be a positive integer');
  return { store: new S3Store({ bucket, retentionDays }), signer: new KmsSigner(keyId) };
}
