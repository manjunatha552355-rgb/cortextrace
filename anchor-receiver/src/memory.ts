import { generateKeyPairSync, sign as signRaw, type KeyObject } from 'node:crypto';
import type { AnchorStore, Head, Signer, SignedAnchor, RotationRecord } from './core.ts';

/** In-memory store for tests and local development. Write-once semantics match the S3 Object Lock store. */
export class MemoryStore implements AnchorStore {
  devices = new Map<string, string>();
  heads = new Map<string, { head: Head; version: string }>();
  anchors = new Map<string, Map<number, SignedAnchor>>();
  private v = 0;

  async deviceTokenHash(id: string) { return this.devices.get(id) ?? null; }
  async getHead(id: string) { return this.heads.get(id) ?? null; }
  async putHead(id: string, head: Head, expected: string | null) {
    if ((this.heads.get(id)?.version ?? null) !== expected) return false;
    this.heads.set(id, { head, version: String(++this.v) });
    return true;
  }
  async putAnchor(a: SignedAnchor) {
    const m = this.anchors.get(a.anchor.device_id) ?? new Map();
    this.anchors.set(a.anchor.device_id, m);
    if (m.has(a.anchor.seq)) return false;
    m.set(a.anchor.seq, structuredClone(a));
    return true;
  }
  rotations: RotationRecord[] = [];
  async putRotation(r: RotationRecord) {
    if (this.rotations.some((x) => x.rotation.issued_at === r.rotation.issued_at)) return false;
    this.rotations.push(structuredClone(r));
    return true;
  }
  async listRotations() { return [...this.rotations].sort((a, b) => a.rotation.issued_at - b.rotation.issued_at); }
  async listAnchors(id: string, after: number, limit: number) {
    return [...(this.anchors.get(id)?.values() ?? [])].filter((a) => a.anchor.seq > after).sort((x, y) => x.anchor.seq - y.anchor.seq).slice(0, limit);
  }
}

/** ECDSA P-256 signer with a local key: same signature format as KMS ECDSA_SHA_256 (DER). Never use in production. */
export class LocalSigner implements Signer {
  readonly keyId: string;
  private priv: KeyObject;
  private pub: KeyObject;
  constructor(keyId = 'local-test-key') {
    this.keyId = keyId;
    const k = generateKeyPairSync('ec', { namedCurve: 'P-256' });
    this.priv = k.privateKey;
    this.pub = k.publicKey;
  }
  async sign(message: Buffer) { return signRaw('sha256', message, { key: this.priv, dsaEncoding: 'der' }); }
  async publicKeyPem() { return this.pub.export({ type: 'spki', format: 'pem' }).toString(); }
}
