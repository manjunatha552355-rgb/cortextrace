// Device keys for governance (items 77, 81): an Ed25519 key that signs consent records and audit retention cuts, and an
// AES-256 key that wraps backup data keys. Protected like other secrets: Electron safeStorage on the desktop (OS keystore:
// DPAPI, Keychain, libsecret), otherwise a user-only file (explicit DACL on Windows, 0600 on POSIX) for headless engines.
import { createHash, createPrivateKey, createPublicKey, generateKeyPairSync, randomBytes, sign, verify, type KeyObject } from 'node:crypto';
import { existsSync, readFileSync, writeFileSync } from 'node:fs';
import { join } from 'node:path';
import { writeSecretFile } from '../core/engine.ts';

/** safeStorage-shaped protector; main.ts passes Electron's when an OS keystore backend is available. */
export interface KeyProtector { name: string; encrypt(plain: Buffer): Buffer; decrypt(cipher: Buffer): Buffer }

interface KeyFile { v: 1; protection: string; data: string }

export class KeyVault {
  readonly dir: string;
  readonly protection: string;
  private protector: KeyProtector | null;
  private signing: { priv: KeyObject; pub: KeyObject } | null = null;
  private aes: Buffer | null = null;

  constructor(dir: string, protector: KeyProtector | null = null) {
    this.dir = dir;
    this.protector = protector;
    this.protection = protector ? protector.name : 'user_only_file';
  }

  private load(name: string, make: () => Buffer): Buffer {
    const file = join(this.dir, name);
    if (existsSync(file)) {
      const k = JSON.parse(readFileSync(file, 'utf8')) as KeyFile;
      const raw = Buffer.from(k.data, 'base64');
      if (k.protection === 'user_only_file') return raw;
      if (!this.protector) throw new Error(`${name} is protected by ${k.protection}, which is not available in this process`);
      return this.protector.decrypt(raw);
    }
    const plain = make();
    const data = this.protector ? this.protector.encrypt(plain) : plain;
    writeSecretFile(file, JSON.stringify({ v: 1, protection: this.protection, data: data.toString('base64') } satisfies KeyFile));
    return plain;
  }

  private keys() {
    if (!this.signing) {
      const der = this.load('governance-signing.key', () => generateKeyPairSync('ed25519').privateKey.export({ format: 'der', type: 'pkcs8' }) as Buffer);
      const priv = createPrivateKey({ key: der, format: 'der', type: 'pkcs8' });
      this.signing = { priv, pub: createPublicKey(priv) };
    }
    return this.signing;
  }

  /** base64 Ed25519 signature (88 characters) */
  sign(message: string | Buffer): string { return sign(null, Buffer.from(message), this.keys().priv).toString('base64'); }
  publicKeyPem(): string { return this.keys().pub.export({ format: 'pem', type: 'spki' }) as string; }
  /** SHA-256 of the DER SubjectPublicKeyInfo, as the anchor receiver key pins */
  fingerprint(): string { return createHash('sha256').update(this.keys().pub.export({ format: 'der', type: 'spki' })).digest('hex'); }
  /** The public keys that have signed audit cuts: the current one and the ones before a rotation (cuts keep the key that signed them). */
  publicKeyPems(): string[] { return [...this.previousPublicKeyPems(), this.publicKeyPem()]; }
  previousPublicKeyPems(): string[] {
    const f = join(this.dir, 'governance-keys-previous.json');
    try { return existsSync(f) ? (JSON.parse(readFileSync(f, 'utf8')) as string[]) : []; } catch { return []; }
  }

  /**
   * Replaces the signing key (WSC-33). The new key is signed by the old one (`rotate-governance-key:<fingerprint of the new key>`)
   * so the fleet server, which pinned the old key, can accept it; the proof is kept until the server has it. The old public key is
   * kept so audit cuts it signed still verify. Order: previous key and proof first, the key file last, so an interrupted rotation
   * leaves the old key in force and no proof for a key that is not in use.
   */
  rotate(): { new_public_key_pem: string; signature_by_old_key: string } {
    const old = this.keys();
    const next = generateKeyPairSync('ed25519');
    const newPem = next.publicKey.export({ format: 'pem', type: 'spki' }) as string;
    const fp = createHash('sha256').update(next.publicKey.export({ format: 'der', type: 'spki' })).digest('hex');
    const proof = { new_public_key_pem: newPem, signature_by_old_key: sign(null, Buffer.from(`rotate-governance-key:${fp}`), old.priv).toString('base64') };
    writeFileSync(join(this.dir, 'governance-keys-previous.json'), JSON.stringify([...this.previousPublicKeyPems(), this.publicKeyPem()]), { mode: 0o600 });
    writeFileSync(join(this.dir, 'governance-rotation.json'), JSON.stringify(proof), { mode: 0o600 });
    const der = next.privateKey.export({ format: 'der', type: 'pkcs8' }) as Buffer;
    const data = this.protector ? this.protector.encrypt(der) : der;
    writeSecretFile(join(this.dir, 'governance-signing.key'), JSON.stringify({ v: 1, protection: this.protection, data: data.toString('base64') } satisfies KeyFile));
    this.signing = { priv: next.privateKey, pub: next.publicKey };
    return proof;
  }
  /** The rotation proof for the key now in use, until the server has accepted it. */
  pendingRotation(): { new_public_key_pem: string; signature_by_old_key: string } | null {
    const f = join(this.dir, 'governance-rotation.json');
    try {
      if (!existsSync(f)) return null;
      const p = JSON.parse(readFileSync(f, 'utf8')) as { new_public_key_pem: string; signature_by_old_key: string };
      return p.new_public_key_pem.trim() === this.publicKeyPem().trim() ? p : null;
    } catch { return null; }
  }
  clearRotation() { try { writeFileSync(join(this.dir, 'governance-rotation.json'), '{}'); } catch { /* best effort: the proof is public data */ } }
  backupKey(): Buffer { return (this.aes ??= this.load('backup.key', () => randomBytes(32))); }
}

export function verifySignature(message: string | Buffer, signatureB64: string, publicKeyPem: string): boolean {
  try { return verify(null, Buffer.from(message), createPublicKey(publicKeyPem), Buffer.from(signatureB64, 'base64')); } catch { return false; }
}
