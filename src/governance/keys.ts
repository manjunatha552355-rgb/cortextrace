// Device keys for governance (items 77, 81): an Ed25519 key that signs consent records and audit retention cuts, and an
// AES-256 key that wraps backup data keys. Protected like other secrets: Electron safeStorage on the desktop (OS keystore:
// DPAPI, Keychain, libsecret), otherwise a user-only file (explicit DACL on Windows, 0600 on POSIX) for headless engines.
import { createHash, createPrivateKey, createPublicKey, generateKeyPairSync, randomBytes, sign, verify, type KeyObject } from 'node:crypto';
import { existsSync, readFileSync } from 'node:fs';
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
  backupKey(): Buffer { return (this.aes ??= this.load('backup.key', () => randomBytes(32))); }
}

export function verifySignature(message: string | Buffer, signatureB64: string, publicKeyPem: string): boolean {
  try { return verify(null, Buffer.from(message), createPublicKey(publicKeyPem), Buffer.from(signatureB64, 'base64')); } catch { return false; }
}
