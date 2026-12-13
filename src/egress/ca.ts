import { createHash, randomBytes, X509Certificate } from 'node:crypto';
import { existsSync, mkdirSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { rootCertificates } from 'node:tls';
import { join } from 'node:path';
import './reflect-shim.ts';
import * as x509 from '@peculiar/x509';

/**
 * Per-device local CA for opt-in TLS interception (item 8, M2-D9). Only children of `cortextrace run --intercept`
 * trust it (through their environment); nothing is installed system-wide.
 *  - The CA carries critical X.509 Name Constraints: permitted DNS subtrees are exactly the redaction host allowlist and
 *    every IP address is excluded, so even a stolen CA key cannot mint a certificate a TLS client accepts for any other host.
 *  - Leaves are issued on demand for allowlisted hosts only, kept in memory, valid 7 days.
 *  - The CA private key never leaves the main process (M2b-4). It is sealed with Electron safeStorage on desktop; headless,
 *    or on Linux when safeStorage only has the `basic_text` backend, it is kept in an ACL'd 0600 file (owner rule).
 */
const webcrypto = globalThis.crypto;
x509.cryptoProvider.set(webcrypto);

/** Encrypts secrets at rest (Electron safeStorage on desktop). null = ACL'd 0600 file. */
export interface Sealer { backend: string; seal(b: Buffer): Buffer; unseal(b: Buffer): Buffer }

const EC = { name: 'ECDSA', namedCurve: 'P-256' } as const;
const SIG = { name: 'ECDSA', hash: 'SHA-256' } as const;

// ---- minimal DER for the NameConstraints extension (RFC 5280 4.2.1.10) ----
function der(tag: number, body: Buffer): Buffer {
  const n = body.length;
  const len = n < 0x80 ? Buffer.from([n]) : n < 0x100 ? Buffer.from([0x81, n]) : Buffer.from([0x82, n >> 8, n & 0xff]);
  return Buffer.concat([Buffer.from([tag]), len, body]);
}
/** permitted: dNSName subtrees for each host; excluded: all IPv4 and IPv6 addresses. */
export function nameConstraintsDer(hosts: string[]): Buffer {
  const subtree = (gn: Buffer) => der(0x30, gn);
  const permitted = der(0xa0, Buffer.concat(hosts.map((h) => subtree(der(0x82, Buffer.from(h, 'ascii'))))));
  const excluded = der(0xa1, Buffer.concat([subtree(der(0x87, Buffer.alloc(8))), subtree(der(0x87, Buffer.alloc(32)))]));
  return der(0x30, Buffer.concat([permitted, excluded]));
}

const HOST = /^(?=.{1,253}$)(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$/;
export const validInterceptHost = (h: string) => HOST.test(h);

export interface CaInfo { sha256: string; hosts: string[]; created_at: number; key_storage: 'safe_storage' | 'file'; warning: string | null; cert_file: string; bundle_file: string }
interface Meta { sha256: string; hosts: string[]; created_at: number; key_storage: 'safe_storage' | 'file' }

export class LocalCa {
  readonly dir: string;
  private sealer: Sealer | null;
  private warning: string | null;
  private writeSecret: (file: string, content: string) => void;
  private ca: { cert: x509.X509Certificate; key: CryptoKey; meta: Meta } | null = null;
  private leaves = new Map<string, Promise<{ key: string; cert: string; expires: number }>>();

  constructor(dataDir: string, opts: { sealer: Sealer | null; warning?: string | null; writeSecret: (file: string, content: string) => void }) {
    this.dir = join(dataDir, 'ca');
    this.sealer = opts.sealer;
    this.warning = opts.warning ?? null;
    this.writeSecret = opts.writeSecret;
  }

  get certFile() { return join(this.dir, 'ca.pem'); }
  /** system roots + our CA: SSL_CERT_FILE / REQUESTS_CA_BUNDLE / CURL_CA_BUNDLE replace the trust store, so they get both */
  get bundleFile() { return join(this.dir, 'ca-bundle.pem'); }
  private get metaFile() { return join(this.dir, 'meta.json'); }
  private get keyFile() { return join(this.dir, this.sealer ? 'ca-key.sealed' : 'ca-key.pem'); }

  info(): CaInfo | null {
    if (!existsSync(this.metaFile)) return null;
    const m = JSON.parse(readFileSync(this.metaFile, 'utf8')) as Meta;
    return { ...m, warning: m.key_storage === 'file' ? this.warning : null, cert_file: this.certFile, bundle_file: this.bundleFile };
  }

  /** Loads the CA, or creates it when missing or when the allowlisted hosts changed (Name Constraints are fixed at creation). */
  async ensure(hosts: string[]): Promise<CaInfo> {
    const want = [...new Set(hosts.map((h) => h.toLowerCase()))].filter(validInterceptHost).sort();
    if (!want.length) throw new Error('no valid redaction hosts: the CA would have no permitted names');
    const cur = this.ca ?? (await this.load());
    if (cur && JSON.stringify(cur.meta.hosts) === JSON.stringify(want) && cur.cert.notAfter.getTime() > Date.now() + 86400_000) { this.ca = cur; return this.info()!; }
    await this.create(want);
    return this.info()!;
  }

  private async load() {
    if (!existsSync(this.metaFile) || !existsSync(this.keyFile) || !existsSync(this.certFile)) return null;
    try {
      const meta = JSON.parse(readFileSync(this.metaFile, 'utf8')) as Meta;
      const raw = readFileSync(this.keyFile);
      const pkcs8 = this.sealer ? this.sealer.unseal(raw) : Buffer.from(raw.toString('utf8').replace(/-----[A-Z ]+-----|\s/g, ''), 'base64');
      const key = await webcrypto.subtle.importKey('pkcs8', new Uint8Array(pkcs8), EC, false, ['sign']);
      pkcs8.fill(0);
      return { cert: new x509.X509Certificate(readFileSync(this.certFile, 'utf8')), key, meta };
    } catch { return null; } // unreadable or sealed by another backend: a new CA is made
  }

  private async create(hosts: string[]) {
    this.remove();
    mkdirSync(this.dir, { recursive: true });
    const keys = await webcrypto.subtle.generateKey(EC, true, ['sign', 'verify']) as CryptoKeyPair;
    const now = new Date(Date.now() - 60_000);
    const cert = await x509.X509CertificateGenerator.createSelfSigned({
      serialNumber: randomBytes(16).toString('hex').replace(/^[89a-f]/, '1'), name: `CN=Cortextrace local interception CA ${randomBytes(4).toString('hex')}, O=Cortextrace (this device only)`,
      notBefore: now, notAfter: new Date(now.getTime() + 365 * 86400_000), keys, signingAlgorithm: SIG,
      extensions: [
        new x509.BasicConstraintsExtension(true, 0, true),
        new x509.KeyUsagesExtension(x509.KeyUsageFlags.keyCertSign | x509.KeyUsageFlags.cRLSign, true),
        new x509.Extension('2.5.29.30', true, new Uint8Array(nameConstraintsDer(hosts))),
        await x509.SubjectKeyIdentifierExtension.create(keys.publicKey),
      ],
    });
    const pkcs8 = Buffer.from(await webcrypto.subtle.exportKey('pkcs8', keys.privateKey));
    if (this.sealer) writeFileSync(this.keyFile, this.sealer.seal(pkcs8), { mode: 0o600 });
    else this.writeSecret(this.keyFile, `-----BEGIN PRIVATE KEY-----\n${pkcs8.toString('base64')}\n-----END PRIVATE KEY-----\n`);
    pkcs8.fill(0);
    const pem = cert.toString('pem');
    writeFileSync(this.certFile, pem);
    writeFileSync(this.bundleFile, `${rootCertificates.join('\n')}\n${pem}\n`);
    const meta: Meta = { sha256: createHash('sha256').update(Buffer.from(cert.rawData)).digest('hex'), hosts, created_at: Date.now(), key_storage: this.sealer ? 'safe_storage' : 'file' };
    writeFileSync(this.metaFile, JSON.stringify(meta, null, 2));
    // the private key is re-imported non-extractable for signing
    this.ca = { cert, key: (await this.load())!.key, meta };
    this.leaves.clear();
  }

  /** Leaf certificate for one allowlisted host (cached in memory). Refuses every other host. */
  leaf(host: string): Promise<{ key: string; cert: string; expires: number }> {
    const h = host.toLowerCase();
    if (!this.ca) return Promise.reject(new Error('local CA not initialised'));
    if (!this.ca.meta.hosts.includes(h)) return Promise.reject(new Error(`${h} is not on the redaction host allowlist; no certificate is issued`));
    const hit = this.leaves.get(h);
    if (hit) return hit.then((l) => (l.expires > Date.now() + 3600_000 ? l : (this.leaves.delete(h), this.leaf(h))));
    const p = this.sign(h);
    this.leaves.set(h, p);
    p.catch(() => this.leaves.delete(h));
    return p;
  }

  /** Signs a leaf for `host` without the allowlist check. Exported for the Name Constraints test only. */
  async sign(host: string) {
    const ca = this.ca!;
    const keys = await webcrypto.subtle.generateKey(EC, true, ['sign', 'verify']) as CryptoKeyPair;
    const now = new Date(Date.now() - 60_000);
    const expires = now.getTime() + 7 * 86400_000;
    const cert = await x509.X509CertificateGenerator.create({
      serialNumber: randomBytes(16).toString('hex').replace(/^[89a-f]/, '1'), subject: `CN=${host}`, issuer: ca.cert.subject,
      notBefore: now, notAfter: new Date(expires), publicKey: keys.publicKey, signingKey: ca.key, signingAlgorithm: SIG,
      extensions: [
        new x509.BasicConstraintsExtension(false, undefined, true),
        new x509.KeyUsagesExtension(x509.KeyUsageFlags.digitalSignature, true),
        new x509.ExtendedKeyUsageExtension([x509.ExtendedKeyUsage.serverAuth]),
        new x509.SubjectAlternativeNameExtension([{ type: 'dns', value: host }]),
        await x509.AuthorityKeyIdentifierExtension.create(ca.cert, false),
      ],
    });
    const pkcs8 = Buffer.from(await webcrypto.subtle.exportKey('pkcs8', keys.privateKey)).toString('base64');
    return { key: `-----BEGIN PRIVATE KEY-----\n${pkcs8}\n-----END PRIVATE KEY-----\n`, cert: `${cert.toString('pem')}\n${ca.cert.toString('pem')}\n`, expires };
  }

  /** Child environment for `cortextrace run --intercept`: trust is per process, never system-wide. */
  childEnv(): Record<string, string> {
    return { NODE_EXTRA_CA_CERTS: this.certFile, SSL_CERT_FILE: this.bundleFile, REQUESTS_CA_BUNDLE: this.bundleFile, CURL_CA_BUNDLE: this.bundleFile };
  }

  /** Uninstall / reset: deletes the CA key, certificate and bundle. */
  remove() {
    this.ca = null;
    this.leaves.clear();
    rmSync(this.dir, { recursive: true, force: true });
  }

  fingerprint() { return this.ca ? new X509Certificate(Buffer.from(this.ca.cert.rawData)).fingerprint256 : null; }
}
