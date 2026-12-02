// X.509 for fleet enrolment (item 17): the endpoint makes a key pair and a CSR; the server's internal CA issues
// 30-day device certificates and its own TLS certificate. ECDSA P-256 throughout (what TPMs and the Secure Enclave
// offer). @peculiar/x509 does the ASN.1 (WSC-3): no hand-written DER parser of untrusted CSRs.
import { webcrypto, createHash, X509Certificate, randomBytes } from 'node:crypto';
import 'reflect-metadata'; // tsyringe (used by @peculiar/x509) needs the Reflect metadata polyfill
import * as x509 from '@peculiar/x509';

x509.cryptoProvider.set(webcrypto as unknown as Crypto);
const ALG = { name: 'ECDSA', namedCurve: 'P-256', hash: 'SHA-256' } as const;
const SIGN = { name: 'ECDSA', hash: 'SHA-256' } as const;
const DAY = 86_400_000;
const NL = String.fromCharCode(10);
/** certificate validity checks allow 5 minutes of clock skew (item 17 edge case) */
export const CLOCK_SKEW_MS = 5 * 60_000;

export type KeyPair = CryptoKeyPair;

export async function generateKeyPair(): Promise<KeyPair> {
  // ponytail: software key, exported to a user-only file by the caller; OS keystore (TPM / Secure Enclave, non-exportable) is a manual check
  return webcrypto.subtle.generateKey(ALG, true, ['sign', 'verify']) as Promise<KeyPair>;
}

export async function exportPrivatePem(k: CryptoKey): Promise<string> {
  const der = Buffer.from(await webcrypto.subtle.exportKey('pkcs8', k));
  return `-----BEGIN PRIVATE KEY-----\n${der.toString('base64').replace(/.{64}/g, '$&\n').replace(/\n?$/, '\n')}-----END PRIVATE KEY-----\n`;
}

export async function importKeyPair(privatePem: string): Promise<KeyPair> {
  const der = Buffer.from(privatePem.replace(/-----[^-]+-----|\s+/g, ''), 'base64');
  const privateKey = await webcrypto.subtle.importKey('pkcs8', der, ALG, true, ['sign']);
  const jwk = await webcrypto.subtle.exportKey('jwk', privateKey);
  delete jwk.d;
  jwk.key_ops = ['verify'];
  const publicKey = await webcrypto.subtle.importKey('jwk', jwk, ALG, true, ['verify']);
  return { privateKey, publicKey } as KeyPair;
}

export async function createCsr(keys: KeyPair, commonName: string): Promise<string> {
  const csr = await x509.Pkcs10CertificateRequestGenerator.create({ name: `CN=${commonName.replace(/[,=+<>#;"\\]/g, '_')}`, keys, signingAlgorithm: SIGN });
  return csr.toString('pem').trimEnd() + NL;
}

/** SHA-256 over the DER: the identity the server stores and checks on every connection. */
export const certFingerprint = (pemOrDer: string | Buffer) =>
  createHash('sha256').update(typeof pemOrDer === 'string' ? new X509Certificate(pemOrDer).raw : pemOrDer).digest('hex');

const serial = () => { const b = randomBytes(16); b[0]! &= 0x7f; return b.toString('hex'); };

export interface Ca { cert: x509.X509Certificate; keys: KeyPair; pem: string }

export async function createRootCa(name: string, years = 10): Promise<Ca> {
  const keys = await generateKeyPair();
  const now = Date.now();
  const cert = await x509.X509CertificateGenerator.createSelfSigned({
    serialNumber: serial(), name: `CN=${name} Root CA`, notBefore: new Date(now - CLOCK_SKEW_MS), notAfter: new Date(now + years * 365 * DAY), keys, signingAlgorithm: SIGN,
    extensions: [
      new x509.BasicConstraintsExtension(true, 1, true),
      new x509.KeyUsagesExtension(x509.KeyUsageFlags.keyCertSign | x509.KeyUsageFlags.cRLSign, true),
      await x509.SubjectKeyIdentifierExtension.create(keys.publicKey),
    ],
  });
  return { cert, keys, pem: cert.toString('pem').trimEnd() + NL };
}

export async function createIssuingCa(root: Ca, name: string, years = 5): Promise<Ca> {
  const keys = await generateKeyPair();
  const now = Date.now();
  const cert = await x509.X509CertificateGenerator.create({
    serialNumber: serial(), subject: `CN=${name} Issuing CA`, issuer: root.cert.subject, notBefore: new Date(now - CLOCK_SKEW_MS), notAfter: new Date(now + years * 365 * DAY),
    publicKey: keys.publicKey, signingKey: root.keys.privateKey, signingAlgorithm: SIGN,
    extensions: [
      new x509.BasicConstraintsExtension(true, 0, true),
      new x509.KeyUsagesExtension(x509.KeyUsageFlags.keyCertSign | x509.KeyUsageFlags.cRLSign, true),
      await x509.SubjectKeyIdentifierExtension.create(keys.publicKey),
      await x509.AuthorityKeyIdentifierExtension.create(root.cert),
    ],
  });
  return { cert, keys, pem: cert.toString('pem').trimEnd() + NL };
}

export interface Issued { pem: string; serial: string; not_after: number; fingerprint: string }

/**
 * Verifies the CSR's self-signature (proof of possession) and issues a client certificate for the device.
 * Only the public key is taken from the CSR: subject, SAN, usage and lifetime are set here, never by the requester.
 */
export async function issueDeviceCert(ca: Ca, csrPem: string, id: { tenant_id: string; device_id: string }, days = 30): Promise<Issued> {
  const csr = new x509.Pkcs10CertificateRequest(csrPem);
  if (!(await csr.verify())) throw new Error('CSR signature invalid');
  const alg = csr.publicKey.algorithm as EcKeyAlgorithm;
  if (alg.name !== 'ECDSA' || alg.namedCurve !== 'P-256') throw new Error('CSR key must be ECDSA P-256');
  const now = Date.now();
  const notAfter = now + days * DAY;
  const cert = await x509.X509CertificateGenerator.create({
    serialNumber: serial(), subject: `CN=${id.device_id}, O=${id.tenant_id}`, issuer: ca.cert.subject, notBefore: new Date(now - CLOCK_SKEW_MS), notAfter: new Date(notAfter),
    publicKey: csr.publicKey, signingKey: ca.keys.privateKey, signingAlgorithm: SIGN,
    extensions: [
      new x509.BasicConstraintsExtension(false, undefined, true),
      new x509.KeyUsagesExtension(x509.KeyUsageFlags.digitalSignature, true),
      new x509.ExtendedKeyUsageExtension([x509.ExtendedKeyUsage.clientAuth], false),
      new x509.SubjectAlternativeNameExtension([{ type: 'url', value: `urn:cortextrace:device:${id.tenant_id}:${id.device_id}` }]),
      await x509.AuthorityKeyIdentifierExtension.create(ca.cert),
    ],
  });
  return { pem: cert.toString('pem').trimEnd() + NL, serial: cert.serialNumber, not_after: notAfter, fingerprint: certFingerprint(Buffer.from(cert.rawData)) };
}

export async function issueServerCert(ca: Ca, hostnames: string[], days = 90): Promise<{ cert: string; key: string }> {
  const keys = await generateKeyPair();
  const now = Date.now();
  const cert = await x509.X509CertificateGenerator.create({
    serialNumber: serial(), subject: `CN=${hostnames[0] ?? 'localhost'}`, issuer: ca.cert.subject, notBefore: new Date(now - CLOCK_SKEW_MS), notAfter: new Date(now + days * DAY),
    publicKey: keys.publicKey, signingKey: ca.keys.privateKey, signingAlgorithm: SIGN,
    extensions: [
      new x509.BasicConstraintsExtension(false, undefined, true),
      new x509.KeyUsagesExtension(x509.KeyUsageFlags.digitalSignature, true),
      new x509.ExtendedKeyUsageExtension([x509.ExtendedKeyUsage.serverAuth], false),
      new x509.SubjectAlternativeNameExtension(hostnames.map((h) => (/^[\d.]+$|:/.test(h) ? { type: 'ip' as const, value: h } : { type: 'dns' as const, value: h }))),
    ],
  });
  return { cert: cert.toString('pem').trimEnd() + NL, key: await exportPrivatePem(keys.privateKey) };
}

export async function caFromPem(certPem: string, keyPem: string): Promise<Ca> {
  const cert = new x509.X509Certificate(certPem);
  return { cert, keys: await importKeyPair(keyPem), pem: cert.toString('pem').trimEnd() + NL };
}
