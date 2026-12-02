// Signing keys held outside the server (items 18 and 32, decision WSC-22). Bundles, commands, approval verdicts and audit
// exports are Ed25519 signatures; where the private key lives is a Signer:
//   local        the tenant's software key sealed in Postgres (default, no cloud account needed)
//   command      any executable that signs on stdin/stdout: the PKCS#11-free route to an HSM, a smart card, `step`, a vault
//   aws_kms      AWS KMS (ECC_NIST_EDWARDS25519 key, ED25519_SHA_512 over the raw message), SigV4 by hand over fetch, no SDK
// Every signature is verified against the public key before it leaves this file, so a misconfigured key, a wrong alias or a
// buggy wrapper script fails here instead of producing envelopes every endpoint refuses.
import { createHash, createHmac, createPublicKey, sign as edSign, verify as edVerify, type KeyObject } from 'node:crypto';
import { spawn } from 'node:child_process';
import { ed25519FromRaw, ed25519Raw } from '../src/fleet/envelope.ts';

export type SignerProvider = 'local' | 'command' | 'aws_kms';
export interface Signer {
  readonly provider: SignerProvider;
  /** where the key lives: a KMS key id or alias, the command's key argument; null for local keys */
  readonly key_ref: string | null;
  /** raw 32-byte Ed25519 public key, base64 */
  readonly public_b64: string;
  sign(message: Buffer): Promise<Buffer>;
}

/** Wraps a raw signing function so no unverified signature is ever returned. */
function checked(provider: SignerProvider, key_ref: string | null, public_b64: string, raw: (m: Buffer) => Promise<Buffer>): Signer {
  const pub = ed25519FromRaw(public_b64);
  return {
    provider, key_ref, public_b64,
    async sign(message) {
      const sig = await raw(message);
      if (sig.length !== 64 || !edVerify(null, message, pub, sig)) throw new Error(`${provider} signer returned a signature that does not verify against the key's public key`);
      return sig;
    },
  };
}

export function localSigner(privateKey: KeyObject): Signer {
  return checked('local', null, ed25519Raw(privateKey), async (m) => edSign(null, m, privateKey));
}

// ---------- external command ----------
export interface CommandSignerConfig {
  /** executable, no shell: argv is [...args, "public-key" | "sign"]. `{tenant_id}` in args is replaced. */
  path: string; args: string[];
  /** names of environment variables passed through (for example a PIN) on top of PATH and the key reference */
  env: string[]; timeout_s: number;
}
const PASS_ENV = ['PATH', 'SystemRoot', 'TEMP', 'TMP', 'HOME', 'USERPROFILE'];
const MAX_OUT = 4096;

/**
 * Protocol: `<path> <args> public-key` prints the raw 32-byte Ed25519 public key (base64, or SPKI DER base64). `<path> <args> sign`
 * reads the message on stdin and prints the 64-byte signature as base64. Exit status 0 on success. Environment: CT_TENANT_ID,
 * CT_KEY_REF and the variables named in `env`. The message is the exact bytes to sign (Ed25519 does its own hashing).
 */
function runCommand(c: CommandSignerConfig, mode: 'public-key' | 'sign', tenantId: string, input?: Buffer): Promise<string> {
  return new Promise((resolve, reject) => {
    const env: Record<string, string> = { CT_TENANT_ID: tenantId, CT_KEY_REF: tenantId };
    for (const n of [...PASS_ENV, ...c.env]) if (process.env[n] !== undefined) env[n] = process.env[n]!;
    const p = spawn(c.path, [...c.args.map((a) => a.replaceAll('{tenant_id}', tenantId)), mode], { shell: false, env, windowsHide: true, stdio: ['pipe', 'pipe', 'pipe'] });
    let out = '', err = '', done = false;
    const finish = (e: Error | null, v?: string) => { if (done) return; done = true; clearTimeout(timer); e ? reject(e) : resolve(v!); };
    const timer = setTimeout(() => { p.kill('SIGKILL'); finish(new Error(`signing command timed out after ${c.timeout_s} s`)); }, c.timeout_s * 1000);
    p.stdout.on('data', (d: Buffer) => { out += d.toString('utf8'); if (out.length > MAX_OUT) { p.kill('SIGKILL'); finish(new Error('signing command wrote too much')); } });
    p.stderr.on('data', (d: Buffer) => { if (err.length < 300) err += d.toString('utf8'); });
    p.on('error', (e) => finish(new Error(`signing command could not start: ${e.message}`)));
    p.on('close', (code) => (code === 0 ? finish(null, out.trim()) : finish(new Error(`signing command failed (exit ${code}): ${err.trim().slice(0, 200)}`))));
    p.stdin.on('error', () => { /* the command may exit before reading; its exit status tells */ });
    p.stdin.end(input);
  });
}

const rawFromSpki = (b: Buffer) => (b.length === 32 ? b : ed25519Raw(createPublicKey({ key: b, format: 'der', type: 'spki' })));
const b64Strict = (s: string, what: string) => { if (!/^[A-Za-z0-9+/]+={0,2}$/.test(s)) throw new Error(`${what} is not base64`); return Buffer.from(s, 'base64'); };

export async function commandSigner(c: CommandSignerConfig, tenantId: string): Promise<Signer> {
  const pub = rawFromSpki(b64Strict(await runCommand(c, 'public-key', tenantId), 'the public key')).toString('base64');
  return checked('command', tenantId, pub, async (m) => b64Strict(await runCommand(c, 'sign', tenantId, m), 'the signature'));
}

// ---------- AWS SigV4 (no SDK) ----------
export interface AwsCredentials { accessKeyId: string; secretAccessKey: string; sessionToken?: string }
const hmac = (key: Buffer | string, data: string) => createHmac('sha256', key).update(data, 'utf8').digest();
const sha256hex = (b: Buffer | string) => createHash('sha256').update(b).digest('hex');
const enc = (s: string) => encodeURIComponent(s).replace(/[!'()*]/g, (c) => `%${c.charCodeAt(0).toString(16).toUpperCase()}`);

/**
 * SigV4 Authorization for one request. `headers` are the ones to sign (lower-case names; `host` and `x-amz-date` are added).
 * Returns every header to send. Checked against AWS's published "get-vanilla" test vector in the tests.
 */
export function sigv4(r: { method: string; url: URL; region: string; service: string; headers?: Record<string, string>; body?: Buffer | string; creds: AwsCredentials; now: number }): Record<string, string> {
  const amz = new Date(r.now).toISOString().replace(/[-:]/g, '').replace(/\.\d{3}/, '');
  const date = amz.slice(0, 8);
  const h: Record<string, string> = { ...Object.fromEntries(Object.entries(r.headers ?? {}).map(([k, v]) => [k.toLowerCase(), v.trim().replace(/\s+/g, ' ')])), host: r.url.host, 'x-amz-date': amz };
  if (r.creds.sessionToken) h['x-amz-security-token'] = r.creds.sessionToken;
  const names = Object.keys(h).sort();
  const path = r.url.pathname.split('/').map((s) => enc(decodeURIComponent(s))).join('/') || '/';
  const query = [...r.url.searchParams].map(([k, v]) => [enc(k), enc(v)] as const).sort((a, b) => (a[0] < b[0] ? -1 : a[0] > b[0] ? 1 : a[1] < b[1] ? -1 : 1)).map(([k, v]) => `${k}=${v}`).join('&');
  const canonical = [r.method, path, query, ...names.map((n) => `${n}:${h[n]}`), '', names.join(';'), sha256hex(r.body ?? '')].join('\n');
  const scope = `${date}/${r.region}/${r.service}/aws4_request`;
  const toSign = ['AWS4-HMAC-SHA256', amz, scope, sha256hex(canonical)].join('\n');
  const key = hmac(hmac(hmac(hmac(`AWS4${r.creds.secretAccessKey}`, date), r.region), r.service), 'aws4_request');
  const signature = createHmac('sha256', key).update(toSign).digest('hex');
  return { ...h, authorization: `AWS4-HMAC-SHA256 Credential=${r.creds.accessKeyId}/${scope}, SignedHeaders=${names.join(';')}, Signature=${signature}` };
}

// ---------- AWS KMS ----------
export interface AwsKmsConfig {
  region: string; keyId: string; credentials: () => AwsCredentials;
  /** override for tests and VPC endpoints; default https://kms.<region>.amazonaws.com/ */
  endpoint?: string | null; fetch?: typeof fetch; now?: () => number;
}
/**
 * AWS KMS asymmetric key with key spec ECC_NIST_EDWARDS25519: `Sign` with ED25519_SHA_512 and MessageType RAW is plain
 * Ed25519 (RFC 8032), so endpoints verify it like any other tenant signature. Static credentials only (environment);
 * instance-profile, ECS and web-identity credential sources are not implemented (manual check, WSC-22).
 */
export async function awsKmsSigner(c: AwsKmsConfig): Promise<Signer> {
  const doFetch = c.fetch ?? fetch;
  const url = new URL(c.endpoint ?? `https://kms.${c.region}.amazonaws.com/`);
  async function call(target: 'Sign' | 'GetPublicKey', body: Record<string, unknown>): Promise<any> {
    const payload = JSON.stringify(body);
    const headers = sigv4({ method: 'POST', url, region: c.region, service: 'kms', headers: { 'content-type': 'application/x-amz-json-1.1', 'x-amz-target': `TrentService.${target}` }, body: payload, creds: c.credentials(), now: (c.now ?? Date.now)() });
    const r = await doFetch(url, { method: 'POST', headers, body: payload, signal: AbortSignal.timeout(10_000) });
    const text = await r.text();
    let j: any = {};
    try { j = JSON.parse(text); } catch { /* not JSON */ }
    // only AWS's own error type and message; never our request, credentials or the message being signed
    if (!r.ok) throw new Error(`AWS KMS ${target} failed (${r.status}): ${String(j.__type ?? j.code ?? 'error').split('#').pop()}: ${String(j.message ?? j.Message ?? '').slice(0, 200)}`);
    return j;
  }
  const info = await call('GetPublicKey', { KeyId: c.keyId });
  if (info.KeySpec !== 'ECC_NIST_EDWARDS25519' || !(info.SigningAlgorithms ?? []).includes('ED25519_SHA_512')) throw new Error(`AWS KMS key ${c.keyId} is not an Ed25519 signing key (KeySpec ${String(info.KeySpec)})`);
  const pub = rawFromSpki(b64Strict(String(info.PublicKey), 'the KMS public key')).toString('base64');
  return checked('aws_kms', c.keyId, pub, async (m) => {
    const j = await call('Sign', { KeyId: c.keyId, Message: m.toString('base64'), MessageType: 'RAW', SigningAlgorithm: 'ED25519_SHA_512' });
    return b64Strict(String(j.Signature), 'the KMS signature');
  });
}

export const awsCredentialsFromEnv = (idEnv: string, secretEnv: string, tokenEnv: string) => (): AwsCredentials => {
  const accessKeyId = process.env[idEnv], secretAccessKey = process.env[secretEnv];
  if (!accessKeyId || !secretAccessKey) throw new Error(`AWS credentials are not set (${idEnv}, ${secretEnv})`);
  return { accessKeyId, secretAccessKey, sessionToken: process.env[tokenEnv] || undefined };
};
