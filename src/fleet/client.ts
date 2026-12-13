// Endpoint side of the fleet channel (item 17): enrolment with a CSR, mutual TLS 1.3 requests, certificate renewal.
// The private key is written to a user-only file next to the state (ponytail: OS keystore / TPM / Secure Enclave is a
// manual check). The state file never holds an enrolment token: it is used once and not stored.
import { request } from 'node:https';
import { connect, rootCertificates, type DetailedPeerCertificate } from 'node:tls';
import { mkdirSync, readFileSync, writeFileSync, existsSync, renameSync } from 'node:fs';
import { join } from 'node:path';
import { randomBytes, X509Certificate } from 'node:crypto';
import { gzipSync } from 'node:zlib';
import { createCsr, exportPrivatePem, generateKeyPair } from './pki.ts';

export interface FleetState {
  server_url: string; tenant_id: string; device_id: string; chain_pem: string; cert_pem: string; not_after: number; renew_after: number;
  server_keys: { key_id: string; alg: 'Ed25519'; public_key: string; purposes: string[]; not_after: number | null }[];
  /** highest applied bundle sequence per scope ("type:id"): rollback protection survives restarts */
  applied: Record<string, number>;
  /** what the server's own certificate is checked against: the certificate given at enrolment, or null for the public authorities; missing on devices enrolled before 2.0.0-beta.2 (the fleet's own authority) */
  server_ca?: string | null;
  /** what the newest bundle of each scope put on this device: its policies and the settings it locked */
  managed?: Record<string, { policies: string[]; locked: string[] }>;
  /** commands already executed (replay protection), newest last */
  seen_commands: string[];
  /** ship cursor: events with timestamp >= ship_ts are (re)sent; the server de-duplicates by event_id */
  ship_ts: number; device_seq: number;
  /** last local audit entry the server acknowledged (item 28) */
  audit_seq?: number;
  /** approvals the server was told about and not yet told the outcome of (item 3) */
  open_approvals?: string[];
}
export interface HttpResult { status: number; body: any }
export interface EnrolDevice { hostname: string; os: 'windows' | 'macos' | 'linux'; os_version: string; arch: string; hardware_serial_sha256: string | null; engine_version: string; sensor_version: string | null }

const idemKey = () => randomBytes(16).toString('hex');
/** random per process: two processes using one certificate (a cloned VM) alternate instance ids, which the server flags */
const INSTANCE = randomBytes(8).toString('hex');

function send(url: string, method: string, path: string, o: { ca?: string | string[]; cert?: string; key?: string; body?: unknown; headers?: Record<string, string>; gzip?: boolean; timeout?: number }): Promise<HttpResult> {
  const u = new URL(path, url);
  let payload: Buffer | undefined = o.body === undefined ? undefined : Buffer.from(JSON.stringify(o.body));
  const headers: Record<string, string> = { accept: 'application/json', ...(o.headers ?? {}) };
  if (payload) {
    headers['content-type'] = 'application/json';
    if (o.gzip) { payload = gzipSync(payload); headers['content-encoding'] = 'gzip'; }
    headers['content-length'] = String(payload.length);
  }
  return new Promise((resolve, reject) => {
    const req = request({ host: u.hostname, port: u.port || 443, path: u.pathname + u.search, method, headers, ca: o.ca, cert: o.cert, key: o.key, minVersion: 'TLSv1.3', servername: /^[\d.]+$/.test(u.hostname) ? undefined : u.hostname, timeout: o.timeout ?? 30_000 }, (res) => {
      const chunks: Buffer[] = [];
      res.on('data', (c: Buffer) => chunks.push(c));
      res.on('end', () => { const t = Buffer.concat(chunks).toString('utf8'); let body: unknown = null; try { body = t ? JSON.parse(t) : null; } catch { body = t; } resolve({ status: res.statusCode ?? 0, body }); });
    });
    req.on('timeout', () => req.destroy(new Error('request timed out')));
    // the server may close an idle kept-alive connection just as it is used again: the request never ran, so it is sent once more
    req.on('error', (e: NodeJS.ErrnoException) => { if (req.reusedSocket && e.code === 'ECONNRESET') resolve(send(url, method, path, o)); else reject(e); });
    req.end(payload);
  });
}

/**
 * The server's root certificate, accepted only when its SHA-256 is the one the administrator gave. Nothing is sent on this
 * connection: enrolment opens a new one that trusts this certificate and nothing else.
 */
export function pinnedRoot(url: string, sha256: string): Promise<string> {
  const u = new URL(url);
  return new Promise((resolve, reject) => {
    const s = connect({ host: u.hostname, port: Number(u.port || 443), minVersion: 'TLSv1.3', rejectUnauthorized: false, servername: /^[\d.]+$/.test(u.hostname) ? undefined : u.hostname, timeout: 30_000 }, () => {
      const seen = new Set<string>();
      let c: DetailedPeerCertificate | undefined = s.getPeerCertificate(true);
      let pem: string | null = null;
      while (c?.raw && !seen.has(c.fingerprint256)) {
        seen.add(c.fingerprint256);
        if (c.fingerprint256.replaceAll(':', '').toLowerCase() === sha256.toLowerCase()) pem = new X509Certificate(c.raw).toString();
        c = c.issuerCertificate;
      }
      s.destroy();
      if (pem) resolve(pem); else reject(new Error('the server does not present the certificate with this fingerprint: wrong address, or someone is in between'));
    });
    s.on('timeout', () => s.destroy(new Error('connection timed out')));
    s.on('error', reject);
  });
}

export class FleetClient {
  readonly dir: string;
  state: FleetState;
  private keyPem: string;
  constructor(dir: string) {
    this.dir = dir;
    this.state = JSON.parse(readFileSync(join(dir, 'fleet.json'), 'utf8'));
    this.keyPem = readFileSync(join(dir, 'device.key'), 'utf8');
  }
  static enrolled(dir: string) { return existsSync(join(dir, 'fleet.json')) && existsSync(join(dir, 'device.key')); }

  /** token: one-time, never stored. caPem: the server's root (or the chain) when it is not in the system trust store. */
  static async enrol(dir: string, o: { server_url: string; token: string; ca_pem?: string; ca_sha256?: string; device: EnrolDevice }): Promise<FleetClient> {
    if (!o.server_url.startsWith('https://')) throw new Error('the fleet server must use https');
    if (o.ca_sha256) o = { ...o, ca_pem: await pinnedRoot(o.server_url, o.ca_sha256) };
    const keys = await generateKeyPair();
    const csr = await createCsr(keys, o.device.hostname);
    const r = await send(o.server_url, 'POST', '/v2/enrol', { ca: o.ca_pem, headers: { 'idempotency-key': idemKey() }, body: { token: o.token, csr_pem: csr, device: o.device } });
    if (r.status !== 201) throw new Error(`enrolment refused (${r.status}): ${r.body?.error?.message ?? 'unknown error'}`);
    mkdirSync(dir, { recursive: true, mode: 0o700 });
    writeFileSync(join(dir, 'device.key'), await exportPrivatePem(keys.privateKey), { mode: 0o600 });
    const b = r.body;
    const state: FleetState = { server_url: o.server_url, tenant_id: b.tenant_id, device_id: b.device_id, chain_pem: b.chain_pem, cert_pem: b.certificate_pem, not_after: b.not_after, renew_after: b.renew_after,
      server_keys: b.server_keys, applied: {}, server_ca: o.ca_pem ?? null, seen_commands: [], ship_ts: 0, device_seq: 0 };
    writeFileSync(join(dir, 'fleet.json'), JSON.stringify(state), { mode: 0o600 });
    return new FleetClient(dir);
  }

  save() { const f = join(this.dir, 'fleet.json'); writeFileSync(`${f}.tmp`, JSON.stringify(this.state), { mode: 0o600 }); renameSync(`${f}.tmp`, f); }

  /** mTLS call. The server is checked the way it was at enrolment (the fleet's own authority always counts). */
  call(method: string, path: string, body?: unknown, o: { gzip?: boolean; idem?: string } = {}): Promise<HttpResult> {
    // device clock (server reports skew above 5 minutes) and instance id (duplicate-certificate detection)
    const headers: Record<string, string> = { 'x-ct-time': String(Date.now()), 'x-ct-instance': INSTANCE };
    if (method !== 'GET') headers['idempotency-key'] = o.idem ?? idemKey();
    return send(this.state.server_url, method, path, { ca: this.state.server_ca === null ? [...rootCertificates, this.state.chain_pem] : [this.state.chain_pem, this.state.server_ca ?? ''].filter(Boolean), cert: this.state.cert_pem + this.state.chain_pem, key: this.keyPem, body, headers, gzip: o.gzip });
  }

  /** from 20 days into the 30-day certificate; the new certificate keeps the same key pair would be weaker than rotating, so a new key is made */
  async renewIfDue(now = Date.now()): Promise<boolean> {
    if (now < this.state.renew_after) return false;
    const keys = await generateKeyPair();
    const csr = await createCsr(keys, this.state.device_id);
    const r = await this.call('POST', '/v2/devices/self/renew', { csr_pem: csr });
    if (r.status !== 200) throw new Error(`certificate renewal refused (${r.status})`);
    writeFileSync(join(this.dir, 'device.key'), await exportPrivatePem(keys.privateKey), { mode: 0o600 });
    this.keyPem = readFileSync(join(this.dir, 'device.key'), 'utf8');
    Object.assign(this.state, { cert_pem: r.body.certificate_pem, chain_pem: r.body.chain_pem, not_after: r.body.not_after, renew_after: r.body.renew_after });
    this.save();
    return true;
  }
}
