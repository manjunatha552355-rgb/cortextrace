import { verify as verifySig, createPublicKey, createHash } from 'node:crypto';
import { readFileSync, statSync } from 'node:fs';
import { canonical, type Anchor, type AuditLog, type VerifiedRemoteAnchor } from '../storage/audit.ts';

/** What the receiver stores and signs. The signature covers canonical(SignedAnchor['anchor']). */
export interface SignedAnchor {
  anchor: { device_id: string; seq: number; head_hash: string; ts: number; received_at: number };
  signature: string; // base64, DER-encoded ECDSA P-256 / SHA-256
  alg: 'ECDSA_SHA_256';
  key_id: string;
  /** SHA-256 fingerprint of the signing key (DER SubjectPublicKeyInfo) */
  key_sha256: string;
}

/** Key rotation: the new key is trusted only because the old (already trusted) key signed this record. */
export interface RotationRecord {
  rotation: { old_key_sha256: string; old_public_key_pem: string; new_key_sha256: string; new_public_key_pem: string; issued_at: number };
  signature: string; // by the old key, over canonical(rotation)
}

export interface KeysResponse { current: { key_sha256: string; public_key_pem: string }; rotations: RotationRecord[] }

export interface RemoteAnchorConfig {
  url: string;
  token_file: string;
  /** pinned at provisioning; null means misconfigured (refused, never fetch-and-trust) */
  key_sha256: string | null;
  /** this installation's device id (device.json); the token file must belong to it */
  device_id: string;
}
export interface Credentials { device_id: string; token: string }

const LAST_SENT = 'remote_anchor.last_sent_seq';
const TIMEOUT_MS = 10_000;

/** SHA-256 hex of the key's DER SubjectPublicKeyInfo: the value pinned in audit.remote_anchor_key_sha256. */
export const keyFingerprint = (pem: string) => createHash('sha256').update(createPublicKey(pem).export({ type: 'spki', format: 'der' })).digest('hex');

/** Token file: JSON {device_id, token} from the receiver's provisioning script. User-only, and issued for this device. */
export function readCredentials(file: string, deviceId?: string): Credentials {
  if (process.platform !== 'win32') {
    const mode = statSync(file).mode & 0o777;
    if (mode & 0o077) throw new Error(`${file} must be readable by your user only (chmod 600); it is ${mode.toString(8)}`);
  }
  const c = JSON.parse(readFileSync(file, 'utf8'));
  if (typeof c.device_id !== 'string' || !/^[A-Za-z0-9._-]{1,128}$/.test(c.device_id) || typeof c.token !== 'string' || c.token.length < 32) {
    throw new Error(`${file} must contain {"device_id": "...", "token": "..."}`);
  }
  if (deviceId && c.device_id !== deviceId) throw new Error(`${file} was issued for device ${c.device_id}, but this installation is ${deviceId}`);
  return c;
}

const base = (url: string) => {
  const u = new URL(url);
  // Anchors are only worth something if nobody on the path can drop or forge them. Plain HTTP is allowed for loopback tests only.
  if (u.protocol !== 'https:' && !['127.0.0.1', 'localhost', '[::1]'].includes(u.hostname)) throw new Error('remote_anchor_url must use https');
  return u.toString().replace(/\/$/, '');
};

const requirePin = (cfg: RemoteAnchorConfig) => {
  if (!cfg.key_sha256) throw new Error('audit.remote_anchor_key_sha256 is not set: pin the receiver key fingerprint printed at provisioning');
  return cfg.key_sha256;
};

export type SendOutcome = { sent: number; status: 'ok' | 'idle' | 'offline' | 'rejected' | 'misconfigured'; detail?: string };

/**
 * Ships local anchors the receiver has not seen, oldest first. last_sent_seq lives in the kv table, so the queue survives
 * restarts and offline periods: anything newer than it is sent on the next attempt.
 */
export async function shipAnchors(audit: AuditLog, cfg: RemoteAnchorConfig, fetchImpl: typeof fetch = fetch): Promise<SendOutcome> {
  let creds: Credentials;
  try { requirePin(cfg); creds = readCredentials(cfg.token_file, cfg.device_id); } catch (e) { return { sent: 0, status: 'misconfigured', detail: (e as Error).message }; }
  const lastSent = Number(audit.kvGet(LAST_SENT) ?? 0);
  const pending = audit.anchors(lastSent);
  if (!pending.length) return { sent: 0, status: 'idle' };
  let sent = 0;
  for (const a of pending) {
    let res: Response;
    try {
      res = await fetchImpl(`${base(cfg.url)}/v1/anchors`, {
        method: 'POST',
        headers: { 'content-type': 'application/json', authorization: `Bearer ${creds.token}` },
        body: JSON.stringify({ device_id: creds.device_id, seq: a.seq, head_hash: a.head_hash, ts: a.anchored_at }),
        signal: AbortSignal.timeout(TIMEOUT_MS),
      });
    } catch (e) {
      return { sent, status: 'offline', detail: (e as Error).message };
    }
    if (res.ok) {
      audit.kvSet(LAST_SENT, String(a.seq));
      sent++;
      continue;
    }
    const text = (await res.text().catch(() => '')).slice(0, 300);
    if (res.status >= 500 || res.status === 429) return { sent, status: 'offline', detail: `${res.status} ${text}` };
    // 409 here means the receiver already holds a higher or conflicting anchor for this device: the local log went backwards.
    return { sent, status: 'rejected', detail: `${res.status} ${text}` };
  }
  return { sent, status: 'ok' };
}

const sigOk = (data: unknown, signatureB64: string, pem: string) => {
  try { return verifySig('sha256', Buffer.from(canonical(data)), { key: createPublicKey(pem), dsaEncoding: 'der' }, Buffer.from(signatureB64, 'base64')); } catch { return false; }
};

/**
 * Trusted keys = the pinned fingerprint, plus every key reached from it through rotation records, each signed by a key
 * already trusted. Keys the receiver merely lists are never trusted on their own (no fetch-and-trust).
 * Returns fingerprint -> PEM for trusted keys whose PEM is known.
 */
export function trustedKeys(pinned: string, keys: KeysResponse): { trusted: Map<string, string>; problems: string[] } {
  const pems = new Map<string, string>();
  const offer = (pem: string) => { try { pems.set(keyFingerprint(pem), pem); } catch { /* unparsable: ignored */ } };
  offer(keys.current.public_key_pem);
  for (const r of keys.rotations) { offer(r.rotation.old_public_key_pem); offer(r.rotation.new_public_key_pem); }
  const trusted = new Map<string, string>();
  const problems: string[] = [];
  if (pems.has(pinned)) trusted.set(pinned, pems.get(pinned)!);
  else problems.push(`the receiver does not present the pinned key ${pinned.slice(0, 16)}…`);
  for (const r of [...keys.rotations].sort((a, b) => a.rotation.issued_at - b.rotation.issued_at)) {
    const { old_key_sha256: oldFp, new_key_sha256: newFp, new_public_key_pem: newPem } = r.rotation;
    const oldPem = trusted.get(oldFp);
    if (!oldPem) continue; // a rotation from a key we never trusted: ignored
    if (!sigOk(r.rotation, r.signature, oldPem)) { problems.push(`rotation to ${newFp.slice(0, 16)}… is not signed by the key it rotates from`); continue; }
    let fp: string;
    try { fp = keyFingerprint(newPem); } catch { problems.push(`rotation to ${newFp.slice(0, 16)}… carries an unreadable key`); continue; }
    if (fp !== newFp) { problems.push(`rotation to ${newFp.slice(0, 16)}… carries a key with a different fingerprint`); continue; }
    trusted.set(newFp, newPem);
  }
  if (!trusted.has(keys.current.key_sha256)) problems.push(`the receiver's current key ${keys.current.key_sha256.slice(0, 16)}… is not reachable from the pinned key through signed rotations`);
  return { trusted, problems };
}

/**
 * Downloads this device's anchors and checks every signature against the trusted key set. Anchors with a bad signature,
 * an untrusted key or another device id are returned as problems; good ones are returned for AuditLog.verify.
 */
export async function fetchVerifiedAnchors(cfg: RemoteAnchorConfig, fetchImpl: typeof fetch = fetch): Promise<{ anchors: VerifiedRemoteAnchor[]; bad: { seq: number | null; message: string }[] }> {
  const pinned = requirePin(cfg);
  const creds = readCredentials(cfg.token_file, cfg.device_id);
  const kr = await fetchImpl(`${base(cfg.url)}/v1/keys`, { signal: AbortSignal.timeout(TIMEOUT_MS) });
  if (!kr.ok) throw new Error(`key list request failed: ${kr.status}`);
  const { trusted, problems } = trustedKeys(pinned, (await kr.json()) as KeysResponse);
  const bad: { seq: number | null; message: string }[] = problems.map((message) => ({ seq: null, message }));
  const anchors: VerifiedRemoteAnchor[] = [];
  let cursor = 0;
  for (let page = 0; page < 10_000; page++) {
    const res = await fetchImpl(`${base(cfg.url)}/v1/anchors/${encodeURIComponent(creds.device_id)}?after_seq=${cursor}&limit=500`, {
      headers: { authorization: `Bearer ${creds.token}` }, signal: AbortSignal.timeout(TIMEOUT_MS),
    });
    if (!res.ok) throw new Error(`anchor list failed: ${res.status} ${(await res.text()).slice(0, 200)}`);
    const body = (await res.json()) as { items: SignedAnchor[]; next_after_seq: number | null };
    for (const a of body.items) {
      const pem = trusted.get(a.key_sha256);
      if (a.anchor.device_id !== creds.device_id) bad.push({ seq: a.anchor.seq, message: `anchor ${a.anchor.seq} belongs to another device` });
      else if (!pem) bad.push({ seq: a.anchor.seq, message: `anchor ${a.anchor.seq} is signed by an untrusted key ${String(a.key_sha256).slice(0, 16)}…` });
      else if (!sigOk(a.anchor, a.signature, pem)) bad.push({ seq: a.anchor.seq, message: `anchor ${a.anchor.seq} has an invalid signature` });
      else anchors.push({ seq: a.anchor.seq, head_hash: a.anchor.head_hash });
    }
    if (body.next_after_seq == null) break;
    cursor = body.next_after_seq;
  }
  return { anchors, bad };
}

export const lastSentSeq = (audit: AuditLog) => Number(audit.kvGet(LAST_SENT) ?? 0);

/** Local chain + local anchors, plus the signed remote anchors when a receiver is configured. */
export async function verifyAudit(audit: AuditLog, cfg: RemoteAnchorConfig | null, fetchImpl: typeof fetch = fetch) {
  if (!cfg) return audit.verify();
  if (!cfg.key_sha256) {
    const r = audit.verify();
    r.problems.push({ severity: 'CRITICAL', code: 'remote_not_pinned', seq: null, message: 'a remote anchor receiver is configured without a pinned key fingerprint (audit.remote_anchor_key_sha256); its anchors cannot be trusted' });
    r.ok = false;
    return r;
  }
  let remote: Awaited<ReturnType<typeof fetchVerifiedAnchors>>;
  try {
    remote = await fetchVerifiedAnchors(cfg, fetchImpl);
  } catch (e) {
    const r = audit.verify();
    r.problems.push({ severity: 'WARNING', code: 'remote_unreachable', seq: null, message: `remote anchors not checked: ${(e as Error).message}` });
    return r;
  }
  const r = audit.verify(remote.anchors);
  for (const b of remote.bad) r.problems.push({ severity: 'CRITICAL', code: 'remote_bad_signature', seq: b.seq, message: b.message });
  const have = new Set(remote.anchors.map((a) => a.seq));
  const missing = audit.anchors().filter((a) => a.seq <= lastSentSeq(audit) && !have.has(a.seq));
  if (missing.length) {
    r.problems.push({ severity: 'CRITICAL', code: 'remote_gap', seq: missing[0]!.seq, message: `${missing.length} anchors this device sent are missing from the receiver (first: entry ${missing[0]!.seq})` });
  }
  r.ok = !r.problems.some((p) => p.severity === 'CRITICAL');
  return r;
}

export type { Anchor };
