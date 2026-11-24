import { createHash, createPublicKey, timingSafeEqual } from 'node:crypto';

/**
 * Remote anchor receiver: stores signed checkpoints of each device's audit-chain head off the device.
 * Storage and signing are injected so the same logic runs on AWS (S3 Object Lock + KMS) and in memory for tests.
 */

export interface Anchor { device_id: string; seq: number; head_hash: string; ts: number; received_at: number }
export interface SignedAnchor { anchor: Anchor; signature: string; alg: 'ECDSA_SHA_256'; key_id: string; key_sha256: string }
/** Key rotation record, signed by the OLD key over canonical(rotation). Endpoints trust a new key only through these. */
export interface RotationRecord {
  rotation: { old_key_sha256: string; old_public_key_pem: string; new_key_sha256: string; new_public_key_pem: string; issued_at: number };
  signature: string;
}
export interface Head { seq: number; head_hash: string }

export interface AnchorStore {
  /** sha256 hex of the device's token, or null when the device is unknown or disabled */
  deviceTokenHash(deviceId: string): Promise<string | null>;
  /** current head plus an opaque version for compare-and-swap */
  getHead(deviceId: string): Promise<{ head: Head; version: string } | null>;
  /** false when `expectedVersion` no longer matches (a concurrent write won) */
  putHead(deviceId: string, head: Head, expectedVersion: string | null): Promise<boolean>;
  /** write-once; false when an anchor with this seq already exists */
  putAnchor(a: SignedAnchor): Promise<boolean>;
  listAnchors(deviceId: string, afterSeq: number, limit: number): Promise<SignedAnchor[]>;
  /** write-once; false when a record with this issued_at already exists */
  putRotation(r: RotationRecord): Promise<boolean>;
  listRotations(): Promise<RotationRecord[]>;
}

export interface Signer {
  keyId: string;
  /** DER-encoded ECDSA P-256 signature over SHA-256(message) */
  sign(message: Buffer): Promise<Buffer>;
  publicKeyPem(): Promise<string>;
}

export interface Request { method: string; path: string; query: URLSearchParams; headers: Record<string, string | undefined>; body: string | null }
export interface Response { status: number; body: unknown }

/** Deterministic JSON, identical to the endpoint's src/storage/audit.ts canonical(): keys sorted at every depth. */
export function canonical(v: unknown): string {
  if (v === undefined) return 'null';
  if (v === null || typeof v !== 'object') return JSON.stringify(v);
  if (Array.isArray(v)) return `[${v.map(canonical).join(',')}]`;
  const o = v as Record<string, unknown>;
  return `{${Object.keys(o).filter((k) => o[k] !== undefined).sort().map((k) => `${JSON.stringify(k)}:${canonical(o[k])}`).join(',')}}`;
}

export const sha256 = (s: string) => createHash('sha256').update(s).digest('hex');
/** SHA-256 hex of the DER SubjectPublicKeyInfo: the fingerprint endpoints pin. Same definition as src/core/remote-anchor.ts. */
export const keyFingerprint = (pem: string) => createHash('sha256').update(createPublicKey(pem).export({ type: 'spki', format: 'der' })).digest('hex');
const DEVICE = /^[A-Za-z0-9._-]{1,128}$/;
const HASH = /^[0-9a-f]{64}$/;
const MAX_BODY = 4096;

const fail = (status: number, code: string, message: string): Response => ({ status, body: { error: { code, message } } });

async function authenticate(store: AnchorStore, deviceId: string, headers: Request['headers']): Promise<Response | null> {
  const auth = headers.authorization ?? headers.Authorization ?? '';
  const token = auth.startsWith('Bearer ') ? auth.slice(7).trim() : '';
  const expected = DEVICE.test(deviceId) ? await store.deviceTokenHash(deviceId) : null;
  const got = Buffer.from(sha256(token));
  // Same work whether or not the device exists, so responses do not reveal enrolled device ids.
  const want = Buffer.from(expected ?? sha256(`unknown:${deviceId}`));
  if (!token || !expected || !timingSafeEqual(got, want)) return fail(401, 'unauthorized', 'missing or invalid device token');
  return null;
}

export async function handle(req: Request, deps: { store: AnchorStore; signer: Signer; now?: () => number }): Promise<Response> {
  const now = deps.now ?? Date.now;
  const { store, signer } = deps;
  try {
    if (req.method === 'GET' && req.path === '/v1/keys') {
      // Informational: endpoints trust only the fingerprint they pinned and keys reached from it through signed rotations.
      const pem = await signer.publicKeyPem();
      return { status: 200, body: { current: { key_id: signer.keyId, key_sha256: keyFingerprint(pem), public_key_pem: pem }, rotations: await store.listRotations() } };
    }
    if (req.method === 'GET' && req.path === '/v1/health') return { status: 200, body: { ok: true } };

    if (req.method === 'POST' && req.path === '/v1/anchors') {
      if (!req.body || req.body.length > MAX_BODY) return fail(413, 'payload_too_large', `body must be at most ${MAX_BODY} bytes`);
      let b: any;
      try { b = JSON.parse(req.body); } catch { return fail(400, 'bad_request', 'invalid JSON'); }
      const keys = b && typeof b === 'object' ? Object.keys(b).sort().join(',') : '';
      if (keys !== 'device_id,head_hash,seq,ts' || typeof b.device_id !== 'string' || !DEVICE.test(b.device_id)
        || !Number.isSafeInteger(b.seq) || b.seq < 1 || typeof b.head_hash !== 'string' || !HASH.test(b.head_hash)
        || !Number.isSafeInteger(b.ts) || b.ts < 0) {
        return fail(422, 'validation_failed', 'body must be exactly {device_id, seq (int >= 1), head_hash (64 hex), ts (epoch ms)}');
      }
      const denied = await authenticate(store, b.device_id, req.headers);
      if (denied) return denied;

      // Rollback protection: seq must move forward. Re-sending the current head is idempotent (retries after timeouts).
      for (let attempt = 0; attempt < 3; attempt++) {
        const cur = await store.getHead(b.device_id);
        if (cur && b.seq < cur.head.seq) return fail(409, 'stale_seq', `seq ${b.seq} is lower than the last stored anchor (${cur.head.seq})`);
        if (cur && b.seq === cur.head.seq) {
          return cur.head.head_hash === b.head_hash
            ? { status: 200, body: { stored: false, duplicate: true, seq: b.seq } }
            : fail(409, 'conflict', `seq ${b.seq} is already anchored with a different hash`);
        }
        const anchor: Anchor = { device_id: b.device_id, seq: b.seq, head_hash: b.head_hash, ts: b.ts, received_at: now() };
        const signature = (await signer.sign(Buffer.from(canonical(anchor)))).toString('base64');
        const signed: SignedAnchor = { anchor, signature, alg: 'ECDSA_SHA_256', key_id: signer.keyId, key_sha256: keyFingerprint(await signer.publicKeyPem()) };
        let stored: SignedAnchor = signed;
        if (!(await store.putAnchor(signed))) {
          // Written before but the head never moved (crash between the two writes): the retry completes it if the hash matches.
          const existing = (await store.listAnchors(b.device_id, b.seq - 1, 1))[0];
          if (!existing || existing.anchor.seq !== b.seq || existing.anchor.head_hash !== b.head_hash) return fail(409, 'conflict', `seq ${b.seq} is already anchored with a different hash`);
          stored = existing;
        }
        if (await store.putHead(b.device_id, { seq: b.seq, head_hash: b.head_hash }, cur?.version ?? null)) {
          return { status: 201, body: { stored: true, ...stored } };
        }
        // A concurrent request moved the head. The anchor itself is stored (write-once) and stays valid; re-check ordering.
      }
      return fail(409, 'conflict', 'concurrent updates; retry');
    }

    const list = /^\/v1\/anchors\/([^/]+)$/.exec(req.path);
    if (req.method === 'GET' && list) {
      const deviceId = decodeURIComponent(list[1]!);
      const denied = await authenticate(store, deviceId, req.headers);
      if (denied) return denied;
      const after = Number(req.query.get('after_seq') ?? 0);
      const limit = Math.min(Math.max(Number(req.query.get('limit') ?? 500), 1), 500);
      if (!Number.isSafeInteger(after) || after < 0) return fail(400, 'bad_request', 'after_seq must be a non-negative integer');
      const items = await store.listAnchors(deviceId, after, limit + 1);
      return { status: 200, body: { items: items.slice(0, limit), next_after_seq: items.length > limit ? items[limit - 1]!.anchor.seq : null } };
    }
    return fail(404, 'not_found', 'not found');
  } catch (e) {
    console.error(JSON.stringify({ level: 'error', msg: 'handler error', error: (e as Error).message }));
    return fail(500, 'internal_error', 'internal error');
  }
}

/** Builds a rotation record signed by the old key. Used by scripts/rotate-key.ts (KMS) and by tests (local keys). */
export async function makeRotation(oldSigner: Signer, newPublicKeyPem: string, issuedAt = Date.now()): Promise<RotationRecord> {
  const oldPem = await oldSigner.publicKeyPem();
  const rotation = { old_key_sha256: keyFingerprint(oldPem), old_public_key_pem: oldPem, new_key_sha256: keyFingerprint(newPublicKeyPem), new_public_key_pem: newPublicKeyPem, issued_at: issuedAt };
  return { rotation, signature: (await oldSigner.sign(Buffer.from(canonical(rotation)))).toString('base64') };
}
