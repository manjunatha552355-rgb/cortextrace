// Break-glass account (item 19): the way in when the identity provider is down. Off by default, sealed until used.
//   - Disabled unless `break_glass.enabled` is set in the server config.
//   - Two factors, both required: a recovery secret (shown once at provisioning, stored argon2id) AND a WebAuthn
//     assertion from a registered hardware key (user presence and user verification). With no registered key the
//     account stays sealed: there is no password-only path.
//   - Sealed: the account's user row is disabled; a successful login unseals it for one short session (30 minutes by
//     default, step-up satisfied) and the maintenance pass seals it again when no session is live.
//   - Every attempt, success or failure, is a CRITICAL audit entry and an alert to every owner. Failures lock the account.
// Registration of a key (the browser's attestation, a CBOR object) is a console concern: `addCredential` takes the
// credential id and the public key as SPKI, which the console extracts. The login ceremony endpoints are not in the
// frozen route table: these are the services, the routes (`POST /v2/auth/break-glass/challenge` and `/login`) are a
// contract change request.
import { createHash, createPublicKey, randomBytes, verify } from 'node:crypto';
import { ApiError } from './app.ts';
import { argon2idHash, argon2idVerify, randomId, randomToken, sha256 } from './crypto.ts';
import type { Db, Q } from './db.ts';
import { pgConfigStore } from './storage/pg-config-store.ts';
import { createSession } from './routes/identity.ts';

export const BREAK_GLASS_USER = 'u_breakglass';
const BG_EMAIL = 'break-glass@cortextrace.invalid';
const CHALLENGE_TTL_MS = 120_000;

export interface BreakGlassConfig { enabled: boolean; session_minutes: number; max_failures: number; lockout_minutes: number; rp_id: string; origin: string }
export interface Credential { credential_id: string; public_key_spki: string; sign_count: number; label: string }
export interface Assertion { credential_id: string; authenticator_data: string; client_data_json: string; signature: string }
type Alert = (a: { severity: 'CRITICAL'; title: string; detail: string; tenant_id: string }) => void;

const b64u = (b: Buffer) => b.toString('base64url');
const SYS = { type: 'system' as const, id: 'break-glass', role: null, via: 'fleet' };

/** WebAuthn assertion (ES256): clientData type, challenge, origin; authenticator data rpIdHash, UP and UV flags, counter; signature. */
export function verifyAssertion(cred: Credential, a: Assertion, expect: { challenge: string; origin: string; rp_id: string }): { ok: true; sign_count: number } | { ok: false; reason: string } {
  try {
    const clientBytes = Buffer.from(a.client_data_json, 'base64url');
    const client = JSON.parse(clientBytes.toString('utf8'));
    if (client.type !== 'webauthn.get') return { ok: false, reason: 'wrong ceremony type' };
    if (client.challenge !== expect.challenge) return { ok: false, reason: 'challenge mismatch' };
    if (client.origin !== expect.origin) return { ok: false, reason: 'origin mismatch' };
    const auth = Buffer.from(a.authenticator_data, 'base64url');
    if (auth.length < 37) return { ok: false, reason: 'authenticator data too short' };
    if (!auth.subarray(0, 32).equals(createHash('sha256').update(expect.rp_id).digest())) return { ok: false, reason: 'relying party mismatch' };
    const flags = auth[32]!;
    if (!(flags & 0x01)) return { ok: false, reason: 'user presence missing' };
    if (!(flags & 0x04)) return { ok: false, reason: 'user verification missing' };
    const count = auth.readUInt32BE(33);
    // a counter that does not rise means a cloned authenticator (authenticators that do not count stay at 0)
    if ((count !== 0 || cred.sign_count !== 0) && count <= cred.sign_count) return { ok: false, reason: 'signature counter did not increase' };
    const data = Buffer.concat([auth, createHash('sha256').update(clientBytes).digest()]);
    const key = createPublicKey({ key: Buffer.from(cred.public_key_spki, 'base64'), format: 'der', type: 'spki' });
    if (!verify('sha256', data, key, Buffer.from(a.signature, 'base64url'))) return { ok: false, reason: 'signature invalid' };
    return { ok: true, sign_count: count };
  } catch { return { ok: false, reason: 'malformed assertion' }; }
}

async function ownerContacts(q: Q): Promise<string[]> {
  return (await q<{ email: string }>(`SELECT DISTINCT u.email FROM users u JOIN role_bindings b ON b.subject = 'user:' || u.user_id WHERE b.role = 'owner' AND NOT u.disabled AND u.user_id <> $1`, [BREAK_GLASS_USER])).map((r) => r.email);
}

/** Owner step-up is the caller's job (route layer). Returns the recovery secret once. */
export async function provision(db: Db, tenantId: string, by: string, cfg: BreakGlassConfig, first: { credential_id: string; public_key_spki: string; label?: string }, now: number): Promise<{ recovery_secret: string }> {
  if (!cfg.enabled) throw new ApiError(403, 'forbidden', 'the break-glass account is switched off in the server configuration (break_glass.enabled)');
  const secret = randomToken('ctbg_');
  const hash = await argon2idHash(secret);
  const cred: Credential = { credential_id: first.credential_id, public_key_spki: first.public_key_spki, sign_count: 0, label: first.label ?? 'hardware key' };
  createPublicKey({ key: Buffer.from(cred.public_key_spki, 'base64'), format: 'der', type: 'spki' }); // refuses a malformed key now, not at the incident
  await db.tx(tenantId, async (q) => {
    await q(`INSERT INTO break_glass (secret_hash, credentials, created_by, created_at) VALUES ($1,$2,$3,$4)
      ON CONFLICT (tenant_id) DO UPDATE SET secret_hash = EXCLUDED.secret_hash, credentials = EXCLUDED.credentials, failures = 0, locked_until = NULL`, [hash, JSON.stringify([cred]), by, now]);
    if (!(await q('SELECT 1 FROM users WHERE user_id = $1', [BREAK_GLASS_USER]))[0]) {
      await q('INSERT INTO users (user_id, email, name, disabled, created_at, updated_at, created_by) VALUES ($1,$2,$3,true,$4,$4,$5)', [BREAK_GLASS_USER, BG_EMAIL, 'Break-glass account', now, by]);
      await q(`INSERT INTO role_bindings (binding_id, subject, role, scope_type, created_by, created_at) VALUES ($1,$2,'owner','tenant',$3,$4)`, [randomId('rb_'), `user:${BREAK_GLASS_USER}`, by, now]);
    }
    await pgConfigStore(q, tenantId).appendAudit({ actor: { type: 'user', id: by, role: 'owner', via: 'fleet' }, action: 'break_glass.provisioned', category: 'identity', target: BREAK_GLASS_USER, subject: tenantId, tenant_id: tenantId, after: { severity: 'CRITICAL', credentials: 1 } });
  });
  return { recovery_secret: secret };
}

export async function addCredential(db: Db, tenantId: string, by: string, c: { credential_id: string; public_key_spki: string; label?: string }, now: number): Promise<void> {
  createPublicKey({ key: Buffer.from(c.public_key_spki, 'base64'), format: 'der', type: 'spki' });
  await db.tx(tenantId, async (q) => {
    const r = (await q('SELECT credentials FROM break_glass'))[0];
    if (!r) throw new ApiError(409, 'conflict', 'the break-glass account is not provisioned');
    const creds = [...(r.credentials as Credential[]).filter((x) => x.credential_id !== c.credential_id), { credential_id: c.credential_id, public_key_spki: c.public_key_spki, sign_count: 0, label: c.label ?? 'hardware key' }].slice(-5);
    await q('UPDATE break_glass SET credentials = $1', [JSON.stringify(creds)]);
    await pgConfigStore(q, tenantId).appendAudit({ actor: { type: 'user', id: by, role: 'owner', via: 'fleet' }, action: 'break_glass.credential_added', category: 'identity', target: BREAK_GLASS_USER, subject: tenantId, tenant_id: tenantId, after: { severity: 'CRITICAL', credential_id_sha256: sha256(c.credential_id), at: now } });
  });
}

/** Step 1 of a login: a single-use challenge, valid two minutes. Even asking is audited. */
export async function challenge(db: Db, tenantId: string, cfg: BreakGlassConfig, now: number): Promise<{ challenge_id: string; challenge: string; rp_id: string; allow_credentials: string[]; expires_at: number }> {
  if (!cfg.enabled) throw new ApiError(403, 'forbidden', 'the break-glass account is switched off');
  return db.tx(tenantId, async (q) => {
    const bg = (await q('SELECT credentials FROM break_glass'))[0];
    if (!bg) throw new ApiError(404, 'not_found', 'the break-glass account is not provisioned');
    const ch = b64u(randomBytes(32)), id = randomToken('bgc_', 18);
    await q('INSERT INTO auth_states (state, data, created_at) VALUES ($1,$2,$3)', [sha256(id), { kind: 'break_glass', tenant: tenantId, challenge: ch }, now]);
    await pgConfigStore(q, tenantId).appendAudit({ actor: SYS, action: 'break_glass.challenge_issued', category: 'identity', target: BREAK_GLASS_USER, subject: tenantId, tenant_id: tenantId, after: { severity: 'CRITICAL' } });
    return { challenge_id: id, challenge: ch, rp_id: cfg.rp_id, allow_credentials: (bg.credentials as Credential[]).map((c) => c.credential_id), expires_at: now + CHALLENGE_TTL_MS };
  });
}

/** Step 2: recovery secret + hardware-key assertion. Returns the session token (shown once) or throws; both outcomes are CRITICAL-audited and alerted. */
export async function login(db: Db, tenantId: string, cfg: BreakGlassConfig, req: { challenge_id: string; secret: string; assertion: Assertion; remote?: string }, now: number, alert: Alert): Promise<{ token: string; expires_in: number }> {
  const fail = async (reason: string, status = 401): Promise<never> => {
    await db.tx(tenantId, async (q) => {
      const row = (await q('UPDATE break_glass SET failures = failures + 1, locked_until = CASE WHEN failures + 1 >= $1 THEN $2 ELSE locked_until END RETURNING failures', [cfg.max_failures, now + cfg.lockout_minutes * 60_000]))[0];
      await pgConfigStore(q, tenantId).appendAudit({ actor: SYS, action: 'break_glass.failed', category: 'identity', target: BREAK_GLASS_USER, subject: tenantId, tenant_id: tenantId, reason, after: { severity: 'CRITICAL', remote: req.remote ?? null, failures: row ? Number(row.failures) : null } });
      alert({ severity: 'CRITICAL', title: 'Failed break-glass sign-in attempt', detail: `${reason}${req.remote ? ` from ${req.remote}` : ''}. Owners: ${(await ownerContacts(q)).join(', ') || 'none on record'}.`, tenant_id: tenantId });
    }).catch(() => {});
    throw new ApiError(status, 'unauthenticated', 'break-glass sign-in refused');
  };
  if (!cfg.enabled) return fail('break-glass is switched off', 403);
  const st = (await db.tx('', (q) => q<{ data: any; created_at: number }>('DELETE FROM auth_states WHERE state = $1 RETURNING data, created_at', [sha256(req.challenge_id)])))[0];
  if (!st || st.data?.kind !== 'break_glass' || st.data.tenant !== tenantId || now - Number(st.created_at) > CHALLENGE_TTL_MS) return fail('challenge missing, expired or already used');
  const bg = (await db.tx(tenantId, (q) => q('SELECT * FROM break_glass')))[0];
  if (!bg) return fail('not provisioned');
  if (bg.locked_until != null && Number(bg.locked_until) > now) return fail('account locked after repeated failures', 423);
  const creds = bg.credentials as Credential[];
  const cred = creds.find((c) => c.credential_id === req.assertion.credential_id);
  // both factors are always evaluated: the response does not reveal which one was wrong
  const secretOk = await argon2idVerify(String(req.secret).slice(0, 200), bg.secret_hash);
  const wa = cred ? verifyAssertion(cred, req.assertion, { challenge: st.data.challenge, origin: cfg.origin, rp_id: cfg.rp_id }) : { ok: false as const, reason: 'unknown credential' };
  if (!secretOk || !wa.ok) return fail(!secretOk ? 'recovery secret wrong' : `hardware key check failed: ${(wa as { reason: string }).reason}`);
  return db.tx(tenantId, async (q) => {
    const next = creds.map((c) => (c.credential_id === cred!.credential_id ? { ...c, sign_count: wa.sign_count } : c));
    await q('UPDATE break_glass SET credentials = $1, failures = 0, locked_until = NULL, last_used_at = $2', [JSON.stringify(next), now]);
    await q('UPDATE users SET disabled = false, updated_at = $2 WHERE user_id = $1', [BREAK_GLASS_USER, now]); // unseal for this session only
    const s = await createSession(q, { user_id: BREAK_GLASS_USER, groups: [], now, lifetime_s: cfg.session_minutes * 60, step_up: true });
    await pgConfigStore(q, tenantId).appendAudit({ actor: { type: 'user', id: BREAK_GLASS_USER, role: 'owner', via: 'break_glass' }, action: 'break_glass.used', category: 'identity', target: BREAK_GLASS_USER, subject: tenantId, tenant_id: tenantId,
      reason: 'break-glass sign-in', after: { severity: 'CRITICAL', remote: req.remote ?? null, session_minutes: cfg.session_minutes } });
    alert({ severity: 'CRITICAL', title: 'Break-glass account used', detail: `The break-glass account signed in${req.remote ? ` from ${req.remote}` : ''}. Owners: ${(await ownerContacts(q)).join(', ') || 'none on record'}.`, tenant_id: tenantId });
    return { token: s.token, expires_in: s.expires_in };
  });
}

/** Maintenance: seal the account again once no break-glass session is live. Returns true when it sealed. */
export async function reseal(db: Db, tenantId: string, now: number): Promise<boolean> {
  return db.tx(tenantId, async (q) => {
    const live = (await q('SELECT 1 FROM console_sessions WHERE user_id = $1 AND revoked_at IS NULL AND expires_at > $2', [BREAK_GLASS_USER, now]))[0];
    if (live) return false;
    const r = await q('UPDATE users SET disabled = true, updated_at = $2 WHERE user_id = $1 AND NOT disabled RETURNING user_id', [BREAK_GLASS_USER, now]);
    if (!r[0]) return false;
    await pgConfigStore(q, tenantId).appendAudit({ actor: SYS, action: 'break_glass.sealed', category: 'identity', target: BREAK_GLASS_USER, subject: tenantId, tenant_id: tenantId, after: { severity: 'INFO' } });
    return true;
  });
}
