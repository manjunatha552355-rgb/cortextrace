// Consent records shipped by managed devices (items 77, 78; WSC-30): stored append-only, linked into the tenant audit
// chain, read by owner, admin and auditor. Escalations, backups and legal holds have no producer on this server yet
// (the engine ships consents only), so those routes still answer 503 `unavailable`.
// The device signature (Ed25519 over canonical(record without device_signature)) is verified against the governance key
// the device pinned (registerGovernanceKey, WSC-31); a record with no pinned key, or a signature that does not verify, is
// refused with an audit entry. The mTLS key lives in the OS keystore and is never exported, so it is not the signing key.
import { verify, createPublicKey } from 'node:crypto';
import { ApiError, deviceVisibility, reply, type Handler, type Principal } from '../app.ts';
import { refuse } from './governance.ts';
import { decodeCursor, encodeCursor } from '../storage/pg-event-store.ts';
import { canonical } from '../../src/storage/audit.ts';
import { touchDevice } from './devices.ts';

const signatureOk = (msg: string, sigB64: string, pem: string) => { try { return verify(null, Buffer.from(msg), createPublicKey(pem), Buffer.from(sigB64, 'base64')); } catch { return false; } };
const view = (r: Record<string, any>) => ({ ...r.record, device_id: r.device_id, audit_seq: Number(r.audit_seq), received_at: Number(r.received_at) });

export const consentHandlers: Record<string, Handler> = {
  async shipConsent(ctx) {
    const p = ctx.principal as Extract<Principal, { kind: 'device' }>;
    const b = ctx.body;
    const now = ctx.app.now();
    await touchDevice(ctx.q, p.device_id, now);
    const found = async () => (await ctx.q('SELECT * FROM consents WHERE consent_id = $1 AND status = $2', [b.consent_id, b.status]))[0];
    const had = await found();
    if (had) {
      // the same record again (outbox retry) is accepted as is; another device or other content under the same id is a conflict
      if (had.device_id !== p.device_id || canonical(had.record) !== canonical(b)) throw new ApiError(409, 'conflict', 'a different consent record exists for this id and status');
      return reply(201, view(had));
    }
    const dev = (await ctx.q<{ governance_key_pem: string | null }>('SELECT governance_key_pem FROM devices WHERE device_id = $1', [p.device_id]))[0];
    const { device_signature, ...unsigned } = b;
    const bad = !dev?.governance_key_pem ? 'governance_key_missing' : !signatureOk(canonical(unsigned), device_signature, dev.governance_key_pem) ? 'signature_invalid' : null;
    if (bad) {
      await ctx.audit({ actor: { type: 'device', id: p.device_id, role: null, via: 'fleet' }, action: 'consent.rejected', category: 'consent', target: b.consent_id, subject: b.user_id, after: { reason: bad, status: b.status, severity: 'HIGH' } });
      return bad === 'signature_invalid' ? refuse(ctx, 403, 'forbidden', 'the consent record signature does not verify against the key this device pinned') : refuse(ctx, 409, 'conflict', 'this device has not pinned a governance key yet; register it first');
    }
    const audit = await ctx.store.appendAudit({
      actor: { type: 'device', id: p.device_id, role: null, via: 'fleet' }, action: `consent.${b.status}`, category: 'consent', target: b.consent_id, subject: b.user_id, tenant_id: p.tenant_id, request_id: ctx.request_id,
      after: { notice_version: b.notice_version, notice_sha256: b.notice_sha256, status: b.status, choices: b.choices, method: b.method },
    });
    await ctx.q('INSERT INTO consents (consent_id, status, device_id, user_id, notice_version, record, audit_seq, received_at) VALUES ($1,$2,$3,$4,$5,$6,$7,$8)',
      [b.consent_id, b.status, p.device_id, b.user_id, b.notice_version, JSON.stringify(b), audit.seq, now]);
    return reply(201, view((await found())!));
  },

  async listConsents(ctx) {
    const q = ctx.query;
    const p: unknown[] = [];
    const w: string[] = [];
    const add = (sql: string, v: unknown) => { p.push(v); w.push(sql.replace('?', `$${p.length}`)); };
    if (q.user) add('c.user_id = ?', q.user);
    if (q.device) add('c.device_id = ?', q.device);
    if (q.status) add('c.status = ?', q.status);
    if (q.notice_version) add('c.notice_version = ?', q.notice_version);
    const vis = deviceVisibility(ctx.principal, p, 'd');
    if (vis !== 'true') w.push(`c.device_id IN (SELECT d.device_id FROM devices d WHERE ${vis})`);
    const cur = (() => { try { return decodeCursor(q.cursor); } catch { throw new ApiError(400, 'bad_request', 'invalid cursor'); } })();
    if (cur) { p.push(cur[0], cur[1]); w.push(`(c.received_at, c.consent_id) < ($${p.length - 1}, $${p.length})`); }
    const limit = q.limit ?? 100;
    p.push(limit + 1);
    const rows = await ctx.q(`SELECT c.* FROM consents c ${w.length ? `WHERE ${w.join(' AND ')}` : ''} ORDER BY c.received_at DESC, c.consent_id DESC LIMIT $${p.length}`, p);
    const last = rows[limit - 1];
    return { items: rows.slice(0, limit).map(view), next_cursor: rows.length > limit && last ? encodeCursor(Number(last.received_at), last.consent_id) : null };
  },
};
