// Consent records shipped by managed devices (items 77, 78; WSC-30): stored append-only, linked into the tenant audit
// chain, read by owner, admin and auditor. Escalations, backups and legal holds have no producer on this server yet
// (the engine ships consents only), so those routes still answer 503 `unavailable`.
// ponytail: the device signature is stored as shipped; the server keeps certificate fingerprints, not device public keys,
// so it does not verify it. Verify against the enrolled device key when the enrolment stores one.
import { ApiError, deviceVisibility, reply, type Handler, type Principal } from '../app.ts';
import { decodeCursor, encodeCursor } from '../storage/pg-event-store.ts';
import { canonical } from '../../src/storage/audit.ts';
import { touchDevice } from './devices.ts';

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
