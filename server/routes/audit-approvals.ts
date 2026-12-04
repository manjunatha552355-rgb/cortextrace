// Audit read/verify/export (item 28 server copy) and the approvals inbox (item 3 on the server).
import { createHash, randomBytes, sign } from 'node:crypto';
import { GENESIS_HASH, type AuditEntry } from '../../src/core/schema.ts';
import { entryHash } from '../../src/storage/audit.ts';
import { signEnvelopeWith } from '../../src/fleet/envelope.ts';
import { ApiError, notFound, reply, type Ctx, type Handler, type Principal } from '../app.ts';
import type { Tenancy } from '../tenancy.ts';
import type { Q } from '../db.ts';
import { touchDevice } from './devices.ts';

// ---------- audit ----------
export async function verifyChain(q: Q) {
  const rows = await q<{ entry: AuditEntry }>('SELECT entry FROM audit_log ORDER BY seq');
  const problems: { code: string; seq: number | null; message: string }[] = [];
  let prev = GENESIS_HASH;
  let expect = 1;
  for (const { entry: e } of rows) {
    if (e.seq !== expect) { problems.push({ code: 'chain_gap', seq: e.seq, message: `expected seq ${expect}` }); expect = e.seq; }
    if (e.prev_hash !== prev) problems.push({ code: 'prev_hash_mismatch', seq: e.seq, message: 'entry does not continue the previous hash' });
    const { hash, ...body } = e;
    if (entryHash(body) !== hash) problems.push({ code: 'hash_mismatch', seq: e.seq, message: 'entry content does not match its hash' });
    prev = hash; expect++;
  }
  return { ok: problems.length === 0, checked: rows.length, head_seq: rows.at(-1)?.entry.seq ?? 0, head_hash: prev, first_bad_seq: problems[0]?.seq ?? null, problems: problems.slice(0, 100) };
}

export function auditHandlers(d: { tenancy: Tenancy }): Record<string, Handler> {
  return {
    async listAudit(ctx) {
      const q = ctx.query;
      const r = await ctx.store.listAudit({ actor: q.actor, action: q.action, category: q.category, subject: q.device ?? q.subject, cursor: q.cursor ? Number(q.cursor) : undefined, limit: q.limit ?? 100 });
      return { items: r.entries, next_cursor: r.next_cursor == null ? null : String(r.next_cursor) };
    },
    async verifyAudit(ctx) {
      if (ctx.body.device_id) throw notFound('no audit chain has been shipped for this device');
      const r = await verifyChain(ctx.q);
      await ctx.audit({ action: 'audit.verified', category: 'system', target: 'server', after: { ok: r.ok, checked: r.checked } });
      return r;
    },
    async exportAudit(ctx) {
      const rows = await ctx.q<{ entry: AuditEntry }>('SELECT entry FROM audit_log WHERE ts >= $1 AND ts <= $2 ORDER BY seq', [ctx.query.from, ctx.query.to]);
      const lines = rows.map((r) => JSON.stringify(r.entry));
      const key = await d.tenancy.signingKey(ctx.q, ctx.principal.tenant_id);
      const digest = createHash('sha256').update(lines.join('\n')).digest('hex');
      // the trailer signs the digest of every line above it
      const trailer = { type: 'signature', key_id: key.key_id, alg: 'Ed25519', count: lines.length, sha256: digest, head_hash: rows.at(-1)?.entry.hash ?? GENESIS_HASH,
        signature: (await key.sign(Buffer.from(`cortextrace/audit_export/v1\n${digest}`))).toString('base64') };
      await ctx.audit({ action: 'audit.exported', category: 'system', target: 'server', after: { from: ctx.query.from, to: ctx.query.to, count: lines.length } });
      ctx.raw = { status: 200, headers: { 'content-type': 'application/x-ndjson', 'cache-control': 'no-store' }, body: `${[...lines, JSON.stringify(trailer)].join('\n')}\n` };
      return null;
    },
  };
}

// ---------- approvals ----------
const SEV_RANK = ['INFO', 'LOW', 'MEDIUM', 'HIGH', 'CRITICAL'];
export const APPROVAL_PAUSE_MS = 10 * 60_000;

export function approvalView(r: Record<string, any>, now: number) {
  const status = r.status === 'pending' && now >= Number(r.expires_at) ? 'expired' : r.status;
  return {
    ...r.doc, expires_at: Number(r.expires_at), device_id: r.device_id, status, approver: r.approver, channel: r.channel, reason: r.reason, asked_info: r.asked_info,
    escalation_level: r.escalation_level, created_at: Number(r.created_at), decided_at: r.decided_at == null ? null : Number(r.decided_at),
  };
}

/** doc.approvers names who may decide ("user id", "role:<role>", "group:<g>"); owners and admins always may. Empty: any approver role. */
function mayDecide(p: Principal, approvers: string[]): boolean {
  if (p.kind !== 'user') return false;
  if (!approvers.length || p.roles.some((r) => r === 'owner' || r === 'admin')) return true;
  return approvers.some((a) => a === p.user_id || a === `user:${p.user_id}` || (a.startsWith('role:') && p.roles.includes(a.slice(5) as never)) || (a.startsWith('group:') && p.groups.includes(a.slice(6))));
}

export function approvalHandlers(d: { tenancy: Tenancy }): Record<string, Handler> {
  const load = async (ctx: Ctx) => {
    const r = (await ctx.q('SELECT * FROM approvals WHERE approval_id = $1', [ctx.params.id]))[0];
    if (!r) throw notFound('approval not found');
    return r;
  };
  async function decide(ctx: Ctx, verdict: 'allow_once' | 'allow_session' | 'deny', reason: string | null) {
    const p = ctx.principal as Extract<Principal, { kind: 'user' }>;
    const row = await load(ctx);
    const now = ctx.app.now();
    if (row.status !== 'pending') throw new ApiError(409, 'conflict', `already ${row.status}`);
    if (now >= Number(row.expires_at)) throw new ApiError(409, 'conflict', 'this approval has expired');
    if (!mayDecide(p, row.doc.approvers ?? [])) throw new ApiError(403, 'forbidden', 'you are not one of the approvers for this request');
    const cfg = await ctx.store.getSettings();
    const high = SEV_RANK.indexOf(row.severity) >= SEV_RANK.indexOf('HIGH');
    if (verdict !== 'deny' && high && !reason?.trim()) throw new ApiError(422, 'validation_failed', 'a reason is required to approve a HIGH or CRITICAL action');
    // self-approval follows the tenant setting (managed default: low_only)
    if (verdict !== 'deny' && row.doc.user_id && row.doc.user_id === p.user_id) {
      const sa = cfg.approvals.self_approval;
      if (sa === 'none' || (sa === 'low_only' && SEV_RANK.indexOf(row.severity) > SEV_RANK.indexOf('LOW'))) throw new ApiError(403, 'forbidden', 'you cannot approve your own request; another approver must decide');
    }
    // first write wins (a concurrent decision from Slack, mobile or another admin gets 409)
    const won = (await ctx.q(`UPDATE approvals SET status = $2, approver = $3, channel = 'console', reason = $4, decided_at = $5 WHERE approval_id = $1 AND status = 'pending' RETURNING *`,
      [row.approval_id, verdict === 'deny' ? 'denied' : 'approved', p.user_id, reason, now]))[0];
    if (!won) throw new ApiError(409, 'conflict', 'someone else decided first');
    const key = await d.tenancy.signingKey(ctx.q, p.tenant_id);
    const env = await signEnvelopeWith('approval_verdict', { approval_id: row.approval_id, device_id: row.device_id, tenant_id: p.tenant_id, verdict, approver: p.user_id, reason, decided_at: now, expires_at: now + 600_000, nonce: randomBytes(16).toString('hex') }, key);
    await ctx.q(`INSERT INTO device_messages (device_id, kind, ref_id, envelope, created_at, expires_at) VALUES ($1,'approval_verdict',$2,$3,$4,$5)`, [row.device_id, row.approval_id, JSON.stringify(env), now, now + 600_000]);
    await ctx.audit({ action: `approval.${verdict === 'deny' ? 'denied' : 'approved'}`, category: 'protection', target: row.approval_id, subject: row.device_id, reason, after: { verdict, severity: row.severity } });
    return approvalView(won, now);
  }
  return {
    async forwardApproval(ctx) {
      const p = ctx.principal as Extract<Principal, { kind: 'device' }>;
      const b = ctx.body;
      const now = ctx.app.now();
      await touchDevice(ctx.q, p.device_id, now);
      const { expires_at: _x, ...doc } = b;
      // the device may not claim another user's request: identity comes from the certificate's device
      await ctx.q(`INSERT INTO approvals (approval_id, device_id, doc, severity, status, created_at, expires_at) VALUES ($1,$2,$3,$4,'pending',$5,$6) ON CONFLICT (tenant_id, approval_id) DO NOTHING`,
        [b.approval_id, p.device_id, doc, b.severity, now, b.expires_at]);
      const row = (await ctx.q('SELECT * FROM approvals WHERE approval_id = $1', [b.approval_id]))[0]!;
      if (row.device_id !== p.device_id) throw new ApiError(409, 'conflict', 'approval id belongs to another device');
      ctx.afterCommit(() => ctx.app.services.publish?.(p.tenant_id, 'approvals', { approval_id: b.approval_id, device_id: p.device_id, severity: b.severity, status: 'pending' }));
      return reply(202, approvalView(row, now));
    },
    async listApprovals(ctx) {
      const q = ctx.query;
      const now = ctx.app.now();
      const p: unknown[] = [];
      const w: string[] = [];
      const add = (sql: string, v: unknown) => { p.push(v); w.push(sql.replace('?', `$${p.length}`)); };
      if (q.status === 'expired') { w.push(`status = 'pending'`); add('expires_at <= ?', now); }
      else if (q.status === 'pending') { w.push(`status = 'pending'`); add('expires_at > ?', now); }
      else if (q.status) add('status = ?', q.status);
      if (q.device) add('device_id = ?', q.device);
      if (q.severity) add('severity = ?', q.severity);
      if (q.cursor) { const [t, id] = Buffer.from(q.cursor, 'base64url').toString().split('|'); p.push(Number(t), id); w.push(`(created_at, approval_id) < ($${p.length - 1}, $${p.length})`); }
      const limit = q.limit ?? 100;
      p.push(limit + 1);
      const rows = await ctx.q(`SELECT * FROM approvals ${w.length ? `WHERE ${w.join(' AND ')}` : ''} ORDER BY created_at DESC, approval_id DESC LIMIT $${p.length}`, p);
      const principal = ctx.principal;
      // approvers see what they may decide; owners, admins and responders see the whole inbox
      const items = rows.slice(0, limit).filter((r) => principal.kind !== 'user' || principal.roles.some((x) => x !== 'approver') || mayDecide(principal, r.doc.approvers ?? []));
      const last = rows[limit - 1];
      return { items: items.map((r) => approvalView(r, now)), next_cursor: rows.length > limit && last ? Buffer.from(`${last.created_at}|${last.approval_id}`).toString('base64url') : null };
    },
    async getApproval(ctx) { return approvalView(await load(ctx), ctx.app.now()); },
    approve(ctx) { return decide(ctx, ctx.body.scope === 'session' ? 'allow_session' : 'allow_once', ctx.body.reason ?? null); },
    deny(ctx) { return decide(ctx, 'deny', ctx.body.reason); },
    async askInfo(ctx) {
      const p = ctx.principal as Extract<Principal, { kind: 'user' }>;
      const row = await load(ctx);
      const now = ctx.app.now();
      if (row.status !== 'pending' || now >= Number(row.expires_at)) throw new ApiError(409, 'conflict', `already ${row.status}`);
      if (!mayDecide(p, row.doc.approvers ?? [])) throw new ApiError(403, 'forbidden', 'you are not one of the approvers for this request');
      const asked = [...row.asked_info, { question: ctx.body.question, asked_by: p.user_id, at: now, answer: null }];
      // the countdown pauses once, for up to 10 minutes
      const ext = row.asked_info.length === 0 ? APPROVAL_PAUSE_MS : 0;
      const r = (await ctx.q('UPDATE approvals SET asked_info = $2, expires_at = expires_at + $3 WHERE approval_id = $1 AND status = $4 RETURNING *', [row.approval_id, JSON.stringify(asked), ext, 'pending']))[0];
      if (!r) throw new ApiError(409, 'conflict', 'already decided');
      await ctx.audit({ action: 'approval.info_requested', category: 'protection', target: row.approval_id, subject: row.device_id });
      ctx.afterCommit(() => ctx.app.services.publish?.(p.tenant_id, 'approvals', { approval_id: row.approval_id, device_id: row.device_id, status: 'pending', asked_info: true }));
      return approvalView(r, now);
    },
  };
}
