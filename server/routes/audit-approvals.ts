// Audit read/verify/export (item 28 server copy) and the approvals inbox (item 3 on the server).
import { createHash, randomBytes, sign } from 'node:crypto';
import { GENESIS_HASH, type AuditEntry } from '../../src/core/schema.ts';
import { entryHash } from '../../src/storage/audit.ts';
import { signEnvelopeWith } from '../../src/fleet/envelope.ts';
import { ApiError, notFound, reply, type Ctx, type Handler, type Principal } from '../app.ts';
import type { Tenancy } from '../tenancy.ts';
import type { Q } from '../db.ts';
import { touchDevice } from './devices.ts';
import type { Config } from '../../src/core/config.ts';
import type { Severity } from '../../src/core/schema.ts';
import { approverMetrics, approverTiers, approversAt, escalationSchedule, levelAt, matchesApprover } from '../../src/gate/tiers.ts';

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

/** Routing for one approval (item 3): tiers from the first approvers and the tenant's config, the level reached on un-paused time, who may decide now. */
export function routing(r: Record<string, any>, cfg: Config['approvals'], now: number) {
  const tiers = approverTiers(cfg, r.doc.approvers ?? [], false);
  const sched = escalationSchedule(cfg, r.severity as Severity);
  const pending = r.status === 'pending' && now < Number(r.expires_at);
  const level = sched && r.status === 'pending' ? Math.max(Number(r.escalation_level), levelAt(sched, now - Number(r.created_at) - Number(r.paused_ms ?? 0))) : Number(r.escalation_level);
  const delegated: string[] = r.delegated_to ?? [];
  const nextAt = sched && pending && level < sched.max_level ? Number(r.created_at) + Number(r.paused_ms ?? 0) + (level + 1) * sched.step_ms : null;
  return { tiers, level, approvers_now: approversAt(tiers, level, delegated), delegated, tier_count: tiers.length, next_escalation_at: nextAt };
}

export function approvalView(r: Record<string, any>, now: number, cfg?: Config['approvals']) {
  const status = r.status === 'pending' && now >= Number(r.expires_at) ? 'expired' : r.status;
  const rt = cfg ? routing(r, cfg, now) : { level: Number(r.escalation_level), approvers_now: r.doc.approvers ?? [], delegated: r.delegated_to ?? [], tier_count: 1, next_escalation_at: null };
  return {
    ...r.doc, expires_at: Number(r.expires_at), device_id: r.device_id, status, approver: r.approver, channel: r.channel, reason: r.reason, asked_info: r.asked_info,
    escalation_level: rt.level, created_at: Number(r.created_at), decided_at: r.decided_at == null ? null : Number(r.decided_at),
    approvers_now: rt.approvers_now, delegated_to: rt.delegated, tier_count: rt.tier_count, next_escalation_at: rt.next_escalation_at,
  };
}

/** Owners and admins may always decide (break-glass); everyone else must match a tier up to the current level, or a delegation. */
function mayDecide(p: Principal, specs: string[]): boolean {
  if (p.kind !== 'user') return false;
  if (p.roles.some((r) => r === 'owner' || r === 'admin')) return true;
  const who = { id: p.user_id, roles: p.roles as string[], groups: p.groups };
  return specs.some((a) => matchesApprover(a, who));
}

/** Maintenance sweep: moves unanswered approvals up the tiers (one audit entry and one stream event per step). */
export async function escalateDue(q: Q, store: { appendAudit: (e: any) => unknown }, cfg: Config['approvals'], now: number, tenant: string, publish?: (t: string, topic: string, d: unknown) => void) {
  for (const r of await q(`SELECT * FROM approvals WHERE status = 'pending' AND expires_at > $1`, [now])) {
    const rt = routing(r, cfg, now);
    if (rt.level <= Number(r.escalation_level)) continue;
    const won = (await q(`UPDATE approvals SET escalation_level = $2 WHERE approval_id = $1 AND status = 'pending' AND escalation_level < $2 RETURNING approval_id`, [r.approval_id, rt.level]))[0];
    if (!won) continue;
    await store.appendAudit({ actor: { type: 'system', id: 'maintenance', role: null, via: 'fleet' }, action: 'approval.escalated', category: 'protection', target: r.approval_id, subject: r.device_id, tenant_id: tenant, after: { severity: r.severity, escalation_level: rt.level, notified: rt.approvers_now } });
    publish?.(tenant, 'approvals', { approval_id: r.approval_id, device_id: r.device_id, status: 'pending', escalation_level: rt.level });
  }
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
    const cfg = await ctx.store.getSettings();
    if (!mayDecide(p, routing(row, cfg.approvals, now).approvers_now)) throw new ApiError(403, 'forbidden', 'you are not one of the approvers for this request');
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
    return approvalView(won, now, cfg.approvals);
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
      return reply(202, approvalView(row, now, (await ctx.store.getSettings()).approvals));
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
      const acfg = (await ctx.store.getSettings()).approvals;
      const items = rows.slice(0, limit).filter((r) => principal.kind !== 'user' || principal.roles.some((x) => x !== 'approver') || mayDecide(principal, routing(r, acfg, now).approvers_now));
      const last = rows[limit - 1];
      return { items: items.map((r) => approvalView(r, now, acfg)), next_cursor: rows.length > limit && last ? Buffer.from(`${last.created_at}|${last.approval_id}`).toString('base64url') : null };
    },
    async getApproval(ctx) { return approvalView(await load(ctx), ctx.app.now(), (await ctx.store.getSettings()).approvals); },
    approve(ctx) { return decide(ctx, ctx.body.scope === 'session' ? 'allow_session' : 'allow_once', ctx.body.reason ?? null); },
    deny(ctx) { return decide(ctx, 'deny', ctx.body.reason); },
    async askInfo(ctx) {
      const p = ctx.principal as Extract<Principal, { kind: 'user' }>;
      const row = await load(ctx);
      const now = ctx.app.now();
      if (row.status !== 'pending' || now >= Number(row.expires_at)) throw new ApiError(409, 'conflict', `already ${row.status}`);
      const acfg = (await ctx.store.getSettings()).approvals;
      if (!mayDecide(p, routing(row, acfg, now).approvers_now)) throw new ApiError(403, 'forbidden', 'you are not one of the approvers for this request');
      const asked = [...row.asked_info, { question: ctx.body.question, asked_by: p.user_id, at: now, answer: null }];
      // the countdown pauses once, for up to 10 minutes
      const ext = row.asked_info.length === 0 ? APPROVAL_PAUSE_MS : 0;
      const r = (await ctx.q('UPDATE approvals SET asked_info = $2, expires_at = expires_at + $3, paused_ms = paused_ms + $3 WHERE approval_id = $1 AND status = $4 RETURNING *', [row.approval_id, JSON.stringify(asked), ext, 'pending']))[0];
      if (!r) throw new ApiError(409, 'conflict', 'already decided');
      await ctx.audit({ action: 'approval.info_requested', category: 'protection', target: row.approval_id, subject: row.device_id });
      ctx.afterCommit(() => ctx.app.services.publish?.(p.tenant_id, 'approvals', { approval_id: row.approval_id, device_id: row.device_id, status: 'pending', asked_info: true }));
      return approvalView(r, now, acfg);
    },
    async delegateApproval(ctx) {
      const p = ctx.principal as Extract<Principal, { kind: 'user' }>;
      const row = await load(ctx);
      const now = ctx.app.now();
      const acfg = (await ctx.store.getSettings()).approvals;
      if (row.status !== 'pending' || now >= Number(row.expires_at)) throw new ApiError(409, 'conflict', `already ${row.status === 'pending' ? 'expired' : row.status}`);
      if (!mayDecide(p, routing(row, acfg, now).approvers_now)) throw new ApiError(403, 'forbidden', 'only a current approver can delegate this request');
      const to: string = ctx.body.to;
      if (to.startsWith('user:') && !(await ctx.q('SELECT 1 FROM users WHERE user_id = $1 AND NOT disabled', [to.slice(5)])).length) throw new ApiError(422, 'validation_failed', 'no such user in this tenant');
      if (to.startsWith('role:') && !['approver', 'responder', 'admin', 'owner'].includes(to.slice(5))) throw new ApiError(422, 'validation_failed', 'only the approver, responder, admin and owner roles can be delegated to');
      const have: string[] = row.delegated_to ?? [];
      const r = (await ctx.q(`UPDATE approvals SET delegated_to = $2 WHERE approval_id = $1 AND status = 'pending' RETURNING *`, [row.approval_id, JSON.stringify([...new Set([...have, to])])]))[0];
      if (!r) throw new ApiError(409, 'conflict', 'already decided');
      await ctx.audit({ action: 'approval.delegated', category: 'protection', target: row.approval_id, subject: row.device_id, reason: ctx.body.reason, after: { to, by: p.user_id } });
      ctx.afterCommit(() => ctx.app.services.publish?.(p.tenant_id, 'approvals', { approval_id: row.approval_id, device_id: row.device_id, status: 'pending', delegated_to: to }));
      return approvalView(r, now, acfg);
    },
    async approvalMetrics(ctx) {
      const now = ctx.app.now();
      const from = ctx.query.from ?? now - 30 * 86_400_000, to = ctx.query.to ?? now;
      const rows = await ctx.q('SELECT status, approver, created_at, decided_at, expires_at, escalation_level FROM approvals WHERE created_at >= $1 AND created_at <= $2', [from, to]);
      return approverMetrics(rows.map((r) => ({ created_at: Number(r.created_at), decided_at: r.decided_at == null ? null : Number(r.decided_at), approver: r.approver, escalation_level: Number(r.escalation_level), status: r.status === 'pending' && now >= Number(r.expires_at) ? 'expired' : r.status })));
    },
  };
}
