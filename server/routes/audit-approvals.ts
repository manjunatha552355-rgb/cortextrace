// Audit read/verify/export (item 28 server copy) and the approvals inbox (item 3 on the server).
import { createHash, createHmac, randomBytes, sign, timingSafeEqual } from 'node:crypto';
import { GENESIS_HASH, type AuditEntry } from '../../src/core/schema.ts';
import { entryHash } from '../../src/storage/audit.ts';
import { signEnvelopeWith } from '../../src/fleet/envelope.ts';
import { refuse } from './governance.ts';
import { signatureOk } from './consent.ts';
import { CALLBACK_TYPES } from '../../src/contracts/fleet.ts';
import { ApiError, deviceVisibility, notFound, reply, type Ctx, type Handler, type Principal } from '../app.ts';
import type { Tenancy } from '../tenancy.ts';
import type { Q } from '../db.ts';
import { touchDevice } from './devices.ts';
import type { Config } from '../../src/core/config.ts';
import type { Severity } from '../../src/core/schema.ts';
import { approverMetrics, approverTiers, approversAt, escalationSchedule, levelAt, matchesApprover } from '../../src/gate/tiers.ts';

// ---------- audit ----------
/** The tenant's own chain, or with `deviceId` the copy of the chain that device shipped. */
export async function verifyChain(q: Q, deviceId?: string) {
  const rows = deviceId ? await q<{ entry: AuditEntry }>('SELECT entry FROM device_audit WHERE device_id = $1 ORDER BY seq', [deviceId]) : await q<{ entry: AuditEntry }>('SELECT entry FROM audit_log ORDER BY seq');
  const problems: { code: string; seq: number | null; message: string }[] = [];
  // a device enrolled after its own retention cut ships from the cut on: its copy starts there
  const first = deviceId ? rows[0]?.entry : undefined;
  let prev: string = first?.prev_hash ?? GENESIS_HASH;
  let expect = first?.seq ?? 1;
  for (const { entry: e } of rows) {
    if (e.seq !== expect) { problems.push({ code: 'chain_gap', seq: e.seq, message: `expected seq ${expect}` }); expect = e.seq; }
    if (e.prev_hash !== prev) problems.push({ code: 'prev_hash_mismatch', seq: e.seq, message: 'entry does not continue the previous hash' });
    const { hash, ...body } = e;
    if (entryHash(body) !== hash) problems.push({ code: 'hash_mismatch', seq: e.seq, message: 'entry content does not match its hash' });
    prev = hash; expect++;
  }
  return { ok: problems.length === 0, checked: rows.length, head_seq: rows.at(-1)?.entry.seq ?? 0, head_hash: prev, first_bad_seq: problems[0]?.seq ?? null, problems: problems.slice(0, 100) };
}

/** 404 unless this device has shipped a chain and the caller may see the device. */
async function shippedChain(ctx: Ctx, deviceId: string) {
  const p: unknown[] = [deviceId];
  const vis = deviceVisibility(ctx.principal, p, 'd');
  if (!(await ctx.q(`SELECT 1 FROM device_audit a JOIN devices d USING (tenant_id, device_id) WHERE a.device_id = $1 AND ${vis} LIMIT 1`, p)).length) throw notFound('no audit chain has been shipped for this device');
}
async function deviceAudit(ctx: Ctx, f: Record<string, any>) {
  await shippedChain(ctx, f.device);
  const p: unknown[] = [f.device];
  const w = ['device_id = $1'];
  const add = (sql: string, v: unknown) => { p.push(v); w.push(sql.replace('?', `$${p.length}`)); };
  if (f.actor) add(`entry->'actor'->>'id' = ?`, f.actor);
  for (const k of ['action', 'category', 'subject'] as const) if (f[k]) add(`entry->>'${k}' = ?`, f[k]);
  if (f.cursor) { if (!/^\d{1,15}$/.test(f.cursor)) throw new ApiError(400, 'bad_request', 'invalid cursor'); add('seq < ?', Number(f.cursor)); }
  const limit = f.limit ?? 100;
  p.push(limit + 1);
  const rows = await ctx.q<{ entry: AuditEntry }>(`SELECT entry FROM device_audit WHERE ${w.join(' AND ')} ORDER BY seq DESC LIMIT $${p.length}`, p);
  return { items: rows.slice(0, limit).map((r) => r.entry), next_cursor: rows.length > limit ? String(rows[limit - 1]!.entry.seq) : null };
}

export function auditHandlers(d: { tenancy: Tenancy }): Record<string, Handler> {
  return {
    /**
     * Item 28: the device's own chain arrives in segments. Each must be intact, signed by the governance key the device
     * pinned, and continue the copy held here, so history edited or cut on the device is noticed. Entries the server already
     * has are compared, not stored again (a device that lost its cursor ships from the start).
     */
    async shipAuditSegment(ctx) {
      const p = ctx.principal as Extract<Principal, { kind: 'device' }>;
      const b = ctx.body as { prev_hash: string; entries: AuditEntry[]; head_signature: string };
      await touchDevice(ctx.q, p.device_id, ctx.app.now());
      const pem = (await ctx.q<{ governance_key_pem: string | null }>('SELECT governance_key_pem FROM devices WHERE device_id = $1', [p.device_id]))[0]?.governance_key_pem;
      if (!pem) return refuse(ctx, 409, 'conflict', 'this device has not pinned a governance key yet; register it first');
      const flag = `device_audit_broken:${p.device_id}`;
      const first = b.entries[0]!, last = b.entries.at(-1)!;
      const reject = async (why: string, message: string, status = 409) => {
        // the device retries on every poll: one audit entry and one alert per kind of failure
        if ((await ctx.store.kvGet(flag)) !== why) {
          await ctx.store.kvSet(flag, why);
          await ctx.audit({ actor: { type: 'device', id: p.device_id, role: null, via: 'fleet' }, action: 'device.audit_rejected', category: 'protection', target: p.device_id, subject: p.device_id, after: { reason: why, first_seq: first.seq, last_seq: last.seq, severity: 'CRITICAL' } });
          ctx.app.alert({ severity: 'CRITICAL', title: 'Device audit log does not continue the server copy', detail: `${p.device_id}: ${message}`, tenant_id: p.tenant_id });
        }
        return refuse(ctx, status, status === 403 ? 'forbidden' : 'conflict', message);
      };
      if (!signatureOk(`${last.seq}:${last.hash}`, b.head_signature, pem)) return reject('signature_invalid', 'the segment signature does not verify against the key this device pinned', 403);
      let prev = b.prev_hash, seq = first.seq;
      for (const e of b.entries) {
        const { hash, ...body } = e;
        if (e.seq !== seq || e.prev_hash !== prev || entryHash(body) !== hash) return reject('segment_invalid', `entry ${e.seq} does not link to the one before it`);
        prev = hash; seq++;
      }
      const head = (await ctx.q<{ seq: number; hash: string }>('SELECT seq, hash FROM device_audit WHERE device_id = $1 ORDER BY seq DESC LIMIT 1', [p.device_id]))[0];
      const headSeq = head ? Number(head.seq) : 0;
      if (!head) {
        if (first.seq === 1 && b.prev_hash !== GENESIS_HASH) return reject('segment_invalid', 'the first entry does not start a chain');
        await ctx.audit({ actor: { type: 'device', id: p.device_id, role: null, via: 'fleet' }, action: 'device.audit_started', category: 'protection', target: p.device_id, subject: p.device_id, after: { from_seq: first.seq } });
      } else if (first.seq > headSeq) {
        if (first.seq !== headSeq + 1) return reject('gap', `the server has entries up to ${headSeq}; this segment starts at ${first.seq}`);
        if (b.prev_hash !== head.hash) return reject('history_changed', `entry ${headSeq} on the device is not the one it shipped earlier`);
      } else {
        const sent = new Map(b.entries.map((e) => [e.seq, e.hash]));
        for (const r of await ctx.q<{ seq: number; hash: string }>('SELECT seq, hash FROM device_audit WHERE device_id = $1 AND seq BETWEEN $2 AND $3 ORDER BY seq', [p.device_id, first.seq, last.seq]))
          if (sent.get(Number(r.seq)) !== r.hash) return reject('history_changed', `entry ${Number(r.seq)} on the device is not the one it shipped earlier`);
      }
      const fresh = b.entries.filter((e) => e.seq > headSeq);
      if (fresh.length) await ctx.q(`INSERT INTO device_audit (device_id, seq, ts, entry, hash, received_at) SELECT $1, (e->>'seq')::bigint, (e->>'ts')::bigint, e, e->>'hash', $3 FROM jsonb_array_elements($2::jsonb) e`, [p.device_id, JSON.stringify(fresh), ctx.app.now()]);
      if (await ctx.store.kvGet(flag)) await ctx.store.kvSet(flag, '');
      return { acknowledged_seq: Math.max(headSeq, last.seq), head_hash: last.seq > headSeq ? last.hash : head!.hash };
    },
    async listAudit(ctx) {
      const q = ctx.query;
      if (q.device) return deviceAudit(ctx, q);
      const r = await ctx.store.listAudit({ actor: q.actor, action: q.action, category: q.category, subject: q.subject, cursor: q.cursor ? Number(q.cursor) : undefined, limit: q.limit ?? 100 });
      return { items: r.entries, next_cursor: r.next_cursor == null ? null : String(r.next_cursor) };
    },
    async verifyAudit(ctx) {
      const device = ctx.body.device_id as string | null;
      if (device) await shippedChain(ctx, device);
      const r = await verifyChain(ctx.q, device ?? undefined);
      await ctx.audit({ action: 'audit.verified', category: 'system', target: device ?? 'server', after: { ok: r.ok, checked: r.checked } });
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
// ---------- provider callbacks, relayed to the device that holds the provider's secret ----------
const CALLBACK_TTL_MS = 5 * 60_000; // the replay window of every provider signature
const CALLBACK_MAX_BYTES = 256 * 1024, CALLBACK_QUEUE = 100;
/** what the device needs to check the signature; nothing else of the request is kept */
const CALLBACK_HEADERS = ['content-type', 'authorization', 'x-slack-signature', 'x-slack-request-timestamp', 'x-hub-signature', 'x-cortextrace-signature', 'x-cortextrace-timestamp'];
const callbackKey = (ctx: Ctx, tenant: string, device: string) => createHmac('sha256', ctx.app.services.callbackSecret).update(`${tenant}|${device}`).digest('hex');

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
    async syncApproval(ctx) {
      const p = ctx.principal as Extract<Principal, { kind: 'device' }>;
      const row = (await ctx.q('SELECT * FROM approvals WHERE approval_id = $1 AND device_id = $2 FOR UPDATE', [ctx.params.id, p.device_id]))[0];
      if (!row) throw notFound('approval not found');
      const b = ctx.body, now = ctx.app.now();
      let changed = false;
      if (row.status === 'pending') {
        const asked = row.asked_info as { question: string; asked_by: string; at: number; answer: string | null }[];
        const waiting = asked.length > 0 && asked.every((q) => q.answer === null);
        const next = asked.map((q) => ({ ...q, answer: q.answer ?? b.answers.find((x: { at: number }) => x.at === q.at)?.answer ?? null }));
        if (next.some((q, i) => q.answer !== asked[i]!.answer)) {
          // the first answer ends the pause early, as it does on the device
          const left = waiting ? Math.max(0, APPROVAL_PAUSE_MS - (now - asked[0]!.at)) : 0;
          await ctx.q('UPDATE approvals SET asked_info = $2, expires_at = expires_at - $3, paused_ms = paused_ms - $3 WHERE approval_id = $1', [row.approval_id, JSON.stringify(next), left]);
          changed = true;
        }
        if (b.status !== 'pending') {
          await ctx.q('UPDATE approvals SET status = $2, approver = $3, channel = $4, reason = $5, decided_at = $6 WHERE approval_id = $1', [row.approval_id, b.status, b.approver, b.channel, b.reason, now]);
          await ctx.audit({ action: `approval.${b.status}`, category: 'protection', target: row.approval_id, subject: p.device_id, reason: b.reason, after: { on_device: true, approver: b.approver, channel: b.channel, severity: row.severity } });
          changed = true;
        }
      } else if (b.status !== 'pending' && b.status !== row.status) {
        // someone on the device (or its timeout) was first: the console's decision never took effect there
        await ctx.audit({ action: 'approval.verdict_not_applied', category: 'protection', target: row.approval_id, subject: p.device_id, after: { server: row.status, device: b.status, approver: b.approver, channel: b.channel } });
      }
      const r = changed ? (await ctx.q('SELECT * FROM approvals WHERE approval_id = $1', [row.approval_id]))[0]! : row;
      if (changed) ctx.afterCommit(() => ctx.app.services.publish?.(p.tenant_id, 'approvals', { approval_id: r.approval_id, device_id: p.device_id, severity: r.severity, status: r.status }));
      return approvalView(r, now, (await ctx.store.getSettings()).approvals);
    },
    async getDeviceCallbacks(ctx) {
      const p = ctx.principal as Extract<Principal, { kind: 'device' }>;
      const rows = await ctx.q(`SELECT seq, envelope FROM device_messages WHERE device_id = $1 AND kind = 'callback' AND seq > $2 AND expires_at > $3 ORDER BY seq LIMIT ${CALLBACK_QUEUE}`, [p.device_id, ctx.query.after, ctx.app.now()]);
      const open = await ctx.q(`SELECT approval_id, asked_info FROM approvals WHERE device_id = $1 AND status = 'pending' AND expires_at > $2 AND asked_info <> '[]'::jsonb LIMIT 200`, [p.device_id, ctx.app.now()]);
      const questions = open.flatMap((r) => (r.asked_info as { question: string; asked_by: string; at: number; answer: string | null }[]).filter((x) => x.answer === null).map((x) => ({ approval_id: r.approval_id, question: x.question, asked_by: x.asked_by, at: x.at })));
      const qs = new URLSearchParams({ tenant: p.tenant_id, device: p.device_id, key: callbackKey(ctx, p.tenant_id, p.device_id) });
      return { url: `${new URL(ctx.app.config.public_url).origin}/v2/integrations/{type}/callback?${qs}`, items: rows.map((r) => ({ ...r.envelope, seq: Number(r.seq) })), questions };
    },
    async integrationCallback(ctx) {
      ctx.app.rateLimit(`callback:${ctx.req.remote}`, 600);
      const { tenant, device, key, channel } = ctx.query;
      // the key is checked before anything is read or written: without it this route cannot be used to reach a device
      if (!(CALLBACK_TYPES as readonly string[]).includes(ctx.params.type!) || !timingSafeEqual(createHash('sha256').update(key).digest(), createHash('sha256').update(callbackKey(ctx, tenant, device)).digest())) throw notFound('no such callback');
      ctx.app.rateLimit(`callback:${device}`, 120);
      if (ctx.req.body.length > CALLBACK_MAX_BYTES) throw new ApiError(413, 'payload_too_large', 'callback body too large');
      const now = ctx.app.now();
      const headers = Object.fromEntries(CALLBACK_HEADERS.flatMap((h) => { const v = ctx.req.headers[h]; return typeof v === 'string' ? [[h, v.slice(0, 8192)]] : []; }));
      const msg = { type: ctx.params.type, channel_id: channel ?? null, headers, body_b64: Buffer.from(ctx.req.body).toString('base64'), received_at: now };
      await ctx.tx(tenant, async (q) => {
        const ok = (await q<{ n: number }>(`SELECT (SELECT count(*) FROM device_messages m WHERE m.device_id = d.device_id AND m.kind = 'callback' AND m.expires_at > $2)::int AS n FROM devices d WHERE d.device_id = $1 AND d.status = 'active'`, [device, now]))[0];
        if (!ok) throw notFound('no such callback');
        if (ok.n >= CALLBACK_QUEUE) throw new ApiError(429, 'rate_limited', 'too many callbacks waiting for this device');
        await q(`INSERT INTO device_messages (device_id, kind, ref_id, envelope, created_at, expires_at) VALUES ($1,'callback',$2,$3,$4,$5)`, [device, randomBytes(8).toString('hex'), JSON.stringify(msg), now, now + CALLBACK_TTL_MS]);
      });
      return {};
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
