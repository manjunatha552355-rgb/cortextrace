// Fleet commands: kill, lock, wipe, isolate, release (items 4, 69, 70 server side).
// Rules: a command is signed per device with the tenant key; two-person types and fleet-wide kills above 10 devices wait for a
// second approver who is not the issuer; critical types need step-up (route flag) and a typed confirmation; wipes have a
// 10-minute cancel window during which they are not delivered. Control reaches devices only over the mTLS device channel.
import { randomBytes } from 'node:crypto';
import { CRITICAL_COMMANDS, TWO_PERSON_COMMANDS, type CommandType } from '../../src/contracts/fleet.ts';
import { signEnvelopeWith } from '../../src/fleet/envelope.ts';
import { ApiError, notFound, deviceVisibility, reply, type Ctx, type Handler } from '../app.ts';
import { randomId } from '../crypto.ts';
import type { Tenancy } from '../tenancy.ts';
import type { Q } from '../db.ts';
import { touchDevice } from './devices.ts';

export const FLEET_APPROVAL_THRESHOLD = 10;
export const CANCEL_WINDOW_MS = 10 * 60_000;
const WIPES: readonly CommandType[] = ['wipe_selective', 'wipe_full_mdm'];
const TERMINAL = new Set(['applied', 'failed', 'rejected', 'expired']);

async function counts(q: Q, id: string, total: number) {
  const r = await q<{ status: string; n: number }>('SELECT status, count(*)::int AS n FROM command_results WHERE command_id = $1 GROUP BY status', [id]);
  const n = (s: string[]) => r.filter((x) => s.includes(x.status)).reduce((a, x) => a + x.n, 0);
  const applied = n(['applied']), failed = n(['failed', 'rejected', 'expired']);
  return { total, applied, failed, pending: Math.max(0, total - applied - failed) };
}

export async function commandView(q: Q, row: Record<string, any>, now: number) {
  const devices = await counts(q, row.command_id, (row.device_ids as string[]).length);
  let status = row.status as string;
  if (['queued', 'delivering'].includes(status) && now >= Number(row.expires_at) && devices.pending > 0) status = 'expired';
  if (['queued', 'delivering'].includes(status) && devices.pending === 0) status = 'done';
  return {
    command_id: row.command_id, type: row.type, selector: row.selector, reason: row.reason, params: row.params, issued_by: row.issued_by, second_approver: row.second_approver, approved_by: row.approved_by,
    status, created_at: Number(row.created_at), expires_at: Number(row.expires_at), cancel_until: row.cancel_until == null ? null : Number(row.cancel_until), devices,
  };
}

/** Signs one envelope per device and queues it. Wipes are held back until the cancel window ends. */
async function queueMessages(q: Q, tenancy: Tenancy, tenantId: string, row: Record<string, any>, approvedBy: string | null, now: number) {
  const key = await tenancy.signingKey(q, tenantId);
  const visibleAt = WIPES.includes(row.type) ? now + CANCEL_WINDOW_MS : now;
  const sel = row.selector as Record<string, string[]>;
  const ids = row.device_ids as string[];
  for (let i = 0; i < ids.length; i += 200) {
    const chunk = ids.slice(i, i + 200);
    const p: unknown[] = [];
    // one envelope per device; signed concurrently because an external signer (KMS) answers over the network
    const envs = await Promise.all(chunk.map((deviceId) => signEnvelopeWith('command', {
      command_id: row.command_id, tenant_id: tenantId, type: row.type, device_ids: [deviceId], device_tags: [], session_ids: sel.session_ids ?? [], agent_types: sel.agent_types ?? [],
      params: row.params, issued_by: row.issued_by, approved_by: approvedBy, reason: row.reason, issued_at: now, expires_at: Number(row.expires_at), nonce: randomBytes(16).toString('hex'),
    }, key)));
    const values = chunk.map((deviceId, i) => {
      p.push(deviceId, 'command', row.command_id, JSON.stringify(envs[i]), visibleAt, row.expires_at);
      const b = p.length - 6;
      return `($${b + 1},$${b + 2},$${b + 3},$${b + 4},$${b + 5},$${b + 6})`;
    });
    await q(`INSERT INTO device_messages (device_id, kind, ref_id, envelope, created_at, expires_at) VALUES ${values.join(',')}`, p);
  }
}

export async function createCommand(ctx: Ctx, sel: Record<string, any>, b: Record<string, any>) {
  const p = ctx.principal;
  if (p.kind !== 'user' && p.kind !== 'api_key') throw new ApiError(403, 'forbidden', 'not allowed');
  const cfg = await ctx.store.getSettings();
  const now = ctx.app.now();
  // target resolution (device visibility applies: a group-scoped responder reaches only its groups)
  const params: unknown[] = [];
  const vis = deviceVisibility(p, params);
  const conds: string[] = [];
  const add = (sql: string, v: unknown) => { params.push(v); conds.push(sql.replace('?', `$${params.length}`)); };
  if (sel.device_ids?.length) add('d.device_id = ANY(?)', sel.device_ids);
  if (sel.device_tags?.length) { params.push(sel.device_tags); conds.push('d.tags ?| $' + params.length + '::text[]'); }
  if (sel.groups?.length) { params.push(sel.groups); conds.push('d.groups ?| $' + params.length + '::text[]'); }
  const devs = await ctx.q<{ device_id: string; hostname: string }>(`SELECT d.device_id, d.hostname FROM devices d WHERE ${vis} AND d.status NOT IN ('revoked','retired') ${conds.length ? `AND (${conds.join(' OR ')})` : ''} ORDER BY d.device_id`, params);
  if (!devs.length) throw notFound('no matching devices');
  const type = b.type as CommandType;
  if (b.second_approver) {
    if (b.second_approver === (p.kind === 'user' ? p.user_id : p.id)) throw new ApiError(422, 'validation_failed', 'the second approver must be a different person');
    const ok = await ctx.q('SELECT 1 FROM users WHERE user_id = $1 AND NOT disabled', [b.second_approver]);
    if (!ok.length) throw new ApiError(422, 'validation_failed', 'second_approver is not a user of this tenant');
  }
  // typed confirmation (item 4: the device name or the number of devices)
  const need = CRITICAL_COMMANDS.includes(type) || devs.length > FLEET_APPROVAL_THRESHOLD;
  if (need) {
    const want = devs.length === 1 ? devs[0]!.hostname : String(devs.length);
    if (b.typed_confirmation !== want) throw new ApiError(422, 'typed_confirmation_mismatch', devs.length === 1 ? 'type the device name to confirm' : `type the number of devices (${devs.length}) to confirm`);
  }
  const fleetKill = type === 'kill' && devs.length > FLEET_APPROVAL_THRESHOLD && cfg.kill.fleet_requires_second_approver;
  const needsApproval = TWO_PERSON_COMMANDS.includes(type) || fleetKill;
  const expires = now + (b.expires_in_s ?? (type === 'kill' ? 86_400 : 7 * 86_400)) * 1000;
  const row: Record<string, any> = {
    command_id: randomId('cmd_'), type, selector: Object.fromEntries(Object.entries(sel).filter(([, v]) => Array.isArray(v) && v.length)), reason: b.reason, params: b.params ?? {},
    issued_by: p.kind === 'user' ? p.user_id : p.id, second_approver: b.second_approver ?? null, approved_by: null, needs_approval: needsApproval,
    status: needsApproval ? 'pending_approval' : 'queued', created_at: now, expires_at: expires, cancel_until: WIPES.includes(type) ? now + CANCEL_WINDOW_MS : null, device_ids: devs.map((d) => d.device_id),
  };
  await ctx.q(`INSERT INTO commands (command_id, type, selector, reason, params, issued_by, second_approver, approved_by, needs_approval, status, created_at, expires_at, cancel_until, device_ids)
    VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14)`, [row.command_id, row.type, row.selector, row.reason, row.params, row.issued_by, row.second_approver, null, needsApproval, row.status, now, expires, row.cancel_until, JSON.stringify(row.device_ids)]);
  if (!needsApproval) await queueMessages(ctx.q, ctx.app.services.tenancy, p.tenant_id, row, null, now);
  await ctx.audit({ action: `command.${type}.issued`, category: 'protection', target: row.command_id, subject: type, reason: b.reason, after: { devices: devs.length, status: row.status, selector: row.selector, second_approver: row.second_approver, expires_at: expires } });
  return reply(202, await commandView(ctx.q, row, now));
}

export function commandHandlers(): Record<string, Handler> {
  const load = async (ctx: Ctx) => {
    const r = (await ctx.q('SELECT * FROM commands WHERE command_id = $1', [ctx.params.id]))[0];
    if (!r) throw notFound('command not found');
    return r;
  };
  return {
    createCommand(ctx) { return createCommand(ctx, ctx.body.selector, ctx.body); },
    async createDeviceAction(ctx) { return createCommand(ctx, { device_ids: [ctx.params.id!] }, ctx.body); },
    async getCommand(ctx) { return commandView(ctx.q, await load(ctx), ctx.app.now()); },
    async listCommandResults(ctx) {
      await load(ctx);
      const limit = ctx.query.limit ?? 100;
      const rows = await ctx.q('SELECT * FROM command_results WHERE command_id = $1 AND device_id > $2 ORDER BY device_id LIMIT $3', [ctx.params.id, ctx.query.cursor ?? '', limit + 1]);
      return { items: rows.slice(0, limit).map((r) => ({ device_id: r.device_id, status: r.status, detail: r.detail, at: Number(r.at) })), next_cursor: rows.length > limit ? rows[limit - 1]!.device_id : null };
    },
    async approveCommand(ctx) {
      const p = ctx.principal as Extract<Ctx['principal'], { kind: 'user' }>;
      const row = await load(ctx);
      if (row.status !== 'pending_approval') throw new ApiError(409, 'conflict', `this command is ${row.status}`);
      if (row.issued_by === p.user_id) throw new ApiError(403, 'second_approver_required', 'the issuer cannot approve their own command');
      if (row.second_approver && row.second_approver !== p.user_id) throw new ApiError(403, 'forbidden', 'this command names a different second approver');
      const now = ctx.app.now();
      if (now >= Number(row.expires_at)) throw new ApiError(409, 'conflict', 'this command has expired');
      // first write wins: the status guard in the UPDATE settles a race
      const won = await ctx.q(`UPDATE commands SET status = 'queued', approved_by = $2, cancel_until = CASE WHEN cancel_until IS NULL THEN NULL ELSE $3::bigint END WHERE command_id = $1 AND status = 'pending_approval' RETURNING *`, [row.command_id, p.user_id, now + CANCEL_WINDOW_MS]);
      if (!won[0]) throw new ApiError(409, 'conflict', 'this command was already decided');
      await queueMessages(ctx.q, ctx.app.services.tenancy, p.tenant_id, won[0], p.user_id, now);
      await ctx.audit({ action: 'command.approved', category: 'protection', target: row.command_id, subject: row.type, reason: ctx.body.reason, after: { issued_by: row.issued_by } });
      return commandView(ctx.q, won[0], now);
    },
    async cancelCommand(ctx) {
      const row = await load(ctx);
      const now = ctx.app.now();
      if (!['pending_approval', 'queued', 'delivering'].includes(row.status)) throw new ApiError(409, 'conflict', `this command is ${row.status}`);
      if (row.cancel_until != null && row.status !== 'pending_approval' && now >= Number(row.cancel_until)) throw new ApiError(409, 'conflict', 'the 10-minute cancel window has passed');
      const done = (await ctx.q('SELECT count(*)::int AS n FROM command_results WHERE command_id = $1 AND status = $2', [row.command_id, 'applied']))[0]!.n;
      if (done && !WIPES.includes(row.type)) throw new ApiError(409, 'conflict', 'devices have already applied this command');
      await ctx.q(`UPDATE commands SET status = 'cancelled' WHERE command_id = $1`, [row.command_id]);
      await ctx.q(`DELETE FROM device_messages WHERE kind = 'command' AND ref_id = $1`, [row.command_id]);
      await ctx.audit({ action: 'command.cancelled', category: 'protection', target: row.command_id, subject: row.type, reason: ctx.body.reason });
      return commandView(ctx.q, { ...row, status: 'cancelled' }, now);
    },

    // ---------- device channel ----------
    async getDeviceCommands(ctx) {
      const p = ctx.principal as Extract<Ctx['principal'], { kind: 'device' }>;
      const now = ctx.app.now();
      await touchDevice(ctx.q, p.device_id, now);
      // commands stay until this device reports a terminal result; verdicts until they expire (the device dedupes by id)
      const rows = await ctx.q(`SELECT m.envelope FROM device_messages m WHERE m.device_id = $1 AND m.kind <> 'callback' AND m.created_at <= $2 AND m.expires_at > $2
        AND NOT (m.kind = 'command' AND EXISTS (SELECT 1 FROM command_results r WHERE r.command_id = m.ref_id AND r.device_id = m.device_id AND r.status IN ('applied','failed','rejected','expired')))
        ORDER BY m.seq LIMIT 100`, [p.device_id, now]);
      return { commands: rows.map((r) => r.envelope) };
    },
    async reportCommandResult(ctx) {
      const p = ctx.principal as Extract<Ctx['principal'], { kind: 'device' }>;
      const row = await load(ctx);
      if (!(row.device_ids as string[]).includes(p.device_id)) throw notFound('command not found');
      const now = ctx.app.now();
      const prev = (await ctx.q('SELECT status FROM command_results WHERE command_id = $1 AND device_id = $2', [row.command_id, p.device_id]))[0];
      if (prev && TERMINAL.has(prev.status)) return null; // terminal results are final (at-least-once delivery, idempotent report)
      const r = ctx.body;
      await ctx.q(`INSERT INTO command_results (command_id, device_id, status, detail, at) VALUES ($1,$2,$3,$4,$5)
        ON CONFLICT (tenant_id, command_id, device_id) DO UPDATE SET status = EXCLUDED.status, detail = EXCLUDED.detail, at = EXCLUDED.at`, [row.command_id, p.device_id, r.status, r.detail, r.at]);
      if (r.status === 'applied') {
        const iso = row.type === 'isolate' ? 'isolated' : row.type === 'release' ? 'none' : null;
        if (iso) await ctx.q('UPDATE devices SET isolation_state = $2, updated_at = $3 WHERE device_id = $1', [p.device_id, iso, now]);
      }
      const c = await counts(ctx.q, row.command_id, (row.device_ids as string[]).length);
      await ctx.q('UPDATE commands SET status = $2 WHERE command_id = $1 AND status IN (\'queued\',\'delivering\')', [row.command_id, c.pending === 0 ? 'done' : 'delivering']);
      await ctx.audit({ action: `command.${row.type}.${r.status}`, category: 'protection', target: row.command_id, subject: p.device_id, after: { detail: r.detail } });
      return null;
    },
  };
}
