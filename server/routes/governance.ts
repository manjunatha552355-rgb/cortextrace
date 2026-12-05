// Governance records on the fleet server (items 77, 79, 81; WSC-31, WSC-32): the pinned device governance key,
// escalations (kept as the device raised them, then owned by the server: acknowledgement, resolution, SLA), backup runs
// shipped by devices, and legal holds with the retention rules they pause. Every change is audited; nothing is deleted.
// The server does not restore backups or resolve IdP managers: the restore drill needs an isolated environment (still
// 503 on POST /v2/backups/verify) and the manager comes from the identity connector on the device (item 25).
import { createHash, createPublicKey, verify } from 'node:crypto';
import { ApiError, deviceVisibility, notFound, reply, type Ctx, type Handler, type Principal } from '../app.ts';
import type { Q } from '../db.ts';
import { randomId } from '../crypto.ts';
import { decodeCursor, encodeCursor } from '../storage/pg-event-store.ts';
import { restoreDrill } from '../backup.ts';
import { touchDevice } from './devices.ts';

type Device = Extract<Principal, { kind: 'device' }>;

/** A response with an error status that still commits the request's transaction (audit entries of a refusal must survive). */
export const refuse = (ctx: Ctx, status: number, code: string, message: string) => reply(status, { error: { code, message, request_id: ctx.request_id } });

export const spkiFingerprint = (pem: string): string | null => {
  try {
    const k = createPublicKey(pem);
    return k.asymmetricKeyType === 'ed25519' ? createHash('sha256').update(k.export({ format: 'der', type: 'spki' })).digest('hex') : null;
  } catch { return null; }
};

/** What retention must not delete: any active hold on an incident pauses everything (incident data lives in the shared event store), others name users and devices. */
export async function activeHolds(q: Q): Promise<{ all: boolean; users: string[]; devices: string[]; any: boolean }> {
  const rows = await q<{ scope: { users?: string[]; devices?: string[]; incidents?: string[] } }>('SELECT scope FROM legal_holds WHERE released_at IS NULL');
  return {
    any: rows.length > 0, all: rows.some((r) => !!r.scope.incidents?.length),
    users: [...new Set(rows.flatMap((r) => r.scope.users ?? []))], devices: [...new Set(rows.flatMap((r) => r.scope.devices ?? []))],
  };
}
/** SQL condition for rows that may be deleted (events table): `$a` and `$b` are the placeholders of the held users and devices. */
export const notHeld = (a: number, b: number) => `NOT (COALESCE(user_id = ANY($${a}), false) OR COALESCE(device_id = ANY($${b}), false))`;

const escView = (r: Record<string, any>) => ({
  escalation_id: r.escalation_id, trigger: r.trigger, user_id: r.user_id, device_id: r.device_id, notified: r.notified, status: r.status, acknowledged_by: r.acknowledged_by,
  resolution: r.resolution, created_at: Number(r.created_at), resolved_at: r.resolved_at == null ? null : Number(r.resolved_at), sla_due_at: Number(r.sla_due_at),
});
const backupView = (r: Record<string, any>) => ({ backup_id: r.backup_id, type: r.type, started_at: Number(r.started_at), finished_at: r.finished_at == null ? null : Number(r.finished_at), size: Number(r.size), location: r.location, status: r.status, verified: !!r.verified });
const holdView = (r: Record<string, any>) => ({ hold_id: r.hold_id, scope: r.scope, reason: r.reason, created_by: r.created_by, created_at: Number(r.created_at), released_at: r.released_at == null ? null : Number(r.released_at) });

const page = <T>(rows: Record<string, any>[], limit: number, view: (r: Record<string, any>) => T, at: string, id: string) => {
  const last = rows[limit - 1];
  return { items: rows.slice(0, limit).map(view), next_cursor: rows.length > limit && last ? encodeCursor(Number(last[at]), last[id]) : null };
};
const cursorOf = (c: string | undefined) => { try { return decodeCursor(c); } catch { throw new ApiError(400, 'bad_request', 'invalid cursor'); } };
const user = (ctx: Ctx) => { if (ctx.principal.kind !== 'user') throw new ApiError(403, 'forbidden', 'this route needs a signed-in person'); return ctx.principal; };

export const governanceHandlers: Record<string, Handler> = {
  async registerGovernanceKey(ctx) {
    const p = ctx.principal as Device;
    const fp = spkiFingerprint(ctx.body.public_key_pem);
    if (!fp) throw new ApiError(422, 'validation_failed', 'public_key_pem must be an Ed25519 public key');
    await touchDevice(ctx.q, p.device_id, ctx.app.now());
    const cur = (await ctx.q<{ governance_key_fp: string | null }>('SELECT governance_key_fp FROM devices WHERE device_id = $1', [p.device_id]))[0];
    if (cur?.governance_key_fp === fp) return { fingerprint: fp };
    const actor = { type: 'device' as const, id: p.device_id, role: null, via: 'fleet' };
    if (cur?.governance_key_fp) {
      await ctx.audit({ actor, action: 'device.governance_key_mismatch', category: 'identity', target: p.device_id, subject: p.device_id, after: { pinned: cur.governance_key_fp, offered: fp, severity: 'HIGH' } });
      ctx.app.alert({ severity: 'HIGH', title: 'Device offered a different governance key', detail: `${p.device_id} is pinned to another key; its records are not accepted until an administrator re-enrols it`, tenant_id: p.tenant_id });
      return refuse(ctx, 409, 'conflict', 'this device is already pinned to another governance key');
    }
    await ctx.q('UPDATE devices SET governance_key_pem = $2, governance_key_fp = $3, governance_key_at = $4 WHERE device_id = $1', [p.device_id, ctx.body.public_key_pem, fp, ctx.app.now()]);
    await ctx.audit({ actor, action: 'device.governance_key_pinned', category: 'identity', target: p.device_id, subject: p.device_id, after: { fingerprint: fp } });
    return { fingerprint: fp };
  },

  /**
   * Key rotation (WSC-33): the device proves it still holds the pinned key by having it sign the new one. Without that proof
   * (a stolen certificate, a cloned device) the key stays and the attempt is audited. Earlier keys are kept in
   * `governance_key_history` for the record only: a leaked old key must not go on signing, so the device re-signs what it still has queued.
   */
  async rotateGovernanceKey(ctx) {
    const p = ctx.principal as Device;
    const b = ctx.body;
    const actor = { type: 'device' as const, id: p.device_id, role: null, via: 'fleet' };
    const fp = spkiFingerprint(b.new_public_key_pem);
    if (!fp) throw new ApiError(422, 'validation_failed', 'new_public_key_pem must be an Ed25519 public key');
    await touchDevice(ctx.q, p.device_id, ctx.app.now());
    const cur = (await ctx.q<{ governance_key_pem: string | null; governance_key_fp: string | null; governance_key_history: string[] }>('SELECT governance_key_pem, governance_key_fp, governance_key_history FROM devices WHERE device_id = $1', [p.device_id]))[0];
    if (!cur?.governance_key_pem) return refuse(ctx, 409, 'conflict', 'no governance key is pinned for this device yet: register one first');
    if (cur.governance_key_fp === fp) return { fingerprint: fp }; // a retry of a rotation that already happened
    let ok = false;
    try { ok = verify(null, Buffer.from(`rotate-governance-key:${fp}`), createPublicKey(cur.governance_key_pem), Buffer.from(b.signature_by_old_key, 'base64')); } catch { ok = false; }
    if (!ok) {
      await ctx.audit({ actor, action: 'device.governance_key_rotation_refused', category: 'identity', target: p.device_id, subject: p.device_id, after: { pinned: cur.governance_key_fp, offered: fp, reason: 'the new key is not signed by the pinned key', severity: 'HIGH' } });
      ctx.app.alert({ severity: 'HIGH', title: 'Governance key rotation refused', detail: `${p.device_id} offered a new key without proof of the pinned one`, tenant_id: p.tenant_id });
      return refuse(ctx, 403, 'forbidden', 'rotation needs the new key signed by the key currently pinned for this device');
    }
    await ctx.q('UPDATE devices SET governance_key_pem = $2, governance_key_fp = $3, governance_key_at = $4, governance_key_history = $5 WHERE device_id = $1',
      [p.device_id, b.new_public_key_pem, fp, ctx.app.now(), JSON.stringify([...cur.governance_key_history, cur.governance_key_pem])]);
    await ctx.audit({ actor, action: 'device.governance_key_rotated', category: 'identity', target: p.device_id, subject: p.device_id, after: { from: cur.governance_key_fp, to: fp } });
    return { fingerprint: fp };
  },

  // ---------- escalations (item 79) ----------
  async shipEscalation(ctx) {
    const p = ctx.principal as Device;
    const b = ctx.body;
    // identity comes from the certificate, never from the payload (the engine's install id is not the fleet device id)
    await touchDevice(ctx.q, p.device_id, ctx.app.now());
    const cur = (await ctx.q('SELECT * FROM escalations WHERE escalation_id = $1', [b.escalation_id]))[0];
    if (cur) {
      // the server owns the workflow; the only thing a device may still do is close an escalation because the person consented again
      if (b.status === 'resolved' && b.resolution === 're_consented' && cur.status !== 'resolved' && cur.device_id === p.device_id) {
        await ctx.q(`UPDATE escalations SET status = 'resolved', resolution = 're_consented', resolved_at = $2, note = 'consent given again' WHERE escalation_id = $1`, [b.escalation_id, b.resolved_at ?? ctx.app.now()]);
        await ctx.audit({ actor: { type: 'device', id: p.device_id, role: null, via: 'fleet' }, action: 'escalation.resolved', category: 'protection', target: b.escalation_id, subject: b.user_id,
          before: { status: cur.status }, after: { status: 'resolved', resolution: 're_consented' }, links: { escalation_id: b.escalation_id } });
      }
      return reply(201, escView((await ctx.q('SELECT * FROM escalations WHERE escalation_id = $1', [b.escalation_id]))[0]!));
    }
    await ctx.q(`INSERT INTO escalations (escalation_id, trigger, user_id, device_id, notified, status, acknowledged_by, resolution, created_at, resolved_at, sla_due_at, caused_by, flags, group_count)
      VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14)`, [b.escalation_id, b.trigger, b.user_id, p.device_id, JSON.stringify(b.notified), b.status, b.acknowledged_by, b.resolution, b.created_at, b.resolved_at, b.sla_due_at, b.caused_by, JSON.stringify(b.flags), b.group_count]);
    await ctx.audit({ actor: { type: 'device', id: p.device_id, role: null, via: 'fleet' }, action: 'escalation.created', category: 'protection', target: b.escalation_id, subject: b.user_id,
      after: { trigger: b.trigger, notified: b.notified, flags: b.flags, caused_by: b.caused_by }, links: { escalation_id: b.escalation_id } });
    return reply(201, escView((await ctx.q('SELECT * FROM escalations WHERE escalation_id = $1', [b.escalation_id]))[0]!));
  },
  async listEscalations(ctx) {
    const q = ctx.query;
    const p: unknown[] = [];
    const w: string[] = [];
    if (q.status) { p.push(q.status); w.push(`e.status = $${p.length}`); }
    const vis = deviceVisibility(ctx.principal, p, 'd');
    if (vis !== 'true') w.push(`e.device_id IN (SELECT d.device_id FROM devices d WHERE ${vis})`);
    const cur = cursorOf(q.cursor);
    if (cur) { p.push(cur[0], cur[1]); w.push(`(e.created_at, e.escalation_id) < ($${p.length - 1}, $${p.length})`); }
    const limit = q.limit ?? 100;
    p.push(limit + 1);
    const rows = await ctx.q(`SELECT e.* FROM escalations e ${w.length ? `WHERE ${w.join(' AND ')}` : ''} ORDER BY e.created_at DESC, e.escalation_id DESC LIMIT $${p.length}`, p);
    return page(rows, limit, escView, 'created_at', 'escalation_id');
  },
  async acknowledgeEscalation(ctx) {
    const u = user(ctx);
    const r = (await ctx.q(`UPDATE escalations SET status = 'acknowledged', acknowledged_by = $2, note = $3 WHERE escalation_id = $1 AND status = 'open' RETURNING *`, [ctx.params.id, u.user_id, ctx.body.note ?? null]))[0];
    if (!r) {
      if (!(await ctx.q('SELECT 1 FROM escalations WHERE escalation_id = $1', [ctx.params.id]))[0]) throw notFound('escalation not found');
      throw new ApiError(409, 'conflict', 'escalation is not open');
    }
    await ctx.audit({ action: 'escalation.acknowledged', category: 'protection', target: r.escalation_id, subject: r.user_id, before: { status: 'open' }, after: { status: 'acknowledged' }, reason: ctx.body.note ?? null, links: { escalation_id: r.escalation_id } });
    return escView(r);
  },
  async resolveEscalation(ctx) {
    const u = user(ctx);
    const b = ctx.body;
    const now = ctx.app.now();
    if (b.resolution === 'exception_granted' && !(b.exception_expires_at && b.exception_expires_at > now)) throw new ApiError(422, 'validation_failed', 'an exception needs an expiry in the future');
    const cur = (await ctx.q('SELECT * FROM escalations WHERE escalation_id = $1', [ctx.params.id]))[0];
    if (!cur) throw notFound('escalation not found');
    if (cur.status === 'resolved') throw new ApiError(409, 'conflict', 'escalation is already resolved');
    const r = (await ctx.q(`UPDATE escalations SET status = 'resolved', resolution = $2, note = $3, resolved_at = $4, exception_expires_at = $5, acknowledged_by = COALESCE(acknowledged_by, $6) WHERE escalation_id = $1 RETURNING *`,
      [cur.escalation_id, b.resolution, b.note, now, b.exception_expires_at ?? null, u.user_id]))[0]!;
    await ctx.audit({ action: b.resolution === 'exception_granted' ? 'exception.granted' : 'escalation.resolved', category: 'protection', target: r.escalation_id, subject: r.user_id,
      before: { status: cur.status }, after: { status: 'resolved', resolution: b.resolution, exception_expires_at: b.exception_expires_at ?? null }, reason: b.note, links: { escalation_id: r.escalation_id } });
    return escView(r);
  },

  // ---------- backups (item 81) ----------
  async shipBackupRun(ctx) {
    const p = ctx.principal as Device;
    const b = ctx.body;
    const now = ctx.app.now();
    await touchDevice(ctx.q, p.device_id, now);
    const cur = (await ctx.q('SELECT device_id, status FROM backup_runs WHERE backup_id = $1', [b.backup_id]))[0];
    if (cur && cur.device_id !== p.device_id) throw new ApiError(409, 'conflict', 'backup id belongs to another device');
    await ctx.q(`INSERT INTO backup_runs (backup_id, device_id, type, started_at, finished_at, size, location, status, verified, received_at) VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10)
      ON CONFLICT (tenant_id, backup_id) DO UPDATE SET finished_at = EXCLUDED.finished_at, size = EXCLUDED.size, location = EXCLUDED.location, status = EXCLUDED.status, verified = backup_runs.verified OR EXCLUDED.verified, received_at = EXCLUDED.received_at`,
      [b.backup_id, p.device_id, b.type, b.started_at, b.finished_at, b.size, b.location, b.status, b.verified, now]);
    if (!cur || cur.status !== b.status) {
      await ctx.audit({ actor: { type: 'device', id: p.device_id, role: null, via: 'fleet' }, action: `backup.${b.status === 'failed' ? 'failed' : 'recorded'}`, category: 'data_lifecycle', target: b.backup_id, subject: p.device_id, after: { type: b.type, size: b.size, status: b.status, verified: b.verified } });
      if (b.status === 'failed') ctx.app.alert({ severity: 'HIGH', title: 'Log backup failed on a device', detail: `${p.device_id} reported a failed ${b.type} backup`, tenant_id: p.tenant_id });
    }
    return reply(201, backupView((await ctx.q('SELECT * FROM backup_runs WHERE backup_id = $1', [b.backup_id]))[0]!));
  },
  async listBackups(ctx) {
    const q = ctx.query;
    const p: unknown[] = [];
    const w: string[] = [];
    const cur = cursorOf(q.cursor);
    if (cur) { p.push(cur[0], cur[1]); w.push(`(started_at, backup_id) < ($${p.length - 1}, $${p.length})`); }
    const limit = q.limit ?? 100;
    p.push(limit + 1);
    const rows = await ctx.q(`SELECT * FROM backup_runs ${w.length ? `WHERE ${w.join(' AND ')}` : ''} ORDER BY started_at DESC, backup_id DESC LIMIT $${p.length}`, p);
    return page(rows, limit, backupView, 'started_at', 'backup_id');
  },

  /** The restore drill (item 81): the latest server backup restored into an isolated in-process database and verified. */
  async verifyBackup(ctx) {
    const r = await restoreDrill({ db: ctx.app.db, tenancy: ctx.app.services.tenancy, blobs: ctx.app.services.blobs(), tenantId: ctx.principal.tenant_id, backupId: ctx.body.backup_id, now: ctx.app.now(),
      alert: (title, detail) => ctx.app.alert({ severity: 'HIGH', title, detail, tenant_id: ctx.principal.tenant_id }) });
    if (!r) throw notFound('there is no server backup to restore yet');
    return r;
  },

  // ---------- legal holds (item 81) ----------
  /**
   * A hold made on a device (WSC-33): the device names itself or a person, the server keeps the matching data too, so the hold cannot
   * be defeated by the copy that lives here. The device is the only device scope it can name (its install id is not the fleet id).
   * The server owns the record afterwards: a device can release only what it created, and only once.
   */
  async shipLegalHold(ctx) {
    const p = ctx.principal as Device;
    const b = ctx.body;
    await touchDevice(ctx.q, p.device_id, ctx.app.now());
    const scope = { ...b.scope, ...(b.scope.devices?.length ? { devices: [p.device_id] } : {}) };
    const actor = { type: 'device' as const, id: p.device_id, role: null, via: 'fleet' };
    const cur = (await ctx.q('SELECT * FROM legal_holds WHERE hold_id = $1', [b.hold_id]))[0];
    if (cur && cur.source_device !== p.device_id) throw new ApiError(409, 'conflict', 'hold id belongs to another device or to the server');
    if (!cur) {
      await ctx.q('INSERT INTO legal_holds (hold_id, scope, reason, created_by, created_at, source_device) VALUES ($1,$2,$3,$4,$5,$6)', [b.hold_id, JSON.stringify(scope), b.reason, b.created_by, b.created_at, p.device_id]);
      await ctx.audit({ actor, action: 'legal_hold.created', category: 'data_lifecycle', target: b.hold_id, subject: b.hold_id, after: { scope, source: 'device' }, reason: b.reason });
    }
    if (b.released_at != null && !(cur ?? {}).released_at) {
      const r = (await ctx.q(`UPDATE legal_holds SET released_at = $2, released_by = $3, release_reason = 'released on the device' WHERE hold_id = $1 AND released_at IS NULL RETURNING hold_id`, [b.hold_id, b.released_at, `device:${p.device_id}`]))[0];
      if (r) await ctx.audit({ actor, action: 'legal_hold.released', category: 'data_lifecycle', target: b.hold_id, subject: b.hold_id, reason: 'released on the device' });
    }
    return reply(201, holdView((await ctx.q('SELECT * FROM legal_holds WHERE hold_id = $1', [b.hold_id]))[0]!));
  },
  async listLegalHolds(ctx) {
    const q = ctx.query;
    const p: unknown[] = [];
    const w: string[] = [];
    const cur = cursorOf(q.cursor);
    if (cur) { p.push(cur[0], cur[1]); w.push(`(created_at, hold_id) < ($${p.length - 1}, $${p.length})`); }
    const limit = q.limit ?? 100;
    p.push(limit + 1);
    const rows = await ctx.q(`SELECT * FROM legal_holds ${w.length ? `WHERE ${w.join(' AND ')}` : ''} ORDER BY created_at DESC, hold_id DESC LIMIT $${p.length}`, p);
    return page(rows, limit, holdView, 'created_at', 'hold_id');
  },
  async createLegalHold(ctx) {
    const u = user(ctx);
    const b = ctx.body;
    if (!Object.values(b.scope).some((v) => Array.isArray(v) && v.length)) throw new ApiError(422, 'validation_failed', 'a legal hold needs at least one user, device or incident');
    const id = randomId('lh_');
    await ctx.q('INSERT INTO legal_holds (hold_id, scope, reason, created_by, created_at) VALUES ($1,$2,$3,$4,$5)', [id, JSON.stringify(b.scope), b.reason, u.user_id, ctx.app.now()]);
    await ctx.audit({ action: 'legal_hold.created', category: 'data_lifecycle', target: id, subject: id, after: { scope: b.scope }, reason: b.reason });
    return holdView((await ctx.q('SELECT * FROM legal_holds WHERE hold_id = $1', [id]))[0]!);
  },
  async releaseLegalHold(ctx) {
    const u = user(ctx);
    const r = (await ctx.q('UPDATE legal_holds SET released_at = $2, released_by = $3, release_reason = $4 WHERE hold_id = $1 AND released_at IS NULL RETURNING *', [ctx.params.id, ctx.app.now(), u.user_id, ctx.body.reason]))[0];
    if (!r) {
      if (!(await ctx.q('SELECT 1 FROM legal_holds WHERE hold_id = $1', [ctx.params.id]))[0]) throw notFound('legal hold not found');
      throw new ApiError(409, 'conflict', 'legal hold is already released');
    }
    await ctx.audit({ action: 'legal_hold.released', category: 'data_lifecycle', target: r.hold_id, subject: r.hold_id, before: { scope: r.scope }, reason: ctx.body.reason });
    return holdView(r);
  },
};

/**
 * Server-side escalation clock (item 79): unacknowledged past the SLA goes to the IT manager once; an expired exception reopens.
 * The SLA is the tenant policy the device applied (`escalation.ack_sla_h`): it arrives as sla_due_at, and a reopened escalation gets the same span again.
 */
export async function escalationTick(q: Q, now: number, audit: (a: { action: string; target: string; subject: string | null; after: unknown }) => Promise<void>, alert: (title: string, detail: string) => void) {
  for (const r of await q(`UPDATE escalations SET sla_escalated = true, notified = notified || '"it_manager"'::jsonb WHERE status = 'open' AND NOT sla_escalated AND sla_due_at <= $1 RETURNING *`, [now])) {
    const notified = (r.notified as string[]).includes('it_manager') ? r.notified : [...r.notified, 'it_manager'];
    await audit({ action: 'escalation.sla_breached', target: r.escalation_id, subject: r.user_id, after: { notified } });
    alert('Escalation not acknowledged in time', `${r.escalation_id} (${r.trigger}) went past its SLA; the IT manager is added`);
  }
  for (const r of await q(`UPDATE escalations SET status = 'open', resolution = NULL, resolved_at = NULL, exception_expires_at = NULL, sla_escalated = false, sla_due_at = $1 + (sla_due_at - created_at) WHERE resolution = 'exception_granted' AND exception_expires_at <= $1 RETURNING *`, [now])) {
    await audit({ action: 'exception.expired', target: r.escalation_id, subject: r.user_id, after: { status: 'open' } });
  }
}
