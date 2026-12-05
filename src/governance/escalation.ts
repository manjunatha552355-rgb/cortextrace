// Item 79: automatic escalation when consent is withdrawn or protection is turned off.
// routeEscalation() and escalationMessage() are pure and shared with the fleet server (which resolves real people from
// the IdP manager field, item 25). The endpoint keeps a local record, raises a local alert, writes the audit entry, and
// hands the fair-process message to the configured notification channels (WS-E connectors, frozen interface).
import { randomUUID } from 'node:crypto';
import { ESCALATION_TRIGGERS, escalationSchema } from '../contracts/fleet.ts';
import type { NotificationChannel, AlertMessage } from '../contracts/connectors.ts';
import type { ChangeContext, Config } from '../core/config.ts';
import type { AuditInput, Severity } from '../core/schema.ts';
import type { Store } from '../storage/db.ts';
import { z } from 'zod';

export type Trigger = (typeof ESCALATION_TRIGGERS)[number];
export type CausedBy = 'user' | 'admin' | 'system' | 'unknown';
export type Escalation = z.infer<typeof escalationSchema> & { caused_by: CausedBy; group_count: number; flags: string[]; sla_escalated: boolean; note: string | null; exception_expires_at: number | null };

export interface RouteInput {
  trigger: Trigger;
  caused_by: CausedBy;
  notify_manager: boolean;
  /** subject's reporting manager (IdP), or null when unknown */
  manager: string | null;
  /** managers above `manager`, nearest first */
  manager_chain?: string[];
  /** who turned the protection off (user id), when known */
  actor?: string | null;
  /** escalations for the same device in the last 24 hours */
  recent_for_device?: number;
}

export const IT_SECURITY = 'it_security';
export const IT_MANAGER = 'it_manager';
export const SECURITY_ONCALL = 'security_oncall';

/** Who is told (spec item 79 routing and edge cases). */
export function routeEscalation(i: RouteInput): { notified: string[]; flags: string[] } {
  const notified = [IT_SECURITY];
  const flags: string[] = [];
  if (i.trigger === 'optional_consent_withdrawn') return { notified, flags: ['information_only'] };
  if (i.caused_by === 'system') return { notified, flags: ['system_caused'] }; // managers are not told about system failures
  if (i.notify_manager) {
    let m = i.manager;
    if (m && i.actor && m === i.actor) { m = i.manager_chain?.[0] ?? null; flags.push('manager_is_actor'); }
    if (m) notified.push(m);
    else flags.push('manager_missing');
  } else flags.push('managers_excluded');
  if (i.trigger === 'tamper' || (i.recent_for_device ?? 0) >= 2) { notified.push(SECURITY_ONCALL); flags.push(i.trigger === 'tamper' ? 'tamper' : 'repeated'); }
  return { notified, flags };
}

const WHAT: Record<Trigger, string> = {
  baseline_consent_withdrawn: 'baseline monitoring consent was withdrawn',
  personal_consent_withdrawn: 'work-profile consent was withdrawn on a personal device',
  optional_consent_withdrawn: 'an optional capability was turned off (information only)',
  protection_disabled: 'a protection layer was turned off',
  tamper: 'a protection component was tampered with',
  device_silent: 'the device stopped reporting while the user is active elsewhere',
};

/** Fair-process message: who, which device, what, when, the device state and the next step. No event content, no comment unless shared, no blame. */
export function escalationMessage(e: Escalation, d: { device_state: string; console_url: string; detail?: string | null; shared_comment?: string | null; sla_h: number }): AlertMessage {
  return {
    alert_id: e.escalation_id, incident_id: null, severity: e.trigger === 'optional_consent_withdrawn' ? 'INFO' : e.trigger === 'tamper' ? 'HIGH' : 'MEDIUM',
    title: `Protection changed on device ${e.device_id ?? 'unknown'}`.slice(0, 200),
    what: `On ${new Date(e.created_at).toISOString()}, for ${e.user_id ?? 'an unknown user'} on device ${e.device_id ?? 'unknown'}, ${WHAT[e.trigger]}${d.detail ? ` (${d.detail})` : ''}.`.slice(0, 500),
    why: `Cortextrace protection on this device is reduced. Current device state: ${d.device_state}.${d.shared_comment ? ` The employee chose to share: "${d.shared_comment}"` : ''}`.slice(0, 1000),
    next: e.trigger === 'optional_consent_withdrawn' ? 'No action needed. This is for information.' : `Talk with the employee about next steps: re-consent, a documented exception, or retiring the device. Acknowledge within ${d.sla_h} hours.`.slice(0, 500),
    console_url: d.console_url, tags: ['escalation', e.trigger],
  };
}

type Row = Record<string, any>;
const toEsc = (r: Row): Escalation => ({
  escalation_id: r.escalation_id, trigger: r.trigger, user_id: r.user_id, device_id: r.device_id, notified: JSON.parse(r.notified), status: r.status,
  acknowledged_by: r.acknowledged_by, resolution: r.resolution, created_at: r.created_at, resolved_at: r.resolved_at, sla_due_at: r.sla_due_at,
  caused_by: r.caused_by, group_count: r.group_count, flags: JSON.parse(r.flags), sla_escalated: !!r.sla_escalated, note: r.note, exception_expires_at: r.exception_expires_at,
});
/** The contract shape (what the fleet API serves) */
export const wireEscalation = (e: Escalation) => escalationSchema.parse({
  escalation_id: e.escalation_id, trigger: e.trigger, user_id: e.user_id, device_id: e.device_id, notified: e.notified, status: e.status,
  acknowledged_by: e.acknowledged_by, resolution: e.resolution, created_at: e.created_at, resolved_at: e.resolved_at, sla_due_at: e.sla_due_at,
});

export interface EscalationDeps {
  store: Store;
  cfg: () => Config;
  audit: (a: AuditInput) => { seq: number };
  alert: (ruleId: string, title: string, reason: string, severity: Severity) => void;
  channels: () => NotificationChannel[];
  deviceState: () => string;
  consoleUrl: string;
  log: (msg: string, detail: Record<string, unknown>) => void;
  /** reporting manager and the managers above, from the identity connector (item 25); absent: the placeholder manager (unit tests of the routing) */
  managerOf?: (userId: string | null) => { manager: string | null; chain: string[] };
  /** called with an escalation when it is created and when consent given again closes it, to ship it to the fleet server */
  ship?: (e: Escalation) => void;
}

const RESPONDER_ROLES = new Set(['owner', 'admin', 'responder']);
const GROUP_WINDOW_MS = 3600_000;

export class Escalations {
  private d: EscalationDeps;
  constructor(d: EscalationDeps) { this.d = d; }

  list(status?: string): Escalation[] {
    return (this.d.store.db.prepare(`SELECT * FROM ws_d_escalations ${status ? 'WHERE status = ?' : ''} ORDER BY created_at DESC LIMIT 500`).all(...(status ? [status] : [])) as Row[]).map(toEsc);
  }
  get(id: string): Escalation | null {
    const r = this.d.store.db.prepare('SELECT * FROM ws_d_escalations WHERE escalation_id = ?').get(id) as Row | undefined;
    return r ? toEsc(r) : null;
  }

  /**
   * Creates one escalation per trigger (or folds a system-caused repeat into the open one, mass-failure edge case),
   * audits it, raises the local alert and delivers the message. Delivery failures never lose the record.
   */
  raise(t: { trigger: Trigger; user_id: string | null; device_id: string; caused_by: CausedBy; actor?: string | null; detail?: string | null; shared_comment?: string | null; now?: number }): Escalation {
    const now = t.now ?? Date.now();
    const cfg = this.d.cfg();
    const db = this.d.store.db;
    if (t.caused_by === 'system') {
      const open = db.prepare(`SELECT * FROM ws_d_escalations WHERE trigger = ? AND caused_by = 'system' AND status = 'open' AND created_at > ? ORDER BY created_at DESC LIMIT 1`).get(t.trigger, now - GROUP_WINDOW_MS) as Row | undefined;
      if (open) {
        db.prepare('UPDATE ws_d_escalations SET group_count = group_count + 1 WHERE escalation_id = ?').run(open.escalation_id);
        this.d.audit({ actor: { type: 'system', id: 'cortextrace', role: null, via: 'engine' }, action: 'escalation.grouped', category: 'protection', target: open.escalation_id, subject: t.user_id, after: { trigger: t.trigger, group_count: open.group_count + 1 }, links: { escalation_id: open.escalation_id } });
        return this.get(open.escalation_id)!;
      }
    }
    const recent = Number((db.prepare('SELECT COUNT(*) n FROM ws_d_escalations WHERE device_id = ? AND created_at > ?').get(t.device_id, now - 86400_000) as Row).n);
    const m = cfg.escalation.notify_manager ? (this.d.managerOf ? this.d.managerOf(t.user_id) : { manager: 'reporting_manager', chain: [] as string[] }) : { manager: null, chain: [] as string[] };
    const route = routeEscalation({ trigger: t.trigger, caused_by: t.caused_by, notify_manager: cfg.escalation.notify_manager, manager: m.manager, manager_chain: m.chain, actor: t.actor ?? null, recent_for_device: recent });
    const e: Escalation = {
      escalation_id: randomUUID(), trigger: t.trigger, user_id: t.user_id, device_id: t.device_id, notified: route.notified, status: 'open', acknowledged_by: null,
      resolution: null, created_at: now, resolved_at: null, sla_due_at: now + cfg.escalation.ack_sla_h * 3600_000, caused_by: t.caused_by, group_count: 1, flags: route.flags,
      sla_escalated: false, note: null, exception_expires_at: null,
    };
    db.prepare(`INSERT INTO ws_d_escalations (escalation_id, trigger, user_id, device_id, notified, status, created_at, sla_due_at, caused_by, flags)
      VALUES (?,?,?,?,?,?,?,?,?,?)`).run(e.escalation_id, e.trigger, e.user_id, e.device_id, JSON.stringify(e.notified), e.status, e.created_at, e.sla_due_at, e.caused_by, JSON.stringify(e.flags));
    this.d.audit({ actor: { type: 'system', id: 'cortextrace', role: null, via: 'engine' }, action: 'escalation.created', category: 'protection', target: e.escalation_id, subject: t.user_id, after: { trigger: e.trigger, notified: e.notified, flags: e.flags, caused_by: e.caused_by }, links: { escalation_id: e.escalation_id } });
    this.d.alert(`escalation.${e.trigger}`, 'Protection change reported', `${WHAT[e.trigger]}. ${e.notified.join(', ')} ${e.notified.length > 1 ? 'are' : 'is'} told that protection changed, not why.`, e.trigger === 'optional_consent_withdrawn' ? 'LOW' : 'MEDIUM');
    void this.deliver(e, { detail: t.detail ?? null, shared_comment: t.shared_comment ?? null });
    this.d.ship?.(e);
    return e;
  }

  private async deliver(e: Escalation, extra: { detail: string | null; shared_comment: string | null }) {
    const msg = escalationMessage(e, { device_state: this.d.deviceState(), console_url: `${this.d.consoleUrl}/escalations/${e.escalation_id}`, sla_h: this.d.cfg().escalation.ack_sla_h, ...extra });
    for (const ch of this.d.channels()) {
      try {
        const r = await ch.deliver(msg);
        this.d.store.db.prepare(`UPDATE ws_d_escalations SET delivered = json_insert(delivered, '$[#]', ?) WHERE escalation_id = ?`).run(`${ch.type}:${r.external_ref}`, e.escalation_id);
      } catch (err) {
        this.d.log('escalation delivery failed', { channel: ch.type, error: (err as Error).message.slice(0, 200) });
      }
    }
  }

  private human(ctx: ChangeContext) {
    if (ctx.actor.type !== 'user' || !RESPONDER_ROLES.has(ctx.actor.role ?? '')) throw new Error('forbidden: acknowledging or resolving an escalation needs the owner, admin or responder role');
  }

  acknowledge(id: string, ctx: ChangeContext, note?: string) {
    this.human(ctx);
    const e = this.get(id);
    if (!e) throw new Error('escalation_not_found');
    if (e.status !== 'open') throw new Error('conflict: escalation is not open');
    this.d.store.db.prepare(`UPDATE ws_d_escalations SET status = 'acknowledged', acknowledged_by = ?, note = ? WHERE escalation_id = ?`).run(ctx.actor.id, note ?? null, id);
    this.d.audit({ actor: ctx.actor, action: 'escalation.acknowledged', category: 'protection', target: id, subject: e.user_id, before: { status: e.status }, after: { status: 'acknowledged' }, reason: note ?? null, links: { escalation_id: id } });
    return this.get(id)!;
  }

  resolve(id: string, r: { resolution: 're_consented' | 'exception_granted' | 'device_retired' | 'other'; note: string; exception_expires_at?: number }, ctx: ChangeContext) {
    if (r.resolution !== 're_consented') this.human(ctx); // re-consent resolves automatically, everything else needs a person
    if (!r.note.trim()) throw new Error('reason_required: a note is required to resolve an escalation');
    if (r.resolution === 'exception_granted' && !(r.exception_expires_at && r.exception_expires_at > Date.now())) throw new Error('an exception needs an expiry in the future');
    const e = this.get(id);
    if (!e) throw new Error('escalation_not_found');
    if (e.status === 'resolved') throw new Error('conflict: escalation is already resolved');
    this.d.store.db.prepare(`UPDATE ws_d_escalations SET status = 'resolved', resolution = ?, note = ?, resolved_at = ?, exception_expires_at = ? WHERE escalation_id = ?`).run(r.resolution, r.note, Date.now(), r.exception_expires_at ?? null, id);
    this.d.audit({ actor: ctx.actor, action: r.resolution === 'exception_granted' ? 'exception.granted' : 'escalation.resolved', category: 'protection', target: id, subject: e.user_id, before: { status: e.status }, after: { status: 'resolved', resolution: r.resolution, exception_expires_at: r.exception_expires_at ?? null }, reason: r.note, links: { escalation_id: id } });
    const done = this.get(id)!;
    if (r.resolution === 're_consented') this.d.ship?.(done);
    return done;
  }

  /** Re-consent closes open escalations about that consent. */
  resolveByReconsent(userId: string, ctx: ChangeContext) {
    for (const e of this.list().filter((x) => x.status !== 'resolved' && x.user_id === userId && x.trigger.endsWith('consent_withdrawn'))) this.resolve(e.escalation_id, { resolution: 're_consented', note: 'consent given again' }, ctx);
  }

  /** SLA (default 24 h): unacknowledged escalations go to the IT manager once. Expired exceptions are logged and reopen. */
  tick(now = Date.now()) {
    const db = this.d.store.db;
    for (const r of db.prepare(`SELECT * FROM ws_d_escalations WHERE status = 'open' AND sla_escalated = 0 AND sla_due_at <= ?`).all(now) as Row[]) {
      const e = toEsc(r);
      const notified = [...new Set([...e.notified, IT_MANAGER])];
      db.prepare('UPDATE ws_d_escalations SET sla_escalated = 1, notified = ? WHERE escalation_id = ?').run(JSON.stringify(notified), e.escalation_id);
      this.d.audit({ actor: { type: 'system', id: 'cortextrace', role: null, via: 'engine' }, action: 'escalation.sla_breached', category: 'protection', target: e.escalation_id, subject: e.user_id, after: { notified }, links: { escalation_id: e.escalation_id } });
      void this.deliver({ ...e, notified }, { detail: 'not acknowledged in time, escalated to the IT manager', shared_comment: null });
    }
    for (const r of db.prepare(`SELECT * FROM ws_d_escalations WHERE resolution = 'exception_granted' AND exception_expires_at <= ?`).all(now) as Row[]) {
      db.prepare(`UPDATE ws_d_escalations SET status = 'open', resolution = NULL, resolved_at = NULL, exception_expires_at = NULL, sla_escalated = 0, sla_due_at = ? WHERE escalation_id = ?`).run(now + this.d.cfg().escalation.ack_sla_h * 3600_000, r.escalation_id);
      this.d.audit({ actor: { type: 'system', id: 'cortextrace', role: null, via: 'engine' }, action: 'exception.expired', category: 'protection', target: r.escalation_id, subject: r.user_id, after: { status: 'open' }, links: { escalation_id: r.escalation_id } });
    }
  }
}
