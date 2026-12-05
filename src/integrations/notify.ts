// Item 26: alert routing, deliveries, digest, quiet hours, per-channel rate limits, two-way ticket sync and chat approvals.
// Outbound work never blocks detection or the gate: alerts are queued as delivery rows and sent by a background pump with
// backoff; a channel that is gone is marked broken and the alert falls back to email. Inbound callbacks are verified by the
// channel, tokens are single-use and bound to a configured approver, and every decision is audited by the gate itself.
import { randomBytes, randomUUID } from 'node:crypto';
import type { DatabaseSync } from 'node:sqlite';
import { z } from 'zod';
import { alertMessageSchema, type AlertMessage, type ApprovalCard, type CallbackResult, type InboundRequest, type NotificationChannel, type TestResult } from '../contracts/connectors.ts';
import { checkChange, type Config, type ChangeContext } from '../core/config.ts';
import { redactText } from '../core/redact.ts';
import { SEVERITIES, severityRank, type Detection, type Severity } from '../core/schema.ts';
import type { AuditInput } from '../core/schema/audit.ts';
import type { AlertOutcome } from '../detection/alerts.ts';
import type { AlertRow } from '../storage/db.ts';
import type { Approval, Verdict } from '../gate/approvals.ts';
import { ConnectorError } from './net.ts';
import { createChannel, isInteractive, tokenId, type ChannelDeps } from './channels.ts';
import type { ConnectorRow, ConnectorStore } from './connectors.ts';

const TICKETING = new Set(['jira', 'servicenow', 'pagerduty', 'opsgenie']);
const MAX_ATTEMPTS = 6;
const APPROVAL_TTL_MS = 15 * 60_000;

export const routeMatchSchema = z.strictObject({
  min_severity: z.enum(SEVERITIES).default('INFO'),
  /** rule id prefixes (for example `cmd.exfil`) */
  rule_prefixes: z.array(z.string().max(100)).max(50).optional(),
  attack_ids: z.array(z.string().max(32)).max(50).optional(),
  agent_types: z.array(z.string().max(64)).max(50).optional(),
  /** local hours (0-23) the rule is active; start > end wraps midnight */
  hours: z.strictObject({ start: z.number().int().min(0).max(23), end: z.number().int().min(0).max(23) }).optional(),
  /** fleet groups and tenants resolve on the fleet server; a rule that names them never matches on a stand-alone endpoint */
  device_groups: z.array(z.string().max(200)).max(50).optional(),
  tenant_id: z.string().max(128).optional(),
});
export const routeInputSchema = z.strictObject({ id: z.string().max(64).optional(), name: z.string().min(1).max(200), match: routeMatchSchema, channel_ids: z.array(z.string().max(64)).min(1).max(20), digest: z.boolean().default(false), enabled: z.boolean().default(true), priority: z.number().int().min(0).max(1000).default(0) });
export type RouteInput = z.input<typeof routeInputSchema>;
export interface RouteRow { id: string; name: string; match: z.infer<typeof routeMatchSchema>; channel_ids: string[]; digest: boolean; enabled: boolean; priority: number; created_at: number; updated_at: number; created_by: string }

export interface NotifyHost {
  db: () => DatabaseSync; store: ConnectorStore; deps: () => ChannelDeps; audit: (a: AuditInput) => unknown; now: () => number; cfg: () => Config; stopped: () => boolean;
  respond: (approvalId: string, verdict: Verdict, ctx: ChangeContext & { channel: string }) => Promise<unknown>;
  ackAlert: (alertId: string, ctx: ChangeContext) => void;
  alertsOfIncident: (incidentId: string) => AlertRow[];
  getApproval: (id: string) => Approval | null;
  deviceName: () => string;
  systemAlert: (rule: string, title: string, reason: string) => void;
  log: (msg: string, extra?: Record<string, unknown>) => void;
}

const hourOf = (t: number) => new Date(t).getHours();
const inHours = (h: number, w: { start: number; end: number }) => (w.start <= w.end ? h >= w.start && h < w.end : h >= w.start || h < w.end);

export class NotificationService {
  private h: NotifyHost;
  private clients = new Map<string, { key: string; c: NotificationChannel }>();
  private sent = new Map<string, number[]>();
  private pumping: Promise<void> | null = null;
  constructor(h: NotifyHost) { this.h = h; }

  // ---------- channels ----------
  channels() { return this.h.store.list('channel'); }
  private client(row: ConnectorRow): NotificationChannel {
    const key = JSON.stringify(row.config);
    const hit = this.clients.get(row.id);
    if (hit?.key === key) return hit.c;
    const c = createChannel(row.config, this.h.deps());
    this.clients.set(row.id, { key, c });
    return c;
  }
  async test(id: string): Promise<TestResult> {
    const row = this.h.store.get(id);
    if (!row || row.kind !== 'channel') return { ok: false, detail: 'channel not found' };
    try { const r = await this.client(row).test(); this.h.store.setStatus(id, r.ok ? 'ok' : 'failing', r.ok ? null : r.detail); return r; } catch (e) { return { ok: false, detail: (e as Error).message }; }
  }
  /** Sends a clearly labelled test alert through one channel. */
  async sendTest(id: string): Promise<{ ok: boolean; detail: string }> {
    const row = this.h.store.get(id);
    if (!row || row.kind !== 'channel') return { ok: false, detail: 'channel not found' };
    try {
      const r = await this.client(row).deliver(this.message({ alert_id: `test-${randomUUID().slice(0, 8)}`, incident_id: null, severity: 'INFO', title: 'Cortextrace test alert', what: 'This is a test message from Cortextrace.', why: 'You pressed "Send test alert" on the Integrations screen.', next: 'No action needed.', tags: ['test'] }));
      return { ok: true, detail: `delivered (${r.external_ref})` };
    } catch (e) { return { ok: false, detail: (e as Error).message }; }
  }

  // ---------- routing rules ----------
  routes(): RouteRow[] {
    return (this.h.db().prepare('SELECT * FROM wse_routing_rules ORDER BY priority DESC, created_at').all() as any[]).map((r) => ({ ...r, match: JSON.parse(r.match), channel_ids: JSON.parse(r.channel_ids), digest: !!r.digest, enabled: !!r.enabled }));
  }
  saveRoute(input: RouteInput, ctx: ChangeContext): RouteRow {
    const r = routeInputSchema.parse(input);
    const known = new Set(this.channels().map((c) => c.id));
    for (const c of r.channel_ids) if (!known.has(c)) throw new Error(`unknown channel ${c}`);
    const existing = r.id ? this.routes().find((x) => x.id === r.id) : null;
    if (r.id && !existing) throw new Error('routing rule not found');
    // narrowing what is routed, or turning a rule off, reduces who hears about an alert
    const weak: string[] = [];
    if (existing && ((existing.enabled && !r.enabled) || severityRank(r.match.min_severity) > severityRank(existing.match.min_severity) || existing.channel_ids.some((c) => !r.channel_ids.includes(c)))) weak.push(`reduce what routing rule ${existing.name} sends`);
    checkChange(ctx, weak);
    const id = existing?.id ?? randomUUID(); const now = this.h.now();
    this.h.audit({ actor: ctx.actor, action: `routing_rule.${existing ? 'updated' : 'created'}`, category: 'system', target: r.name, subject: id, before: existing, after: r, reason: ctx.reason ?? null });
    this.h.db().prepare(`INSERT INTO wse_routing_rules (id,name,match,channel_ids,digest,enabled,priority,created_at,updated_at,created_by) VALUES (?,?,?,?,?,?,?,?,?,?)
      ON CONFLICT(id) DO UPDATE SET name=excluded.name, match=excluded.match, channel_ids=excluded.channel_ids, digest=excluded.digest, enabled=excluded.enabled, priority=excluded.priority, updated_at=excluded.updated_at`)
      .run(id, r.name, JSON.stringify(r.match), JSON.stringify(r.channel_ids), r.digest ? 1 : 0, r.enabled ? 1 : 0, r.priority, existing?.created_at ?? now, now, existing?.created_by ?? ctx.actor.id);
    return this.routes().find((x) => x.id === id)!;
  }
  removeRoute(id: string, ctx: ChangeContext) {
    const r = this.routes().find((x) => x.id === id);
    if (!r) throw new Error('routing rule not found');
    checkChange(ctx, [`remove routing rule ${r.name}`]);
    this.h.audit({ actor: ctx.actor, action: 'routing_rule.removed', category: 'system', target: r.name, subject: id, before: r, reason: ctx.reason ?? null });
    this.h.db().prepare('DELETE FROM wse_routing_rules WHERE id = ?').run(id);
  }

  private matches(r: RouteRow, a: AlertRow, d: Detection, attack: string[]): boolean {
    const m = r.match;
    if (m.device_groups?.length || m.tenant_id) return false;
    if (severityRank(a.severity) < severityRank(m.min_severity)) return false;
    if (m.rule_prefixes?.length && !m.rule_prefixes.some((p) => a.rule_id.startsWith(p))) return false;
    if (m.attack_ids?.length && !m.attack_ids.some((t) => attack.includes(t))) return false;
    if (m.agent_types?.length && !m.agent_types.includes(a.agent_type)) return false;
    if (m.hours && !inHours(hourOf(this.h.now()), m.hours)) return false;
    return true;
  }

  // ---------- alert intake (never blocks detection) ----------
  private message(p: Pick<AlertMessage, 'alert_id' | 'incident_id' | 'severity' | 'title' | 'what' | 'why' | 'next' | 'tags'>): AlertMessage {
    const clean = (s: string, n: number) => redactText(s).text.slice(0, n);
    const base = this.h.cfg().notify.console_url ?? 'https://console.cortextrace.invalid';
    return alertMessageSchema.parse({ ...p, title: clean(p.title, 200), what: clean(p.what, 500), why: clean(p.why, 1000), next: clean(p.next, 500), console_url: `${base.replace(/\/$/, '')}/alerts/${encodeURIComponent(p.alert_id)}`, tags: p.tags.slice(0, 20).map((t) => t.slice(0, 64)) });
  }

  onAlert(o: AlertOutcome, d: Detection, attack: string[] = d.attack ?? []) {
    if (this.h.stopped()) return;
    const a = o.alert;
    const routes = this.routes().filter((r) => r.enabled && this.matches(r, a, d, attack));
    if (!routes.length) return;
    const msg = this.message({ alert_id: a.alert_id, incident_id: a.incident_id, severity: a.severity, title: a.title, what: d.reason, why: d.evidence.slice(0, 3).join('; ') || d.reason, next: d.recommended_action, tags: [...attack, d.rule_id] });
    const now = this.h.now();
    const byChannel = new Map<string, boolean>(); // channel -> digest
    for (const r of routes) for (const c of r.channel_ids) byChannel.set(c, (byChannel.get(c) ?? true) && r.digest);
    for (const [cid, digest] of byChannel) {
      const row = this.h.store.get(cid);
      if (!row || row.kind !== 'channel' || !row.enabled) continue;
      const cfg = row.config as { min_severity?: Severity };
      if (cfg.min_severity && severityRank(a.severity) < severityRank(cfg.min_severity)) continue;
      // tickets and pages are per incident (idempotent), chat per alert
      const subject = TICKETING.has(row.type) ? a.incident_id : a.alert_id;
      const existing = this.h.db().prepare('SELECT id, status FROM wse_deliveries WHERE alert_id = ? AND channel_id = ?').get(subject, cid) as { id: string; status: string } | undefined;
      if (existing) {
        if (!o.created && existing.status === 'delivered') this.h.db().prepare(`UPDATE wse_deliveries SET status = 'update', message = ?, severity = ?, updated_at = ? WHERE id = ?`).run(JSON.stringify(msg), a.severity, now, existing.id);
        continue;
      }
      const status = digest && severityRank(a.severity) <= severityRank('MEDIUM') ? 'digest' : 'pending';
      this.h.db().prepare('INSERT INTO wse_deliveries (id,alert_id,channel_id,status,attempts,created_at,updated_at,message,severity,next_attempt) VALUES (?,?,?,?,0,?,?,?,?,0)').run(randomUUID(), subject, cid, status, now, now, JSON.stringify(msg), a.severity);
    }
  }

  // ---------- delivery pump ----------
  pump(): Promise<void> {
    this.pumping ??= this.pass().finally(() => { this.pumping = null; });
    return this.pumping;
  }
  private rateOk(cid: string, perMin: number) {
    const t = (this.sent.get(cid) ?? []).filter((x) => x > this.h.now() - 60_000);
    this.sent.set(cid, t);
    return t.length < perMin;
  }
  private quiet(sev: Severity) {
    const q = this.h.cfg().notify.quiet_hours;
    return q.start != null && q.end != null && severityRank(sev) < severityRank('HIGH') && inHours(hourOf(this.h.now()), { start: q.start, end: q.end });
  }
  private async pass() {
    const db = this.h.db(); const now = this.h.now();
    await this.flushDigests();
    const rows = db.prepare(`SELECT * FROM wse_deliveries WHERE status IN ('pending','retry','update') AND next_attempt <= ? ORDER BY created_at LIMIT 100`).all(now) as any[];
    for (const r of rows) {
      if (this.h.stopped()) return;
      const ch = this.h.store.get(r.channel_id);
      if (!ch) { db.prepare(`UPDATE wse_deliveries SET status = 'failed', last_error = 'channel removed' WHERE id = ?`).run(r.id); continue; }
      const msg: AlertMessage = JSON.parse(r.message);
      if (this.quiet(msg.severity)) continue; // held until quiet hours end
      if (!this.rateOk(ch.id, (ch.config as { rate_per_min: number }).rate_per_min)) continue;
      await this.attempt(r, ch, msg);
    }
  }
  private async attempt(r: any, ch: ConnectorRow, msg: AlertMessage) {
    const db = this.h.db();
    try {
      const c = this.client(ch);
      let ref: string | null = r.external_ref;
      if (r.status === 'update') { if (c.update && ref) await c.update(ref, msg); }
      else ref = (await c.deliver(msg)).external_ref;
      this.sent.set(ch.id, [...(this.sent.get(ch.id) ?? []), this.h.now()]);
      db.prepare(`UPDATE wse_deliveries SET status = 'delivered', external_ref = ?, attempts = attempts + 1, last_error = NULL, updated_at = ? WHERE id = ?`).run(ref, this.h.now(), r.id);
      if (ch.status !== 'ok') this.h.store.setStatus(ch.id, 'ok', null);
    } catch (e) {
      const err = e as ConnectorError;
      const attempts = Number(r.attempts) + 1;
      const permanent = err.retryable === false || attempts >= MAX_ATTEMPTS;
      db.prepare('UPDATE wse_deliveries SET status = ?, attempts = ?, last_error = ?, updated_at = ?, next_attempt = ? WHERE id = ?')
        .run(permanent ? 'failed' : 'retry', attempts, err.message.slice(0, 500), this.h.now(), this.h.now() + Math.min(600_000, 5_000 * 2 ** attempts), r.id);
      if (permanent) this.broken(ch, err.message, r, msg);
      else this.h.store.setStatus(ch.id, 'failing', err.message);
    }
  }
  /** A channel that cannot deliver is marked broken and alerted on; the message falls back to an email channel. */
  private broken(ch: ConnectorRow, error: string, r: any, msg: AlertMessage) {
    if (ch.status !== 'broken') {
      this.h.store.setStatus(ch.id, 'broken', error);
      this.h.systemAlert('notify.channel_broken', `Notification channel ${ch.name} is broken`, `Deliveries to ${ch.type} channel "${ch.name}" are failing (${error.slice(0, 200)}). Alerts fall back to email where an email channel exists.`);
    }
    const mail = this.channels().find((c) => c.type === 'email' && c.enabled && c.id !== ch.id);
    if (!mail) return;
    const now = this.h.now();
    this.h.db().prepare('INSERT OR IGNORE INTO wse_deliveries (id,alert_id,channel_id,status,attempts,created_at,updated_at,message,severity,next_attempt) VALUES (?,?,?,?,0,?,?,?,?,0)').run(randomUUID(), r.alert_id, mail.id, 'pending', now, now, JSON.stringify(msg), r.severity);
  }
  private async flushDigests() {
    const db = this.h.db(); const now = this.h.now();
    const every = this.h.cfg().notify.digest_interval_min * 60_000;
    for (const g of db.prepare(`SELECT channel_id, MIN(created_at) oldest, COUNT(*) n FROM wse_deliveries WHERE status = 'digest' GROUP BY channel_id`).all() as { channel_id: string; oldest: number; n: number }[]) {
      if (now - g.oldest < every) continue;
      const ch = this.h.store.get(g.channel_id);
      const rows = db.prepare(`SELECT id, message, severity FROM wse_deliveries WHERE status = 'digest' AND channel_id = ? ORDER BY created_at`).all(g.channel_id) as any[];
      if (!ch) { for (const r of rows) db.prepare(`UPDATE wse_deliveries SET status = 'failed', last_error = 'channel removed' WHERE id = ?`).run(r.id); continue; }
      const msgs = rows.map((r) => JSON.parse(r.message) as AlertMessage);
      const top = msgs.slice(0, 10).map((m) => `${m.severity}: ${m.title}`).join('\n');
      const digest = this.message({ alert_id: `digest-${randomUUID().slice(0, 8)}`, incident_id: null, severity: 'LOW', title: `Cortextrace digest: ${msgs.length} alert${msgs.length === 1 ? '' : 's'}`, what: top + (msgs.length > 10 ? `\n... and ${msgs.length - 10} more` : ''), why: 'Low and medium severity alerts are summarised once per interval.', next: 'Review them in the console when convenient.', tags: ['digest'] });
      try {
        const ref = (await this.client(ch).deliver(digest)).external_ref;
        for (const r of rows) db.prepare(`UPDATE wse_deliveries SET status = 'delivered', external_ref = ?, updated_at = ? WHERE id = ?`).run(ref, now, r.id);
      } catch (e) { this.h.store.setStatus(ch.id, 'failing', (e as Error).message); }
    }
  }
  deliveries(limit = 200) { return this.h.db().prepare('SELECT id, alert_id, channel_id, status, external_ref, attempts, last_error, severity, created_at, updated_at FROM wse_deliveries ORDER BY created_at DESC LIMIT ?').all(limit); }
  retryDelivery(id: string) {
    const r = this.h.db().prepare(`UPDATE wse_deliveries SET status = 'retry', attempts = 0, next_attempt = 0, updated_at = ? WHERE id = ? AND status IN ('failed','retry')`).run(this.h.now(), id);
    return Number(r.changes) > 0;
  }

  /** Alert triaged in Cortextrace: when the incident has no open alerts left, tickets and pages are resolved. */
  onAlertAcknowledged(alert: AlertRow, origin: string | null = null) {
    if (this.h.stopped()) return;
    if (this.h.alertsOfIncident(alert.incident_id).some((a) => a.status === 'open')) return;
    for (const r of this.h.db().prepare(`SELECT d.*, c.type FROM wse_deliveries d JOIN wse_connectors c ON c.id = d.channel_id WHERE d.alert_id = ? AND d.status = 'delivered' AND d.external_ref IS NOT NULL`).all(alert.incident_id) as any[]) {
      if (origin === r.channel_id) continue; // closed from that very system: no echo
      const ch = this.h.store.get(r.channel_id);
      if (!ch) continue;
      const c = this.client(ch);
      if (!c.resolve) continue;
      void c.resolve(r.external_ref).then(() => this.h.db().prepare(`UPDATE wse_deliveries SET status = 'resolved', updated_at = ? WHERE id = ?`).run(this.h.now(), r.id))
        .catch((e) => this.h.log('resolve failed', { channel: ch.name, error: (e as Error).message }));
    }
  }

  // ---------- approvals in chat ----------
  /** Creates the single-use tokens (only their hashes are stored) and posts the card to every interactive channel. Fire and forget. */
  async onApprovalHeld(a: Approval, routedTo: string[] = []) {
    if (this.h.stopped()) return;
    const approvers = this.h.cfg().notify.chat_approvers;
    const targets = this.channels().filter((c) => c.enabled && (c.config as { interactive?: boolean }).interactive);
    for (const ch of targets) {
      try {
        const client = this.client(ch);
        if (!isInteractive(client)) continue;
        const mint = (action: string) => {
          const token = randomBytes(32).toString('base64url');
          this.h.db().prepare('INSERT INTO wse_approval_tokens (token_id, approval_id, action, approvers, expires_at) VALUES (?,?,?,?,?)').run(tokenId(token), a.approval_id, action, JSON.stringify(approvers), Math.min(a.expires_at, this.h.now() + APPROVAL_TTL_MS));
          return token;
        };
        const redact = (s: string, n: number) => redactText(s).text.slice(0, n);
        const ref = await client.sendApproval({
          approval_id: a.approval_id, severity: a.severity, agent: a.agent_type, user: a.requester, device: this.h.deviceName(), action: redact(`${a.kind}: ${a.request.target}`, 500), what: redact(`${a.agent_type} wants to run ${a.kind}: ${a.request.target}`, 500),
          why: redact((a.escalation_level ? `ESCALATED to tier ${a.escalation_level + 1}${routedTo.length ? ` (${routedTo.join(', ')})` : ''}, nobody has decided yet. ` : '') + (a.reasons.join('; ') || 'Held for approval by policy.'), 1000), expires_at: a.expires_at, action_tokens: { approve: mint('approve'), deny: mint('deny'), kill_session: mint('kill_session') },
        } satisfies ApprovalCard);
        this.h.db().prepare(`INSERT OR REPLACE INTO wse_deliveries (id,alert_id,channel_id,status,external_ref,attempts,created_at,updated_at,severity) VALUES (?,?,?,?,?,1,?,?,?)`).run(randomUUID(), a.approval_id, ch.id, 'delivered', ref.external_ref, this.h.now(), this.h.now(), a.severity);
      } catch (e) {
        this.h.log('approval card failed', { channel: ch.name, error: (e as Error).message });
        this.h.db().prepare(`INSERT OR REPLACE INTO wse_deliveries (id,alert_id,channel_id,status,attempts,last_error,created_at,updated_at,severity) VALUES (?,?,?,?,1,?,?,?,?)`).run(randomUUID(), a.approval_id, ch.id, 'failed', (e as Error).message.slice(0, 500), this.h.now(), this.h.now(), a.severity);
      }
    }
  }

  /** Verified provider callback (chat buttons, ticket webhooks). Returns what happened; never throws for bad input. */
  async handleCallback(channelId: string, req: InboundRequest): Promise<{ ok: boolean; status: number; message: string }> {
    const row = this.h.store.get(channelId);
    if (!row || row.kind !== 'channel') return { ok: false, status: 404, message: 'unknown channel' };
    const client = this.client(row);
    let res: CallbackResult | null = null;
    try { res = client.verifyCallback ? await client.verifyCallback(req) : null; } catch { res = null; }
    if (!res) {
      this.h.audit({ actor: { type: 'system', id: 'cortextrace', role: null, via: 'callback' }, action: 'channel.callback_rejected', category: 'system', target: `${row.type}:${row.name}`, subject: row.id, after: { reason: 'verification failed' } });
      return { ok: false, status: 401, message: 'signature verification failed' };
    }
    const actor = { type: 'user' as const, id: `${row.type}:${res.external_actor_id}`, role: 'approver', via: 'chat' };
    const ctxFor = (reason: string) => ({ actor, reason, channel: row.type });
    if (res.action === 'ticket_closed' || res.action === 'ticket_updated') {
      this.h.audit({ actor: { ...actor, id: `${row.type}:${res.external_ref ?? 'webhook'}`, role: null }, action: `ticket.${res.action === 'ticket_closed' ? 'closed' : 'updated'}`, category: 'system', target: res.target_id, subject: row.id, after: { external_ref: res.external_ref } });
      this.h.db().prepare(`UPDATE wse_deliveries SET status = ? , updated_at = ? WHERE alert_id = ? AND channel_id = ?`).run(res.action === 'ticket_closed' ? 'resolved' : 'delivered', this.h.now(), res.target_id, row.id);
      if (res.action === 'ticket_closed') for (const a of this.h.alertsOfIncident(res.target_id)) if (a.status === 'open') { this.h.ackAlert(a.alert_id, { actor: { type: 'system', id: 'cortextrace', role: null, via: 'callback' }, reason: `closed in ${row.type} (${res.external_ref ?? ''})` }); }
      return { ok: true, status: 200, message: 'ok' };
    }
    const approvers = this.h.cfg().notify.chat_approvers;
    if (!approvers.includes(res.external_actor_id)) {
      this.h.audit({ actor, action: `approval.chat_refused`, category: 'policy', target: res.target_id || res.token_id || '', subject: row.id, after: { why: 'not a configured chat approver' } });
      return { ok: false, status: 403, message: 'you are not allowed to decide from chat' };
    }
    if (res.action === 'acknowledge') {
      try { this.h.ackAlert(res.target_id, ctxFor(`acknowledged in ${row.type}`)); return { ok: true, status: 200, message: 'acknowledged' }; } catch (e) { return { ok: false, status: 404, message: (e as Error).message }; }
    }
    // approve / deny / kill_session: single-use token bound to the approver list
    const db = this.h.db();
    const t = res.token_id ? db.prepare('SELECT * FROM wse_approval_tokens WHERE token_id = ?').get(res.token_id) as any : undefined;
    const want = res.action;
    if (!t || t.action !== want || t.expires_at < this.h.now() || t.used_at != null || !(JSON.parse(t.approvers) as string[]).includes(res.external_actor_id)) {
      this.h.audit({ actor, action: 'approval.chat_refused', category: 'policy', target: t?.approval_id ?? 'unknown', subject: row.id, after: { why: !t ? 'unknown token' : t.used_at != null ? 'token already used' : t.expires_at < this.h.now() ? 'token expired' : 'token does not fit this button or person' } });
      return { ok: false, status: 403, message: 'this button is no longer valid' };
    }
    const used = db.prepare('UPDATE wse_approval_tokens SET used_at = ?, used_by = ? WHERE token_id = ? AND used_at IS NULL').run(this.h.now(), actor.id, res.token_id);
    if (!Number(used.changes)) return { ok: false, status: 409, message: 'this button was already used' };
    db.prepare('UPDATE wse_approval_tokens SET used_at = COALESCE(used_at, ?) WHERE approval_id = ?').run(this.h.now(), t.approval_id); // one decision per approval
    const verdict: Verdict = want === 'approve' ? 'allow_once' : want === 'deny' ? 'deny' : 'deny_kill';
    try {
      await this.h.respond(t.approval_id, verdict, ctxFor(`${want} button in ${row.type} by ${res.external_actor_id}`));
      return { ok: true, status: 200, message: `${want} recorded` };
    } catch (e) { return { ok: false, status: 409, message: (e as Error).message }; }
  }
}
