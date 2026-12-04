// Items 76 to 78: consent and notice acknowledgement per user and device, withdrawal, and the collection gate.
// Records are append-only, device-signed (Ed25519 over canonical(record without device_signature)) and linked into the
// audit chain; managed devices also ship them to the fleet server (/v2/devices/self/consents) through the outbox.
import { createHash, randomUUID } from 'node:crypto';
import { createWriteStream } from 'node:fs';
import { consentRecord } from '../contracts/fleet.ts';
import type { ChangeContext, Config } from '../core/config.ts';
import type { AuditInput, EventInput } from '../core/schema.ts';
import { canonical } from '../storage/audit.ts';
import type { Store } from '../storage/db.ts';
import type { KeyVault } from './keys.ts';
import { buildNotice, noticeItems, type FleetNotice, type Notice, type Tier } from './notice.ts';
import type { Outbox } from './outbox.ts';
import type { Escalations, Trigger } from './escalation.ts';
import type { z } from 'zod';

export type ConsentRecord = z.infer<typeof consentRecord>;
export type Method = ConsentRecord['method'];
/** not_required: personal mode (v1). pending: no consent yet. active: collecting. restricted: baseline withdrawn on a company device. work_profile_off: personal device withdrawn. */
export type ConsentState = 'not_required' | 'pending' | 'active' | 'restricted' | 'work_profile_off';

export interface ConsentDeps {
  store: Store;
  cfg: () => Config;
  keys: KeyVault;
  audit: (a: AuditInput) => { seq: number };
  emit: (e: EventInput) => void;
  outbox: Outbox;
  escalations: Escalations;
  deviceId: string;
  userId: string;
  appVersion: string;
  /** a legal hold covers this user or device: deletion pauses (item 81) */
  legalHold: () => boolean;
  onStateChange: () => void;
  /** item 69 selective wipe of company data (WS-H/WS-C); default raises an alert */
  selectiveWipe: () => void;
}

type Row = Record<string, any>;
/** company data collected on this device (item 74); never the audit chain, consent records, config, keys or sensor_commands */
const WIPE_TABLES = ['events', 'detections', 'alerts', 'sessions', 'gate_decisions', 'approvals', 'content_provenance',
  'sensor_quarantine', 'sensor_ransomware_events', 'sensor_file_cache_entries', 'sensor_compliance_checks', 'sensor_vulnerabilities', 'sensor_browser_extensions', 'sensor_dlp_events', 'sensor_mail_verdicts'] as const;
const sha = (s: string) => createHash('sha256').update(s).digest('hex');

export class ConsentService {
  private d: ConsentDeps;
  private publishedVersion: string | null = null;
  constructor(d: ConsentDeps) { this.d = d; }

  get mode() { return this.d.cfg().consent.device_mode; }
  private kv(key: string): string | null { return ((this.d.store.db.prepare('SELECT value FROM kv WHERE key = ?').get(key) as Row | undefined)?.value as string) ?? null; }
  private kvSet(key: string, v: string | null) {
    if (v == null) this.d.store.db.prepare('DELETE FROM kv WHERE key = ?').run(key);
    else this.d.store.db.prepare('INSERT INTO kv (key, value) VALUES (?, ?) ON CONFLICT(key) DO UPDATE SET value = excluded.value').run(key, v);
  }

  fleetNotice(): FleetNotice | null { const v = this.kv('consent.fleet_notice'); return v ? JSON.parse(v) : null; }

  /** Called by the fleet bundle applier (WS-C) after the bundle signature is verified; the text cannot be edited locally. */
  setFleetNotice(n: FleetNotice | null, ctx: ChangeContext) {
    const before = this.fleetNotice();
    this.kvSet('consent.fleet_notice', n ? JSON.stringify(n) : null);
    this.d.audit({ actor: ctx.actor, action: 'notice.fleet_text_applied', category: 'consent', target: n?.version ?? 'none', before: before ? { version: before.version, sha256: before.sha256 } : null, after: n ? { version: n.version, sha256: n.sha256, languages: Object.keys(n.texts) } : null });
    this.d.onStateChange();
  }

  notice(language = 'en'): Notice {
    const n = buildNotice(this.d.cfg(), this.fleetNotice(), language);
    if (n.version !== this.publishedVersion) this.publish(n);
    return n;
  }

  /** notice_versions: every version this device has shown, published once and audited (item 80: notice versions published). */
  private publish(n: Notice) {
    this.publishedVersion = n.version;
    const exists = this.d.store.db.prepare('SELECT 1 FROM ws_d_notice_versions WHERE version = ?').get(n.version);
    if (exists) return;
    const texts = Object.fromEntries(n.languages.map((l) => [l, l === n.language ? n.text : buildNotice(this.d.cfg(), this.fleetNotice(), l).text]));
    this.d.store.db.prepare('INSERT INTO ws_d_notice_versions (version, sha256, tenant_id, generated_from_config_sha, source, legal_review, texts, published_at) VALUES (?,?,?,?,?,?,?,?)')
      .run(n.version, n.sha256, null, n.config_sha256, n.source, n.legal_review, JSON.stringify({ texts, summary: n.summary, items: n.items, categories: n.categories }), Date.now());
    this.d.audit({ actor: { type: 'system', id: 'cortextrace', role: null, via: 'engine' }, action: 'notice.published', category: 'consent', target: n.version, after: { sha256: n.sha256, source: n.source, legal_review: n.legal_review, items: n.items.map((i) => i.id) } });
  }

  noticeVersions(): { version: string; sha256: string; source: string; legal_review: string; published_at: number; texts: Record<string, string>; items: unknown }[] {
    return (this.d.store.db.prepare('SELECT * FROM ws_d_notice_versions ORDER BY published_at DESC LIMIT 100').all() as Row[])
      .map((r) => { const t = JSON.parse(r.texts); return { version: r.version, sha256: r.sha256, source: r.source, legal_review: r.legal_review, published_at: r.published_at, texts: t.texts, items: t.items }; });
  }

  /** Latest record for this user on this device. */
  latest(): (ConsentRecord & { device_id: string; audit_seq: number; tier: Tier }) | null {
    const r = this.d.store.db.prepare('SELECT * FROM ws_d_consents WHERE user_id = ? AND device_id = ? ORDER BY rec_id DESC LIMIT 1').get(this.d.userId, this.d.deviceId) as Row | undefined;
    return r ? { ...JSON.parse(r.record), device_id: r.device_id, audit_seq: r.audit_seq, tier: r.tier } : null;
  }

  private baseItem() { return noticeItems(this.d.cfg())[0]!.id; }

  /** Baseline collection is allowed (personal mode always: v1 behaviour). */
  collecting(): boolean {
    if (this.mode === 'personal') return true;
    const l = this.latest();
    return !!l && l.status === 'given' && l.choices[this.baseItem()] === true;
  }

  /** An optional capability may run. Personal mode: the user's own setting decides (v1). */
  capability(id: string): boolean {
    if (this.mode === 'personal') return true;
    const l = this.latest();
    return !!l && l.status === 'given' && l.choices[id] === true;
  }

  state(): ConsentState {
    if (this.mode === 'personal') return 'not_required';
    const l = this.latest();
    if (!l) return 'pending';
    if (this.collecting()) return 'active';
    return this.mode === 'work_profile' ? 'work_profile_off' : 'restricted';
  }

  status(language = 'en') {
    const notice = this.notice(language);
    const latest = this.latest();
    const required = this.mode !== 'personal' || this.d.cfg().consent.require_for_personal_mode;
    const lastWithdraw = Number(this.kv('consent.last_withdraw_at') ?? 0);
    const limitMs = this.d.cfg().consent.withdraw_rate_limit_min * 60_000;
    const wipeAt = this.kv('consent.byod_wipe_at');
    return {
      mode: this.mode, state: this.state(), required, notice, latest,
      // first run, a notice version change, a new device or a new OS user (each has its own records)
      needs_prompt: required && (!latest || (latest.status === 'given' && latest.notice_version !== notice.version)),
      blocking: this.mode !== 'personal',
      items: notice.items.map((i) => ({ ...i, granted: this.mode === 'personal' ? latest?.status === 'given' && latest.choices[i.id] !== false : latest?.status === 'given' && latest.choices[i.id] === true })),
      withdraw_available_at: lastWithdraw && Date.now() - lastWithdraw < limitMs ? lastWithdraw + limitMs : null,
      byod_wipe_at: wipeAt ? Number(wipeAt) : null,
      user_id: this.d.userId, device_id: this.d.deviceId,
      escalations: this.d.escalations.list().filter((e) => e.user_id === this.d.userId).slice(0, 20),
    };
  }

  private append(rec: Omit<ConsentRecord, 'device_signature'>, tier: Tier, ctx: ChangeContext, action: string, extra: { escalation_id?: string } = {}) {
    const device_signature = this.d.keys.sign(canonical(rec));
    const full = consentRecord.parse({ ...rec, device_signature });
    return this.d.store.tx(() => {
      const a = this.d.audit({
        actor: ctx.actor, action, category: 'consent', target: full.consent_id, subject: full.user_id,
        after: { notice_version: full.notice_version, notice_sha256: full.notice_sha256, status: full.status, choices: full.choices, method: full.method, record_sha256: sha(canonical(full)) },
        reason: ctx.reason ?? null, links: extra.escalation_id ? { escalation_id: extra.escalation_id } : {},
      });
      this.d.store.db.prepare(`INSERT INTO ws_d_consents (consent_id, user_id, device_id, tier, notice_version, notice_sha256, language, choices, status, method, given_at, withdrawn_at, app_version, device_signature, shared_comment, record, audit_seq, created_at)
        VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)`).run(full.consent_id, full.user_id, this.d.deviceId, tier, full.notice_version, full.notice_sha256, full.language, JSON.stringify(full.choices), full.status,
        full.method, full.given_at, full.withdrawn_at, full.app_version, full.device_signature, full.shared_comment, JSON.stringify(full), a.seq, Date.now());
      // Personal-mode records never leave the device; managed devices ship them (offline: queued, sent on reconnect).
      if (this.mode !== 'personal') this.d.outbox.enqueue('shipConsent', full, `consent-${full.consent_id}-${full.status}-${a.seq}`.slice(0, 128));
      return { record: full, audit_seq: a.seq };
    });
  }

  /**
   * Consent or acknowledgement. `choices` has one entry per notice item; the base item must be true ("I agree").
   * Desktop: a click in the app window. Headless: an admin accepts on behalf of the service account (reason required).
   */
  give(choices: Record<string, boolean>, ctx: ChangeContext, opts: { language?: string; method?: Method; notice_version?: string } = {}) {
    const method = opts.method ?? 'click';
    if (method === 'click' && ctx.actor.via !== 'desktop') throw new Error('forbidden: consent is given in the desktop app');
    if (method === 'admin_on_behalf' && (ctx.actor.role !== 'admin' || !ctx.reason?.trim() || this.mode !== 'headless')) throw new Error('forbidden: admin acceptance on behalf is for headless service accounts, by an admin, with a reason');
    const notice = this.notice(opts.language);
    if (opts.notice_version && opts.notice_version !== notice.version) throw new Error('conflict: the notice changed while it was shown; read the new version');
    const items = notice.items;
    const unknown = Object.keys(choices).filter((k) => !items.some((i) => i.id === k));
    if (unknown.length) throw new Error(`unknown consent items: ${unknown.join(', ')}`);
    const base = items[0]!;
    if (choices[base.id] !== true) throw new Error(`the ${base.id} item must be accepted to give consent; use Not now to decide later`);
    const now = Date.now();
    const prev = this.latest();
    if (prev && prev.status === 'given') {
      const { device_id: _d, audit_seq: _s, tier: prevTier, device_signature: _sig, ...old } = prev;
      this.append({ ...old, status: 'superseded' }, prevTier, ctx, 'consent.superseded');
    }
    const full = Object.fromEntries(items.map((i) => [i.id, choices[i.id] === true]));
    const r = this.append({
      consent_id: randomUUID(), user_id: this.d.userId, notice_version: notice.version, notice_sha256: notice.sha256, language: notice.language, choices: full,
      status: 'given', method, given_at: now, withdrawn_at: null, app_version: this.d.appVersion, shared_comment: null,
    }, base.tier, ctx, 'consent.given');
    this.d.emit({ event_type: 'consent_given', source: 'engine', agent_type: 'cortextrace', severity: 'INFO', payload: { consent_id: r.record.consent_id, notice_version: notice.version, notice_sha256: notice.sha256, language: notice.language, items: Object.keys(full).filter((k) => full[k]), method } });
    this.kvSet('consent.byod_wipe_at', null); // re-consenting cancels a pending selective wipe
    this.d.escalations.resolveByReconsent(this.d.userId, ctx);
    this.d.onStateChange();
    return r;
  }

  /** "Not now": nothing is collected that needs consent; recorded, no escalation. */
  defer(ctx: ChangeContext) {
    this.d.audit({ actor: ctx.actor, action: 'consent.deferred', category: 'consent', target: this.notice().version, subject: this.d.userId });
  }

  /**
   * Withdrawal (item 78). Only from the desktop app window (an agent or script cannot call this: no HTTP route, and the
   * actor must come in over IPC). One change per `withdraw_rate_limit_min`; a refused attempt is still recorded.
   */
  withdraw(items: string[], ctx: ChangeContext, opts: { comment?: string | null; share_comment?: boolean } = {}) {
    if (ctx.actor.via !== 'desktop' || ctx.actor.type !== 'user') throw new Error('forbidden: consent can be withdrawn only in the desktop app');
    const cfg = this.d.cfg();
    const now = Date.now();
    const last = Number(this.kv('consent.last_withdraw_at') ?? 0);
    const limit = cfg.consent.withdraw_rate_limit_min * 60_000;
    if (last && now - last < limit) {
      this.d.audit({ actor: ctx.actor, action: 'consent.change_rate_limited', category: 'consent', target: items.join(',').slice(0, 200), subject: this.d.userId, after: { available_at: last + limit } });
      throw new Error(`rate_limited: one consent change per ${cfg.consent.withdraw_rate_limit_min} minutes; try again after ${new Date(last + limit).toISOString()}`);
    }
    const prev = this.latest();
    if (!prev || prev.status !== 'given') throw new Error('nothing to withdraw: no consent is currently given');
    const base = this.baseItem();
    const choices = { ...prev.choices };
    const withdrawn = items.filter((i) => choices[i] === true);
    if (!withdrawn.length) throw new Error('nothing to withdraw: these items are not granted');
    const baseOut = withdrawn.includes(base);
    for (const k of baseOut ? Object.keys(choices) : withdrawn) choices[k] = false;
    const tier: Tier = baseOut ? (prev.tier === 'personal_device' ? 'personal_device' : 'baseline') : 'optional';
    const managed = this.mode !== 'personal';
    const trigger: Trigger = tier === 'baseline' ? 'baseline_consent_withdrawn' : tier === 'personal_device' ? 'personal_consent_withdrawn' : 'optional_consent_withdrawn';
    const shared = opts.share_comment && opts.comment?.trim() ? opts.comment.trim().slice(0, 2000) : null;
    // The escalation exists before the record so the record, the event and the audit entry link to it.
    const esc = managed ? this.d.escalations.raise({ trigger, user_id: this.d.userId, device_id: this.d.deviceId, caused_by: 'user', actor: this.d.userId, shared_comment: shared }) : null;
    const { device_id: _d, audit_seq: _s, tier: _t, device_signature: _sig, ...old } = prev;
    const r = this.append({ ...old, choices, status: baseOut ? 'withdrawn' : 'given', withdrawn_at: now, shared_comment: shared }, tier, ctx, 'consent.withdrawn', esc ? { escalation_id: esc.escalation_id } : {});
    this.kvSet('consent.last_withdraw_at', String(now));
    this.d.emit({ event_type: 'consent_withdrawn', source: 'engine', agent_type: 'cortextrace', severity: managed && baseOut ? 'MEDIUM' : 'INFO', payload: { consent_id: prev.consent_id, notice_version: prev.notice_version, items: withdrawn, tier, escalation_id: esc?.escalation_id ?? null } });
    let deletion: { deleted: number; held: boolean } | null = null;
    if (withdrawn.includes('content_capture') || (baseOut && prev.choices['content_capture'])) deletion = this.deleteContent(prev.given_at ?? 0, ctx);
    let wipe_at: number | null = null;
    if (baseOut && tier === 'personal_device') {
      wipe_at = now + cfg.consent.byod_wipe_grace_h * 3600_000;
      this.kvSet('consent.byod_wipe_at', String(wipe_at));
      this.d.audit({ actor: ctx.actor, action: 'consent.byod_wipe_scheduled', category: 'data_lifecycle', target: this.d.deviceId, subject: this.d.userId, after: { wipe_at, grace_h: cfg.consent.byod_wipe_grace_h } });
    }
    this.d.onStateChange();
    return { record: r.record, escalation_id: esc?.escalation_id ?? null, state: this.state(), deletion, wipe_at };
  }

  /** Data collected under content capture is anonymised (prompt and output text removed), unless a legal hold applies. */
  deleteContent(since: number, ctx: ChangeContext) {
    if (this.d.legalHold()) {
      this.d.audit({ actor: ctx.actor, action: 'data.deletion_paused', category: 'data_lifecycle', target: 'content_capture', subject: this.d.userId, after: { reason: 'legal hold' } });
      return { deleted: 0, held: true };
    }
    const n = Number(this.d.store.db.prepare(`UPDATE events SET payload = json_remove(payload, '$.prompt', '$.output') WHERE ts >= ? AND (json_extract(payload, '$.prompt') IS NOT NULL OR json_extract(payload, '$.output') IS NOT NULL)`).run(since).changes);
    this.d.audit({ actor: ctx.actor, action: 'data.deleted', category: 'data_lifecycle', target: 'content_capture', subject: this.d.userId, after: { events_anonymised: n, since } });
    return { deleted: n, held: false };
  }

  /**
   * The one selective wipe of company data on this device (items 69, 74): the BYOD grace expiry and a fleet-signed wipe_selective both call it.
   * It removes what CorteXtrace collected on this device (events, sessions, detections, alerts, gate decisions, approvals, content provenance and
   * the sensor's endpoint tables) and anonymises prompt and output text; it keeps the audit chain, the consent records, configuration and the
   * sensor command history (the evidence of the wipe itself). A legal hold pauses all of it. Files held by the native sensor (quarantine, ransomware
   * file cache) are the sensor's to purge: this process only removes their index rows.
   */
  wipeWorkProfile(): { deleted: number; held: boolean } {
    const ctx = { actor: { type: 'system', id: 'cortextrace', role: null, via: 'engine' }, reason: 'selective wipe of company data' } as ChangeContext;
    const text = this.deleteContent(0, ctx);
    if (text.held) return text;
    const db = this.d.store.db;
    let rows = 0;
    db.exec('BEGIN');
    try {
      for (const t of WIPE_TABLES) rows += Number(db.prepare(`DELETE FROM ${t}`).run().changes);
      db.exec('COMMIT');
    } catch (e) { db.exec('ROLLBACK'); throw e; }
    this.d.audit({ actor: ctx.actor, action: 'data.deleted', category: 'data_lifecycle', target: 'work_profile', subject: this.d.userId, after: { rows_removed: rows, tables: WIPE_TABLES.length } });
    return { deleted: text.deleted + rows, held: false };
  }

  /** Periodic: the work-profile selective wipe after the grace period; consent record retention. */
  tick(now = Date.now()) {
    const wipeAt = Number(this.kv('consent.byod_wipe_at') ?? 0);
    if (wipeAt && now >= wipeAt) {
      this.kvSet('consent.byod_wipe_at', null);
      this.d.audit({ actor: { type: 'system', id: 'cortextrace', role: null, via: 'engine' }, action: 'consent.byod_wipe_due', category: 'data_lifecycle', target: this.d.deviceId, subject: this.d.userId });
      this.d.selectiveWipe();
    }
  }

  /** Records older than consent.record_retention_years that are no longer the current one; paused by a legal hold. */
  applyRetention(now = Date.now()) {
    if (this.d.legalHold()) return 0;
    const cutoff = now - this.d.cfg().consent.record_retention_years * 365 * 86400_000;
    const n = Number(this.d.store.db.prepare(`DELETE FROM ws_d_consents WHERE created_at < ? AND rec_id NOT IN (SELECT MAX(rec_id) FROM ws_d_consents GROUP BY user_id, device_id)`).run(cutoff).changes);
    if (n) this.d.audit({ actor: { type: 'system', id: 'cortextrace', role: null, via: 'engine' }, action: 'consent.records_expired', category: 'data_lifecycle', target: 'ws_d_consents', after: { deleted: n, retention_years: this.d.cfg().consent.record_retention_years } });
    return n;
  }

  /** Own history, newest first (Settings, Privacy). */
  history(limit = 500) {
    return (this.d.store.db.prepare('SELECT record, device_id, audit_seq, created_at, tier FROM ws_d_consents WHERE user_id = ? ORDER BY rec_id DESC LIMIT ?').all(this.d.userId, Math.min(limit, 500)) as Row[])
      .map((r) => ({ ...JSON.parse(r.record) as ConsentRecord, device_id: r.device_id as string, audit_seq: r.audit_seq as number, received_at: r.created_at as number, tier: r.tier as Tier }));
  }

  /** Admin view (item 77, GET /v2/consents): this device's records, filterable; current = latest per user and device. */
  list(q: { user?: string; device?: string; status?: string } = {}, limit = 500) {
    const rows = this.d.store.db.prepare('SELECT record, device_id, audit_seq, created_at, tier FROM ws_d_consents ORDER BY rec_id DESC LIMIT 5000').all() as Row[];
    const seen = new Set<string>();
    const out = rows.map((r) => {
      const rec = JSON.parse(r.record) as ConsentRecord;
      const k = `${rec.user_id}|${r.device_id}`;
      const current = !seen.has(k);
      seen.add(k);
      return { ...rec, device_id: r.device_id as string, audit_seq: r.audit_seq as number, tier: r.tier as Tier, current };
    });
    return out.filter((r) => (!q.user || r.user_id === q.user) && (!q.device || r.device_id === q.device) && (!q.status || r.status === q.status)).slice(0, Math.min(limit, 500));
  }

  /** JSONL download: one signed record per line, then a trailer with the device public key that verifies them. */
  export(file: string): Promise<{ count: number }> {
    const rows = this.history(500).reverse();
    return new Promise((resolve, reject) => {
      const out = createWriteStream(file, { mode: 0o600 });
      out.on('error', reject);
      for (const r of rows) out.write(`${JSON.stringify(r)}\n`);
      out.write(`${JSON.stringify({ type: 'trailer', count: rows.length, signed_over: 'canonical(record without device_signature, device_id, audit_seq, received_at, tier)', alg: 'Ed25519', public_key: this.d.keys.publicKeyPem(), fingerprint: this.d.keys.fingerprint() })}\n`);
      out.end(() => resolve({ count: rows.length }));
    });
  }
}
