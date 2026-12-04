// WS-D governance wiring for the engine: consent gate (76 to 78), escalation (79), backups and retention (81).
import { userInfo } from 'node:os';
import type { NotificationChannel } from '../contracts/connectors.ts';
import type { BlobStore } from '../contracts/storage.ts';
import type { ChangeContext, Config } from '../core/config.ts';
import type { AuditInput, EventInput, Severity } from '../core/schema.ts';
import { canonical, type AuditLog } from '../storage/audit.ts';
import type { Store } from '../storage/db.ts';
import { Backups, type LegalHold } from './backup.ts';
import { ConsentService } from './consent.ts';
import { Escalations, wireEscalation, type CausedBy } from './escalation.ts';
import { KeyVault, verifySignature, type KeyProtector } from './keys.ts';
import { Outbox, type FleetTransport } from './outbox.ts';
import { noticeDiff } from './notice.ts';

/** Event types that may be recorded before consent: the consent events themselves and protection changes (item 76 acceptance). */
export const PRE_CONSENT_TYPES: ReadonlySet<string> = new Set(['consent_given', 'consent_withdrawn', 'protection_disabled']);

/** Weakenings that turn a protection layer off (item 79 trigger "protection disabled by any route"), by component. */
const PROTECTION_OFF: [RegExp, 'monitoring' | 'gate' | 'egress' | 'app'][] = [
  [/^pause monitoring$/, 'monitoring'], [/^turn off (process|network|filesystem|otlp) monitoring$/, 'monitoring'],
  [/^turn off the policy gate$/, 'gate'], [/^turn off the egress proxy$/, 'egress'], [/^leave managed consent mode$/, 'app'],
];

export interface GovernanceOptions {
  keyProtector?: KeyProtector | null;
  fleet?: FleetTransport | null;
  channels?: NotificationChannel[];
  replica?: () => BlobStore | null;
  userId?: string;
  consoleUrl?: string;
  /** reporting manager and the managers above, from the identity connector (item 25), for escalation routing */
  managerOf?: (userId: string | null) => { manager: string | null; chain: string[] };
}

export interface GovernanceDeps extends GovernanceOptions {
  store: Store;
  cfg: () => Config;
  audit: AuditLog;
  emit: (e: EventInput) => void;
  alert: (ruleId: string, title: string, reason: string, severity: Severity) => void;
  log: (msg: string, detail: Record<string, unknown>) => void;
  dataDir: string;
  deviceId: string;
  appVersion: string;
  stopped: () => boolean;
  onStateChange: () => void;
}

export function localUserId(): string {
  let u = 'local-user';
  try { u = userInfo().username; } catch { /* keep default */ }
  return `os:${u.replace(/[^A-Za-z0-9._-]/g, '_').slice(0, 120) || 'user'}`;
}

export class Governance {
  readonly keys: KeyVault;
  readonly outbox: Outbox;
  readonly escalations: Escalations;
  readonly consent: ConsentService;
  readonly backups: Backups;
  readonly userId: string;
  private d: GovernanceDeps;
  fleet: FleetTransport | null;
  channels: NotificationChannel[];

  constructor(d: GovernanceDeps) {
    this.d = d;
    this.userId = d.userId ?? localUserId();
    this.fleet = d.fleet ?? null;
    this.channels = d.channels ?? [];
    this.keys = new KeyVault(d.dataDir, d.keyProtector ?? null);
    d.audit.cutKeyPem = () => this.keys.publicKeyPem(); // lazy: the key is created on first use, not at every start
    d.audit.cutKeyPems = () => this.keys.publicKeyPems(); // cuts signed before a key rotation keep verifying
    d.audit.verifySig = verifySignature;
    const appendAudit = (a: AuditInput) => d.audit.append(a);
    this.outbox = new Outbox(d.store);
    this.escalations = new Escalations({
      store: d.store, cfg: d.cfg, audit: appendAudit, alert: d.alert, channels: () => this.channels, log: d.log,
      deviceState: () => this.consent.state() === 'active' ? 'normal' : this.consent.state().replace('_', ' '),
      consoleUrl: d.consoleUrl ?? 'https://console.invalid', managerOf: d.managerOf,
      ship: (e) => { try { this.outbox.enqueue('shipEscalation', { ...wireEscalation(e), caused_by: e.caused_by, flags: e.flags, group_count: e.group_count }, `esc-${e.escalation_id}-${e.status}`); } catch (err) { d.log('escalation not queued for the fleet server', { error: (err as Error).message.slice(0, 200) }); } },
    });
    this.backups = new Backups({
      store: d.store, cfg: d.cfg, keys: this.keys, audit: d.audit, appendAudit, dataDir: d.dataDir, deviceId: d.deviceId, userId: this.userId,
      alert: (id, t, r) => d.alert(id, t, r, 'HIGH'), replica: d.replica,
      shipHold: (h) => this.queueHold(h),
      // only devices linked to a fleet server queue backup results (an unenrolled device would queue them forever)
      ship: (run) => { if (this.fleet) try { this.outbox.enqueue('shipBackupRun', run, `bak-${run.backup_id}-${run.status}-${run.verified ? 'v' : 'u'}`); } catch (err) { d.log('backup run not queued for the fleet server', { error: (err as Error).message.slice(0, 200) }); } },
    });
    this.consent = new ConsentService({
      store: d.store, cfg: d.cfg, keys: this.keys, audit: appendAudit, emit: d.emit, outbox: this.outbox, escalations: this.escalations,
      deviceId: d.deviceId, userId: this.userId, appVersion: d.appVersion, legalHold: () => this.backups.held(), onStateChange: d.onStateChange,
      selectiveWipe: () => { this.consent.wipeWorkProfile(); d.alert('consent.byod_wipe_due', 'Work profile data removal is due', 'The grace period after consent was withdrawn on this personal device has ended. Company data in the work profile is removed by your organisation (selective wipe).', 'MEDIUM'); },
    });
  }

  /** The collection gate: before consent (or after withdrawal) only consent and protection events are recorded. */
  allows(eventType: string): boolean { return PRE_CONSENT_TYPES.has(eventType) || this.consent.collecting(); }

  /** Optional capabilities turn off at once when not consented (content capture -> metadata only). */
  effectivePrivacy(c: Config): Config['privacy'] {
    return this.consent.capability('content_capture') ? c.privacy : { ...c.privacy, prompts: 'metadata', tool_output: 'metadata' };
  }

  /** Holds made on this device go to the fleet server too, so the copy of the data kept there is held as well (WSC-33). */
  queueHold(h: LegalHold) {
    if (!this.fleet) return;
    try { this.outbox.enqueue('shipLegalHold', h, `hold-${h.hold_id}-${h.released_at ? 'released' : 'active'}`); } catch (err) { this.d.log('legal hold not queued for the fleet server', { error: (err as Error).message.slice(0, 200) }); }
  }
  /** When the device links to a fleet server: holds created before that are shipped too. */
  shipExistingHolds() { for (const h of this.backups.holds(true)) this.queueHold(h); }

  /** Non-null while agents may run read-only actions only (pending notice, restricted mode, work profile off). */
  gateRestriction(): string | null {
    const s = this.consent.state();
    if (s === 'pending') return 'waiting for the privacy notice to be acknowledged on this device: only read-only actions run';
    if (s === 'restricted') return 'restricted mode: baseline monitoring consent was withdrawn on this company device; only read-only actions run';
    if (s === 'work_profile_off') return 'the work profile is off on this device; only read-only actions run';
    return null;
  }

  /** After every applied config change (its audit entry is already written). */
  onConfigChange(before: Config, after: Config, ctx: ChangeContext, weakenings: string[], auditSeq: number) {
    const hits = weakenings.map((w) => PROTECTION_OFF.find(([re]) => re.test(w))?.[1]).filter((x): x is NonNullable<typeof x> => !!x);
    if (!hits.length) return;
    const by: CausedBy = ctx.actor.type === 'system' ? 'system' : ctx.actor.role === 'admin' && before.consent.device_mode !== 'personal' ? 'admin' : 'user';
    for (const component of new Set(hits)) {
      this.d.emit({ event_type: 'protection_disabled', source: 'engine', agent_type: 'cortextrace', severity: 'MEDIUM', payload: { component, route: 'setting', by, audit_seq: auditSeq } });
    }
    // Personal devices belong to the user: nobody else is told. Company and work-profile devices escalate (item 79).
    if (before.consent.device_mode === 'personal') return;
    this.escalations.raise({ trigger: 'protection_disabled', user_id: this.userId, device_id: this.d.deviceId, caused_by: by, actor: ctx.actor.id, detail: [...new Set(hits)].join(', ') });
    void after;
  }

  /** Admin preview (item 76 UI): every published notice version per language, with the line diff to the previous version. */
  noticeVersions() {
    const v = this.consent.noticeVersions();
    return v.map((x, i) => ({ ...x, diff: Object.fromEntries(Object.entries(x.texts).map(([lang, text]) => [lang, noticeDiff(v[i + 1]?.texts[lang] ?? '', text)])) }));
  }

  /**
   * Rotates the governance signing key (WSC-33): owner or admin, audited. The new key is signed by the old one for the fleet server;
   * consent records still waiting in the outbox are signed again with the new key (a leaked old key must not go on signing, and the
   * server accepts only the pinned key). Delivery happens at the next outbox flush, which presents the proof before anything else.
   */
  rotateKey(ctx: ChangeContext): { fingerprint: string } {
    if (!['owner', 'admin'].includes(ctx.actor.role ?? '')) throw new Error('forbidden: rotating the governance key needs the owner or admin role');
    const before = this.keys.fingerprint();
    this.keys.rotate();
    const db = this.d.store.db;
    for (const r of db.prepare(`SELECT id, body FROM ws_d_outbox WHERE op = 'shipConsent'`).all() as { id: number; body: string }[]) {
      const { device_signature: _old, ...rest } = JSON.parse(r.body) as Record<string, unknown>;
      db.prepare('UPDATE ws_d_outbox SET body = ?, next_at = 0 WHERE id = ?').run(JSON.stringify({ ...rest, device_signature: this.keys.sign(canonical(rest)) }), r.id);
    }
    this.d.audit.append({ actor: ctx.actor, action: 'governance_key.rotated', category: 'privilege', target: 'governance_key', after: { from: before, to: this.keys.fingerprint() }, reason: ctx.reason ?? null });
    return { fingerprint: this.keys.fingerprint() };
  }

  /** Settings, Backups and retention (item 81): last run per type, replica health, the retention table and the holds. */
  backupStatus() {
    const c = this.d.cfg();
    const runs = this.backups.runs(50);
    const last = (type: string) => runs.find((r: any) => r.type === type) ?? null;
    const lastOk = (type: string) => runs.find((r: any) => r.type === type && r.status === 'ok') ?? null;
    const rep = this.backups.replica();
    let replica: { configured: boolean; healthy: boolean; location: string | null } = { configured: false, healthy: false, location: null };
    if (rep) { let healthy = false; try { rep.list('', null, 1); healthy = true; } catch { /* unreachable */ } replica = { configured: true, healthy, location: c.backup.replica_location ?? 'fleet object store' }; }
    return {
      schedule: c.backup.schedule, drill: c.backup.restore_drill, due: this.backups.due(), encryption: { cipher: 'AES-256-GCM', key_protection: this.keys.protection, key_fingerprint: this.keys.fingerprint(), recovery_key: !!c.backup.recovery_public_key },
      last_backup: last('endpoint_logs'), last_ok_backup: lastOk('endpoint_logs'), last_drill: last('restore_drill'), last_verified_restore: lastOk('restore_drill'), replica,
      retention: [
        { type: 'events, detections and alerts', value: `${c.retention.days} days` }, { type: 'audit log', value: `${c.audit.retention_years} years (signed cut)` },
        { type: 'consent records', value: `${c.consent.record_retention_years} years` }, { type: 'local backups', value: `${c.backup.keep_local} newest copies` },
        { type: 'replica backups', value: `${c.backup.keep_days} days (WORM lock cannot be shortened)` },
      ],
      holds: this.backups.holds(true), runs, held: this.backups.held(),
    };
  }

  /** Every minute: SLA, wipe grace, outbox delivery, scheduled backups and drills. */
  async tick(now = Date.now()) {
    if (this.d.stopped()) return;
    this.escalations.tick(now);
    this.consent.tick(now);
    const due = this.backups.due(now);
    if (due.backup) this.backups.run();
    else if (due.drill) this.backups.drill();
    await this.outbox.flush(this.fleet, this.d.stopped);
  }

  /** Daily retention jobs: consent records, backups, audit prefix (signed cut). Each paused by a legal hold, each audited. */
  retention(now = Date.now()) {
    if (this.d.stopped()) return;
    this.consent.applyRetention(now);
    this.backups.applyRetention(now);
    this.backups.auditRetention(now);
  }
}
