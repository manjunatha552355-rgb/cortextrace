// WS-E integrations hub: owns the connector workers of the local engine (SIEM export, identity, notifications,
// posture, mail correlation, labels, inventory, account binding) and their timers. Created by the Engine; every timer
// checks engine.stopped and stop() waits for in-flight work before the store closes.
import type { Engine } from '../core/engine.ts';
import { rowToEvent } from '../storage/db.ts';
import { envCredentials, type CredentialResolver, type Fetch } from './net.ts';
import { ExportPipeline } from './siem.ts';
import { RuleManager } from './rules.ts';
import { ConnectorStore } from './connectors.ts';
import { IdentityService } from './identity.ts';
import { NotificationService } from './notify.ts';
import { PostureService } from './posture.ts';
import { LabelService } from './labels.ts';
import { MailCorrelator, createMail } from './mail.ts';
import { MdmService } from './mdm.ts';
import { InventoryService, hostProbe } from './inventory.ts';
import type { DeployPackage } from '../contracts/connectors.ts';
import { AccountService } from './accounts.ts';
import { setScopeResolver } from '../gate/policy.ts';
import type { AgentEvent } from '../core/schema.ts';
import { checkChange, type ChangeContext } from '../core/config.ts';
import type { AuditInput } from '../core/schema/audit.ts';

export interface IntegrationDeps { fetch: Fetch; credentials: CredentialResolver; tls?: import("node:tls").ConnectionOptions }

export class Integrations {
  readonly engine: Engine;
  /** injectable for tests and for the secrets broker (keychain/kms credential refs) */
  readonly deps: IntegrationDeps = { fetch: (u, i) => globalThis.fetch(u, i), credentials: envCredentials };
  readonly exports: ExportPipeline;
  readonly rules: RuleManager;
  readonly store: ConnectorStore;
  readonly identity: IdentityService;
  readonly accounts: AccountService;
  readonly notify: NotificationService;
  readonly posture: PostureService;
  readonly labels: LabelService;
  readonly mail: MailCorrelator;
  readonly mdm: MdmService;
  readonly inventory: InventoryService;
  private timers: NodeJS.Timeout[] = [];
  private inflight = new Set<Promise<unknown>>();
  /** names of the jobs in flight, for the shutdown log */
  private running = new Map<Promise<unknown>, string>();
  /** Aborted by stop(): kills commands a background scan is still running, so quitting never waits for them. */
  private readonly abort = new AbortController();

  constructor(engine: Engine) {
    this.engine = engine;
    const db = () => engine.store.db;
    // deps are read through getters so tests (and the broker) can replace them after construction
    const deps = { get fetch() { return self.deps.fetch; }, get credentials() { return self.deps.credentials; } };
    const self = this;
    this.exports = new ExportPipeline({
      db,
      readEvents: (afterId, limit) => (db().prepare('SELECT * FROM events WHERE id > ? ORDER BY id LIMIT ?').all(afterId, limit) as any[]).map((r) => ({ id: Number(r.id), event: rowToEvent(r) })),
      firstTsAfter: (afterId) => (db().prepare('SELECT ts FROM events WHERE id > ? ORDER BY id LIMIT 1').get(afterId) as { ts: number } | undefined)?.ts ?? null,
      idAtOrAfter: (ts) => Number((db().prepare('SELECT COALESCE(MIN(id), (SELECT COALESCE(MAX(id), 0) + 1 FROM events)) id FROM events WHERE ts >= ?').get(ts) as { id: number }).id),
      batchSize: () => engine.cfg().export.batch_size,
      maxLagAlertS: () => engine.cfg().export.max_lag_alert_s,
      alert: (name, lag) => engine.systemAlert('export.lag', 'SIEM export is lagging', `Destination ${name} is ${lag} s behind (limit ${engine.cfg().export.max_lag_alert_s} s). Events are kept and delivered when it recovers.`, 'MEDIUM'),
      stopped: () => engine.stopped,
    }, deps);
    this.rules = new RuleManager({ db, disabledBuiltins: () => engine.cfg().detection.disabled_rules, now: () => Date.now() });
    engine.detector.extensions.push(this.rules.extension);
    this.store = new ConnectorStore({ db, audit: (a) => engine.audit.append(a), now: () => Date.now() });
    this.identity = new IdentityService({ db, store: this.store, deps: () => this.deps, audit: (a) => engine.audit.append(a), now: () => Date.now(), windowS: () => engine.cfg().identity.signal_window_s, stopped: () => engine.stopped });
    this.accounts = new AccountService({ db, cfg: () => engine.cfg(), identity: this.identity, home: engine.home, now: () => Date.now() });
    engine.detector.extensions.push(this.identity.extension, this.accounts.extension);
    this.notify = new NotificationService({
      db, store: this.store, deps: () => this.deps, audit: (a) => engine.audit.append(a), now: () => Date.now(), cfg: () => engine.cfg(), stopped: () => engine.stopped,
      respond: (id, verdict, ctx) => engine.gate.respond(id, verdict, ctx), ackAlert: (id, ctx) => engine.setAlertStatus(id, 'acknowledged', ctx),
      alertsOfIncident: (inc) => (db().prepare('SELECT * FROM alerts WHERE incident_id = ?').all(inc) as any[]), getApproval: (id) => engine.gate.approvals.get(id),
      deviceName: () => engine.deviceId, systemAlert: (r, t, why) => engine.systemAlert(r, t, why, 'MEDIUM'), log: (m, x) => engine.log.warn('integrations', m, x),
    });
    this.mdm = new MdmService({ db, store: this.store, deps: () => this.deps, now: () => Date.now(), stopped: () => engine.stopped });
    this.inventory = new InventoryService({
      db, deviceId: engine.deviceId, now: () => Date.now(), probe: () => hostProbe(undefined, engine.home, this.abort.signal), audit: (a) => engine.audit.append(a), stopped: () => engine.stopped,
      extra: () => (engine.store.listInventory('mcp_server') as { name?: string; client?: string; config_file?: string }[]).filter((m) => m.name).map((m) => ({ kind: 'mcp_server' as const, name: String(m.name), path: m.config_file ?? null })),
    });
    this.labels = new LabelService({ db, cfg: () => engine.cfg(), now: () => Date.now(), audit: (a) => engine.audit.append(a), fetch: () => this.deps.fetch, credentials: () => this.deps.credentials });
    this.mail = new MailCorrelator({ cfg: () => engine.cfg(), companyDomains: () => engine.cfg().accounts.company_domains.map((d) => d.toLowerCase()) });
    engine.detector.extensions.push(this.labels.extension, this.mail.extension);
    this.posture = new PostureService({
      db, cfg: () => engine.cfg(), identity: this.identity, now: () => Date.now(), deviceId: engine.deviceId,
      health: () => ({ paused: engine.cfg().monitoring.paused, db_ok: engine.health.db_ok, collectors_failing: [...(engine.supervisor?.status.values() ?? [])].filter((c) => c.consecutive_failures >= 3).length }),
      uninstrumented: () => {
        const running = new Set(engine.store.listAgents().filter((a) => a.running).map((a) => a.agent_type));
        return [...new Set(engine.integrations().filter((i) => i.kind === 'hooks' && !i.installed && running.has(i.adapter_id)).map((i) => i.adapter_id))];
      },
    });
    engine.alerts.listeners.push((o, d) => this.notify.onAlert(o, d));
    setScopeResolver(this.accounts.scopeResolver);
  }

  /** Extra gate rule hits from integrations (account type, ...). Called on the gate's fast path: no I/O. */
  gateHits(e: AgentEvent) { return [...this.accounts.gateHits(e), ...this.labels.gateHits(e), ...this.mail.gateHits(e)]; }

  /** Engine-assigned identity and label fields, set before detection and the gate see the event. */
  annotate(e: AgentEvent) { this.accounts.annotate(e); this.labels.annotate(e); }

  /** Mail connector client (metadata only); mailboxes come from the identity directory. */
  mailClient(id: string) {
    const row = this.store.get(id);
    if (!row || row.kind !== 'mail') throw new Error('mail connector not found');
    return createMail(row.config, { fetch: this.deps.fetch, credentials: this.deps.credentials, mailboxes: () => this.identity.users().filter((u) => u.active && u.account_kind === 'person').map((u) => u.email) });
  }

  /** Deploys the agent through an MDM connector: admin role, reason and step-up are all required; the request is audited. */
  async deployViaMdm(connectorId: string, pkg: DeployPackage, ctx: ChangeContext & { stepUp?: boolean }) {
    const row = this.store.get(connectorId);
    if (!row || row.kind !== 'mdm') throw new Error('MDM connector not found');
    const refuse = (why: string, msg: string): never => { this.engine.audit.append({ actor: ctx.actor, action: 'mdm.deploy_refused', category: 'privilege', target: `${row.type}:${row.name}`, subject: connectorId, after: { why }, reason: ctx.reason ?? null }); throw new Error(msg); };
    if (ctx.actor.role !== 'admin') refuse('role', 'admin_required: only an admin can deploy through MDM');
    if (!ctx.reason?.trim()) refuse('reason', 'reason_required: a reason is required to deploy through MDM');
    if (!ctx.stepUp) refuse('step_up', 'step_up_required: confirm with step-up authentication');
    this.engine.audit.append({ actor: ctx.actor, action: 'mdm.deploy_requested', category: 'privilege', target: `${row.type}:${row.name}`, subject: connectorId, after: { os: pkg.os, sha256: pkg.package_sha256, groups: pkg.target_groups }, reason: ctx.reason ?? null });
    const r = await this.mdm.deploy(connectorId, pkg);
    this.engine.audit.append({ actor: ctx.actor, action: 'mdm.deployed', category: 'privilege', target: `${row.type}:${row.name}`, subject: connectorId, after: r });
    return r;
  }

  /** Audited, governed change: weakening items need the admin role and a reason (checkChange), then the audit entry is written first. */
  govern(ctx: ChangeContext, weak: string[], entry: Omit<AuditInput, 'actor' | 'reason'>) {
    checkChange(ctx, weak);
    this.engine.audit.append({ ...entry, actor: ctx.actor, reason: ctx.reason ?? null });
  }

  /** SIEM destinations: create or edit is audited; turning one off or deleting it stops evidence leaving the device, so it needs admin + reason. */
  saveExport(input: { id?: string; name: string; config: unknown; enabled?: boolean }, ctx: ChangeContext) {
    const existing = input.id ? this.exports.get(input.id) : null;
    this.govern(ctx, existing && input.enabled === false && existing.enabled ? [`turn off SIEM export ${existing.name}`] : [], { action: existing ? 'export.destination_updated' : 'export.destination_created', category: 'system', target: input.name, subject: input.id ?? null, after: { type: (input.config as { type?: string })?.type, enabled: input.enabled !== false } });
    return this.exports.save(input, ctx.actor.id);
  }
  removeExport(id: string, ctx: ChangeContext) {
    const d = this.exports.get(id);
    if (!d) throw new Error('destination not found');
    this.govern(ctx, [`delete SIEM export ${d.name}`], { action: 'export.destination_removed', category: 'system', target: d.name, subject: id });
    this.exports.remove(id);
  }
  importSigma(yaml: string, fieldMap: Record<string, string>, ctx: ChangeContext) {
    const r = this.rules.import(yaml, ctx.actor.id, fieldMap);
    if (r.ok) this.govern(ctx, [], { action: 'rule.imported', category: 'policy', target: r.rule_id!, after: { status: r.status, source: 'sigma' } });
    return r;
  }
  setRuleEnabled(id: string, enabled: boolean, ctx: ChangeContext) {
    this.govern(ctx, enabled ? [] : [`disable detection rule ${id}`], { action: enabled ? 'rule.enabled' : 'rule.disabled', category: 'policy', target: id });
    return this.rules.setEnabled(id, enabled);
  }
  removeRule(id: string, ctx: ChangeContext) {
    this.govern(ctx, [`remove detection rule ${id}`], { action: 'rule.removed', category: 'policy', target: id });
    return this.rules.remove(id);
  }

  /** Runs fn in the background, tracked so stop() can wait for it; errors are logged, never thrown into timers. */
  track(name: string, fn: () => Promise<unknown>) {
    if (this.engine.stopped) return;
    const p = fn().catch((e) => { if (!this.engine.stopped) this.engine.log.warn('integrations', `${name} failed`, { error: (e as Error).message }); }).finally(() => { this.inflight.delete(p); this.running.delete(p); });
    this.inflight.add(p);
    this.running.set(p, name);
  }

  private every(ms: number, name: string, fn: () => Promise<unknown>) {
    const t = setInterval(() => this.track(name, fn), ms);
    t.unref();
    this.timers.push(t);
  }

  start() {
    this.every(5_000, 'export', () => this.exports.pump());
    this.every(60_000, 'posture', async () => this.posture.snapshot());
    this.every(5_000, 'notify', () => this.notify.pump());
    const scanMs = Math.max(60_000, this.engine.cfg().inventory.scan_interval_h * 3600_000);
    this.every(scanMs, 'inventory', () => this.inventory.scanDevice());
    const first = setTimeout(() => this.track('inventory', () => this.inventory.scanDevice()), 30_000); first.unref(); this.timers.push(first);
    this.every(6 * 3600_000, 'mdm.sync', () => this.mdm.syncAll());
    this.every(5 * 60_000, 'identity.signals', () => this.identity.syncAll('signals'));
    this.every(Math.max(60_000, this.engine.cfg().identity.sync_interval_h * 3600_000), 'identity.sync', () => this.identity.syncAll('full'));
    this.track('identity.sync', () => this.identity.syncAll('full'));
  }

  /**
   * Shutdown waits for the background jobs, but not for ever: a job that ignores the abort signal and never settles (a peer that
   * never answers) must not keep the engine from stopping. After `maxWaitMs` the stragglers are named in the log and left behind.
   */
  async stop(maxWaitMs = 10_000) {
    this.abort.abort();
    for (const t of this.timers) clearInterval(t);
    this.timers = [];
    let timer: NodeJS.Timeout | undefined;
    const gaveUp = new Promise<'late'>((r) => { timer = setTimeout(() => r('late'), maxWaitMs); timer.unref(); });
    const r = await Promise.race([Promise.allSettled([...this.inflight]).then(() => 'done' as const), gaveUp]);
    clearTimeout(timer);
    if (r === 'late') {
      this.engine.log.warn('integrations', `stopping without waiting for ${this.inflight.size} background job(s) still running after ${maxWaitMs} ms`, { jobs: [...this.running.values()] });
      this.inflight.clear(); this.running.clear();
    }
  }
}
