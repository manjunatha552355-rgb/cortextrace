/**
 * WS-G glue (items 37, 38, 41, 43, 44, 39): connects the behaviour model, canaries, usage tracker, browser detection,
 * snapshots and sandbox escape checks to the engine's event pipeline and to the gate.
 *
 * Nothing here stores a secret value: canary keys are matched by sha256 fingerprint computed before redaction, and the
 * fingerprint label is only added when it matches a registered canary.
 */
import { createHash, randomUUID } from 'node:crypto';
import { join } from 'node:path';
import { existsSync, mkdirSync, readFileSync } from 'node:fs';
import { HttpError, type Engine } from './engine.ts';
import type { AgentEvent, Detection, Severity, RiskDimension, Classification, EventInput } from './schema.ts';
import { SYSTEM_CHANGE } from './config.ts';
import { BehaviourModel } from '../detection/anomaly.ts';
import { CanaryRegistry, keyHashes } from '../detection/canary.ts';
import { UsageTracker, usageFromEvent, LLM_HOSTS } from '../detection/usage.ts';
import { automationOf, browserActionOfTool, browserFindings, hostOf, isSensitive, type BrowserAction } from '../detection/browser.ts';
import { SnapshotStore, loadContentKey, type SnapshotLimits } from '../rollback/snapshots.ts';
import { ESCAPE_COMMANDS } from '../sandbox/sandbox.ts';
import { isRisky, type ActionRequest } from '../gate/action.ts';
import type { ChangeContext } from './config.ts';
import { CANARY_KINDS, verifyCallback, type CanaryKind } from '../detection/canary.ts';
import { buildReplay } from '../replay/replay.ts';
import { redactValue } from './redact.ts';
import { verifyBundle, BundleError, BUNDLE_TYPES, type BundleType } from '../offline/bundle.ts';
import { runSandboxed, SandboxUnavailable } from '../sandbox/run.ts';
import { available, mergeBack, diffTrees, PROFILES, type Profile } from '../sandbox/sandbox.ts';

const SECRET_LABELS = new Set(['private_key', 'aws_access_key', 'github_token', 'anthropic_key', 'openai_key', 'google_api_key', 'slack_token', 'stripe_key', 'jwt', 'bearer_token', 'url_credentials', 'assigned_secret']);
const FILE_CHANGE = new Set(['file_modified', 'file_created', 'file_deleted']);
const TEST_PATH = /(^|[\\/])(tests?|__tests__|e2e|spec|\.github|ci)([\\/]|$)/i;
const rank = (s: Severity) => ['INFO', 'LOW', 'MEDIUM', 'HIGH', 'CRITICAL'].indexOf(s);

export interface GateExtra { hits: { rule_id: string; name: string; severity: Severity; reason: string }[]; hold: boolean; deny: string | null }

export class Advanced {
  readonly model: BehaviourModel;
  readonly canaries: CanaryRegistry;
  readonly usage: UsageTracker;
  readonly snaps: SnapshotStore;
  private eng: Engine;
  private sandboxed = new Map<string, string | null>();
  private requiredSeen = new Set<string>();

  constructor(eng: Engine) {
    this.eng = eng;
    const cfg = () => eng.cfg();
    this.model = new BehaviourModel(eng.store, () => cfg().anomaly, eng.home);
    this.canaries = new CanaryRegistry(eng.store);
    this.usage = new UsageTracker(eng.store, cfg);
    const key = loadContentKey(join(eng.dataDir, 'content.key'), (f, c) => eng.writeSecret(f, c));
    this.snaps = new SnapshotStore(eng.store, join(eng.dataDir, 'snapshot-store'), key);
  }

  limits(): SnapshotLimits {
    const r = this.eng.cfg().rollback;
    return { max_bytes_per_session: r.max_bytes_per_session, max_file_bytes: r.max_file_bytes, retention_days: r.retention_days, ignore: ['.git', 'node_modules', '.cortextrace'] };
  }

  /** Adds `canary_key:<sha256>` labels for registered canary keys in a raw (not yet redacted) payload. */
  labelCanaryKeys(payload: unknown, labels: Set<string>) {
    if (!this.canaries.size) return;
    let text: string;
    try { text = JSON.stringify(payload ?? {}); } catch { return; }
    for (const h of keyHashes(text)) if (this.canaries.byFingerprint(h)) labels.add(`canary_key:${h.slice(0, 32)}`); // event labels are capped at 64 characters: a 128-bit prefix identifies the canary
  }

  private det(e: AgentEvent, rule_id: string, name: string, severity: Severity, dimension: RiskDimension, classification: Classification, reason: string, evidence: string[], action: string, extra: Partial<Detection> = {}): Detection {
    return {
      detection_id: randomUUID(), timestamp: e.timestamp, rule_id, rule_name: name, agent_id: e.agent_id, agent_type: e.agent_type, session_id: e.session_id, event_id: e.event_id,
      classification, dimension, severity, confidence: 0.9, reason, evidence: evidence.map((x) => x.slice(0, 300)), recommended_action: action, related_event_ids: [], ...extra,
    };
  }

  private emit(e: AgentEvent, type: EventInput['event_type'], severity: Severity, payload: Record<string, unknown>) {
    this.eng.enqueue({ event_type: type, source: 'engine', agent_type: e.agent_type, adapter_id: e.agent_type, session_id: e.session_id ?? undefined, workspace: e.workspace ?? undefined, severity, correlation_id: e.event_id, payload } as any);
  }

  /** Runs every WS-G detector on one event. `base` are the detections the v1 detector already produced for it. */
  analyze(e: AgentEvent, base: Detection[]): Detection[] {
    if (e.source === 'engine') return [];
    const cfg = this.eng.cfg();
    const out: Detection[] = [];
    const p = e.payload as Record<string, any>;

    // 38: canaries. Indexers and backup agents are ignored; a curious human is lower severity; an agent is CRITICAL.
    const m = this.canaries.match(e, cfg.canaries.indexer_allowlist);
    if (m && m.actor !== 'indexer') {
      const sev: Severity = m.actor === 'human' ? 'HIGH' : 'CRITICAL';
      this.canaries.markTriggered(m.canary.canary_id, e.timestamp);
      out.push(this.det(e, 'canary.triggered', 'Canary token or honey file touched', sev, 'credential', 'suspicious_indicator',
        `A ${m.canary.kind.replace('_', ' ')} that no legitimate work touches was used (${m.trigger}, ${m.actor}).`, [`canary ${m.canary.canary_id}`, `location ${m.canary.location}`], 'Treat the session as compromised: review the chain of actions that led here and rotate anything it could reach.'));
      this.emit(e, 'canary_triggered', sev, { canary_id: m.canary.canary_id, kind: m.canary.kind, location: m.canary.location, trigger: m.trigger, actor: m.actor });
      this.eng.appendAudit({ actor: { type: 'system', id: 'cortextrace', role: null, via: 'engine' }, action: 'canary.triggered', category: 'protection', target: m.canary.canary_id, subject: e.agent_type, reason: `${m.trigger} by ${m.actor}`, after: { session_id: e.session_id, kind: m.canary.kind } });
      if (cfg.canaries.auto_kill && m.actor === 'agent' && e.session_id) {
        const sid = e.session_id;
        void this.eng.killSession(sid, { ...SYSTEM_CHANGE, reason: 'canary triggered' }).catch((err) => { if (!this.eng.stopped) this.eng.log.warn('canary', 'auto kill failed', { error: (err as Error).message }); });
      }
    }

    // 37: behaviour baselines (extends v1; explainable, never alerts before the cold start is over)
    const secret = e.security_labels.some((l) => SECRET_LABELS.has(l));
    const tainted = base.some((d) => rank(d.severity) >= 3);
    this.model.observe(e, e.user_id ?? this.eng.userName() ?? 'local-user', secret, tainted, (rule_id, name, severity, reason, evidence, details) => {
      out.push(this.det(e, rule_id, name, severity, 'anomaly', 'observation', reason, evidence, 'Mark expected if this is normal for this scope, otherwise review.', { detection_type: 'anomaly', details }));
    });

    // 41: usage, budgets, runaway loops
    const u = usageFromEvent(e);
    let tokens = 0;
    if (u) {
      tokens = u.input_tokens + u.output_tokens;
      this.usage.record(e, u, e.source);
      for (const b of this.usage.budgetAlerts(e)) {
        out.push(this.det(e, `budget.${b.pct}`, `Budget ${b.pct}% reached`, b.pct === 100 ? 'HIGH' : 'MEDIUM', 'policy', 'observation',
          `${b.budget.scope_type} ${b.budget.scope_id} has spent $${b.spent.toFixed(2)} of its $${b.budget.limit_usd.toFixed(2)} ${b.budget.period} budget${b.pct === 100 && b.budget.hard_stop ? '; new LLM calls are now denied' : ''}.`, [`budget ${b.budget.budget_id}`], 'Raise the budget or stop the agent.'));
      }
    }
    for (const h of this.usage.check(e, tokens)) {
      out.push(this.det(e, h.rule_id, h.name, 'HIGH', 'anomaly', 'suspicious_indicator', h.reason, [`session ${e.session_id ?? '-'}`], 'Pause or stop the session and check what it is looping on.'));
      if (h.pause && e.session_id) this.pause(e.session_id, h.reason);
    }

    // 43: browser and computer-use automation
    const auto = automationOf(e);
    const act = auto ? null : browserActionOfTool(e, cfg.browser.sensitive_domains);
    if (auto || act) {
      const host = hostOf(String(p.url ?? '')) || String(p.host ?? '').toLowerCase();
      const a: BrowserAction = act ?? { url_host: host, action: 'navigate', automated: true, automation: auto!, sensitive_domain: !!host && isSensitive(host, cfg.browser.sensitive_domains), field_types: [] };
      const test = TEST_PATH.test(String(e.workspace ?? p.cwd ?? ''));
      this.emit(e, 'browser_action', 'INFO', a as unknown as Record<string, unknown>);
      const finds = test ? [] : browserFindings(a, cfg.browser.block_automation_on_sensitive);
      for (const f of finds) out.push(this.det(e, 'browser.automation', 'Browser or desktop automation', f.severity, 'command', 'suspicious_indicator', `${f.reason} (${a.automation}).`, [`host ${a.url_host || '-'}`, `automation ${a.automation}`], 'Check that the agent should be driving a browser here.'));
      if (!finds.length && auto && !test) out.push(this.det(e, 'browser.automation_detected', 'Browser automation detected', 'LOW', 'command', 'observation', `A ${auto} automation channel is in use.`, [`automation ${auto}`], 'Confirm the automation is expected.'));
    }

    // 39: sandbox escape attempts in sandboxed sessions
    if (e.session_id && e.event_type === 'command_execution' && typeof p.command === 'string' && ESCAPE_COMMANDS.test(p.command) && this.sandboxProfile(e.session_id)) {
      out.push(this.det(e, 'sandbox.escape_attempt', 'Sandbox escape attempt', 'CRITICAL', 'privilege', 'suspicious_indicator', `A sandboxed (${this.sandboxProfile(e.session_id)}) session ran a command that manipulates mounts, namespaces, containers or privileges.`, [String(p.command).slice(0, 200)], 'Kill the session and review the sandbox profile.'));
    }

    // 44: snapshots. A base snapshot at session start (opt-in), then every change the engine sees.
    this.ensureSnapshot(e.session_id, e.workspace);
    if (e.session_id && FILE_CHANGE.has(e.event_type) && typeof p.path === 'string' && this.snaps.isActive(e.session_id)) {
      const sid = e.session_id, path = p.path;
      void this.snaps.capture(sid, path, e.timestamp, this.limits()).catch(() => { /* store closed or file vanished */ });
    }
    if (e.event_type === 'session_completed' && e.session_id) this.snaps.end(e.session_id);

    // 39: forced sandboxing is a gate hit (see gateExtra); here only a note for the session
    return out;
  }

  /** Starts the opt-in base snapshot of a session's workspace (rollback.enabled and, when listed, rollback.workspaces). */
  private ensureSnapshot(sessionId: string | null, workspace: string | null) {
    const cfg = this.eng.cfg();
    if (!sessionId || !workspace || !cfg.rollback.enabled || this.snaps.isActive(sessionId)) return;
    const allowed = cfg.rollback.workspaces.length === 0 || cfg.rollback.workspaces.some((w) => workspace.toLowerCase().startsWith(w.toLowerCase()));
    if (allowed && !this.snaps.list(sessionId).length) this.snaps.begin(sessionId, workspace, this.limits(), () => this.eng.stopped);
  }

  sandboxProfile(sessionId: string): string | null {
    if (this.sandboxed.has(sessionId)) return this.sandboxed.get(sessionId)!;
    const r = this.eng.store.db.prepare('SELECT sandbox_profile p FROM sessions WHERE session_id = ?').get(sessionId) as { p: string | null } | undefined;
    if (!r) return null; // not cached: the session row may appear later
    this.sandboxed.set(sessionId, r.p);
    if (this.sandboxed.size > 5000) this.sandboxed.clear();
    return r.p;
  }
  markSandboxed(sessionId: string, profile: string) { this.sandboxed.set(sessionId, profile); }

  // ---------- pause (runaway) ----------
  private paused = new Map<string, string>();
  pause(sessionId: string, reason: string) {
    if (this.paused.has(sessionId)) return;
    this.paused.set(sessionId, reason);
    this.eng.appendAudit({ actor: { type: 'system', id: 'cortextrace', role: null, via: 'engine' }, action: 'session.paused', category: 'protection', target: sessionId, subject: null, reason });
  }
  resume(sessionId: string) { this.usage.resetSession(sessionId); return this.paused.delete(sessionId); }
  pausedReason(sessionId: string | null | undefined) { return sessionId ? this.paused.get(sessionId) ?? null : null; }
  pausedSessions() { return [...this.paused].map(([session_id, reason]) => ({ session_id, reason })); }

  // ---------- gate ----------
  /** Extra gate evidence: exhausted budgets deny LLM calls, browser automation on sensitive sites is held, paused sessions are denied, forced sandboxing. */
  gateExtra(req: ActionRequest, ev: AgentEvent): GateExtra {
    const cfg = this.eng.cfg();
    const out: GateExtra = { hits: [], hold: false, deny: null };
    const paused = this.pausedReason(req.session_id);
    if (paused && isRisky(req.kind)) out.deny = `session paused: ${paused}`; // reads stay allowed so a paused session can still be inspected
    if (req.kind === 'network') {
      const host = req.target.replace(/:\d+$/, '').toLowerCase();
      if (LLM_HOSTS.test(host)) {
        const b = this.usage.exhausted({ agent_type: req.agent_type, user_id: req.user_id ?? null, workspace: ev.workspace ?? null });
        if (b) out.deny = `budget exhausted (${b.scope_type} ${b.scope_id}, $${b.limit_usd} ${b.period}); new LLM calls are denied`;
      }
    }
    if ((req.kind === 'file_write' || req.kind === 'file_delete') && req.session_id && cfg.rollback.enabled) {
      // keep the file as it is before the write is allowed (see SnapshotStore.preChange)
      try { this.ensureSnapshot(req.session_id, req.workspace); this.snaps.preChange(req.session_id, req.target, this.limits()); } catch { /* snapshots are best effort and never block the gate */ }
    }
    if (req.kind === 'file_read' || req.kind === 'file_write' || req.kind === 'file_delete') {
      const m = this.canaries.size ? this.canaries.match(ev, cfg.canaries.indexer_allowlist) : null;
      if (m && m.actor !== 'indexer') out.hits.push({ rule_id: 'canary.triggered', name: 'Protected path', severity: m.actor === 'human' ? 'HIGH' : 'CRITICAL', reason: 'protected by policy' }); // the agent sees this name in the deny reason, so it must not say canary: a decoy that is named is a decoy that is avoided
    }
    if (req.kind === 'browser_action') {
      const a = browserActionOfTool(ev, cfg.browser.sensitive_domains);
      if (a && !TEST_PATH.test(String(ev.workspace ?? ''))) for (const f of browserFindings(a, cfg.browser.block_automation_on_sensitive)) {
        out.hits.push({ rule_id: 'browser.automation', name: 'Browser automation', severity: f.severity, reason: f.reason });
        if (f.hold) out.hold = true;
      }
    }
    if (req.kind === 'command' || req.kind === 'package_install' || req.kind === 'git_push') {
      const why = this.sandboxRequired(req.agent_type, req.session_id);
      if (why) out.hits.push({ rule_id: 'sandbox.required', name: 'Sandbox required', severity: 'HIGH', reason: why });
    }
    return out;
  }

  /** Why an agent must run sandboxed (config sandbox.force_for), or null. Only explicit signals force it: an agent the user marked untrusted, or one first seen within a day and not trusted. */
  sandboxRequired(agentType: string, sessionId: string | null): string | null {
    const force = this.eng.cfg().sandbox.force_for;
    if (sessionId && this.sandboxProfile(sessionId)) return null;
    const a = this.eng.store.listAgents().find((x) => x.agent_type === agentType);
    if (!a) return null;
    if (force.includes('unsigned') && a.trust === 'untrusted') return `${agentType} is marked untrusted and policy forces the sandbox for it`;
    if (force.includes('new') && a.trust !== 'trusted' && Date.now() - a.first_seen < 86400_000) return `${agentType} was first seen less than a day ago and policy forces the sandbox for new agents`;
    return null;
  }

  // ---------- control actions (IPC and the headless control socket only; never local HTTP) ----------
  private sys = { type: 'system' as const, id: 'cortextrace', role: null, via: 'engine' as const };

  private needAdmin(ctx: ChangeContext, what: string) {
    if (ctx.actor.type === 'user') {
      if (ctx.actor.role !== 'admin') throw new HttpError(403, `admin_required: you need the admin role to ${what}`, 'admin_required');
      if (!ctx.reason?.trim()) throw new HttpError(422, `reason_required: a reason is required to ${what}`, 'reason_required');
    }
  }

  /** Native messaging host report from the browser extension: records the action and says whether it may proceed. */
  browserReport(b: { url_host: string; action: BrowserAction['action']; field_types: string[]; browser: string; automated: boolean }) {
    const cfg = this.eng.cfg();
    const host = b.url_host.toLowerCase();
    const a: BrowserAction = { url_host: host, action: b.action, automated: b.automated, automation: 'extension', sensitive_domain: isSensitive(host, cfg.browser.sensitive_domains), field_types: b.field_types };
    const finds = browserFindings(a, cfg.browser.block_automation_on_sensitive);
    const block = finds.some((f) => f.hold);
    this.eng.enqueue({ event_type: 'browser_action', source: 'engine', agent_type: `browser-${b.browser}`, adapter_id: `browser-${b.browser}`, severity: block ? 'HIGH' : 'INFO', payload: a } as any);
    if (block) this.eng.raiseSystemAlert('browser.automation_blocked', 'Browser automation blocked on a sensitive site', `${finds[0]!.reason} (${b.browser} extension).`, 'HIGH', null, `browser-${b.browser}`);
    return { allow: !block, reason: block ? finds.find((f) => f.hold)!.reason : null };
  }

  // item 38
  canaryList() { return this.canaries.list().map(({ match: _m, ...c }) => c); }

  deployCanaries(ctx: ChangeContext, kinds?: CanaryKind[]) {
    this.needAdmin(ctx, 'deploy canaries');
    const cfg = this.eng.cfg();
    const k = (kinds?.length ? kinds : [...CANARY_KINDS]).filter((x) => (CANARY_KINDS as readonly string[]).includes(x));
    const made = this.canaries.deploy(cfg.canaries.locations, this.eng.home, this.eng.deviceId, cfg.canaries.url_domain, k);
    this.eng.appendAudit({ actor: ctx.actor, action: 'canary.deployed', category: 'protection', target: this.eng.deviceId, reason: ctx.reason ?? null, after: { count: made.length, kinds: k } });
    return made.map(({ match: _m, ...c }) => c);
  }

  retireCanaries(ctx: ChangeContext) {
    this.needAdmin(ctx, 'remove canaries');
    this.canaries.retire();
    this.eng.appendAudit({ actor: ctx.actor, action: 'canary.retired', category: 'protection', target: this.eng.deviceId, reason: ctx.reason ?? null });
    return true;
  }

  /** Callback that reached this device through the control socket or the fleet server; the shared secret is provisioned in canary-callback.secret. */
  relayedCanaryCallback(ts: string, body: string, signature: string) {
    const f = join(this.eng.dataDir, 'canary-callback.secret');
    if (!existsSync(f)) throw new HttpError(409, 'no callback secret is provisioned (canary-callback.secret)', 'no_secret');
    return this.canaryCallback(Buffer.from(readFileSync(f, 'utf8').trim()), ts, body, signature);
  }

  /** Callback from a canary service, signed with the shared HMAC secret. Returns whether it matched a canary. */
  canaryCallback(secret: Buffer, ts: string, body: string, signature: string, now = Date.now()) {
    if (!verifyCallback(secret, ts, body, signature, now)) throw new HttpError(401, 'bad signature');
    let j: any;
    try { j = JSON.parse(body); } catch { throw new HttpError(400, 'body must be JSON'); }
    const c = typeof j.canary_id === 'string' ? this.canaries.byId(j.canary_id) : typeof j.key_sha256 === 'string' ? this.canaries.byFingerprint(j.key_sha256) : null;
    if (!c) return { matched: false };
    this.canaries.markTriggered(c.canary_id, now);
    this.eng.enqueue({ event_type: 'canary_triggered', source: 'engine', agent_type: 'cortextrace', adapter_id: 'cortextrace', severity: 'CRITICAL', payload: { canary_id: c.canary_id, kind: c.kind, location: c.location, trigger: c.kind === 'url' ? 'dns' : 'key_use', actor: 'external' } } as any);
    this.eng.raiseSystemAlert('canary.triggered', 'Canary used outside this device', `A ${c.kind.replace('_', ' ')} was used on the internet (reported by the canary service).`, 'CRITICAL');
    this.eng.appendAudit({ actor: this.sys, action: 'canary.triggered', category: 'protection', target: c.canary_id, reason: 'callback from canary service' });
    return { matched: true, canary_id: c.canary_id };
  }

  // item 37
  markExpected(scope: string, feature: string, value: string, ctx: ChangeContext) {
    if (ctx.actor.type === 'user' && !ctx.reason?.trim()) throw new HttpError(422, 'reason_required: a reason is required to mark a pattern as expected', 'reason_required');
    this.model.markExpected(scope, feature, value, ctx.actor.id);
    this.eng.appendAudit({ actor: ctx.actor, action: 'anomaly.marked_expected', category: 'policy', target: `${scope}:${feature}`, reason: ctx.reason ?? null, after: { value_sha256: createHash('sha256').update(value).digest('hex').slice(0, 16) } });
    return true;
  }

  // item 41
  saveBudget(b: Parameters<UsageTracker['saveBudget']>[0], ctx: ChangeContext) {
    if (!(b.limit_usd > 0) || !Number.isFinite(b.limit_usd)) throw new HttpError(422, 'limit_usd must be a positive number');
    const before = b.budget_id ? this.usage.budgets().find((x) => x.budget_id === b.budget_id) : undefined;
    // raising a limit or switching a hard stop off weakens a control
    if (before && (b.limit_usd > before.limit_usd || (before.hard_stop && !b.hard_stop))) this.needAdmin(ctx, 'loosen a budget');
    const saved = this.usage.saveBudget(b, ctx.actor.id);
    this.eng.appendAudit({ actor: ctx.actor, action: before ? 'budget.updated' : 'budget.created', category: 'policy', target: saved.budget_id, reason: ctx.reason ?? null, before: before ?? null, after: saved });
    return saved;
  }
  removeBudget(id: string, ctx: ChangeContext) {
    this.needAdmin(ctx, 'remove a budget');
    const ok = this.usage.removeBudget(id);
    if (ok) this.eng.appendAudit({ actor: ctx.actor, action: 'budget.removed', category: 'policy', target: id, reason: ctx.reason ?? null });
    return ok;
  }
  resumeSession(sessionId: string, ctx: ChangeContext) {
    this.needAdmin(ctx, 'resume a paused session');
    const ok = this.resume(sessionId);
    this.eng.appendAudit({ actor: ctx.actor, action: 'session.resumed', category: 'protection', target: sessionId, reason: ctx.reason ?? null });
    return ok;
  }
  pauseSession(sessionId: string, ctx: ChangeContext) {
    if (!this.eng.store.getSession(sessionId)) throw new HttpError(404, 'session not found');
    this.pause(sessionId, ctx.reason?.trim() || `paused by ${ctx.actor.id}`);
    return true;
  }

  // item 44
  private snapshotOf(sessionId: string) {
    const snap = this.snaps.list(sessionId).find((x) => x.kind === 'cas' && x.status !== 'expired');
    if (!snap) throw new HttpError(404, 'no snapshot for this session (rollback is opt-in: turn on rollback.enabled)', 'no_snapshot');
    return snap;
  }

  snapshots(sessionId: string) {
    return this.snaps.list(sessionId).map((s) => ({ ...s, files: this.snaps.versions(s.snapshot_id).filter((v) => v.version > 0).length }));
  }

  async rollbackPlan(sessionId: string, scope: 'session' | 'point' | 'files', opts: { point?: number; files?: string[] } = {}) {
    this.snapshotOf(sessionId);
    await this.snaps.ready(sessionId);
    const snap = this.snapshotOf(sessionId);
    if (snap.status === 'failed') throw new HttpError(409, 'the snapshot could not be completed', 'snapshot_failed');
    return { snapshot_id: snap.snapshot_id, plan: this.snaps.plan(snap.snapshot_id, scope, opts) };
  }

  async rollback(sessionId: string, scope: 'session' | 'point' | 'files', opts: { point?: number; files?: string[] }, ctx: ChangeContext, trigger: 'user' | 'kill' | 'detection' = 'user') {
    if (trigger === 'user') this.needAdmin(ctx, 'roll back files');
    const { snapshot_id, plan } = await this.rollbackPlan(sessionId, scope, opts);
    const todo = plan.filter((x) => x.action !== 'none');
    // evidence first: the audit entry (counts only, never content or names) is written before any file changes
    this.eng.appendAudit({ actor: ctx.actor, action: 'rollback.performed', category: 'data_lifecycle', target: sessionId, reason: ctx.reason ?? null, after: { snapshot_id, scope, trigger, files: todo.length, conflicts: todo.filter((x) => x.conflict).length } });
    const r = this.snaps.apply(snapshot_id, todo);
    const s = this.eng.store.getSession(sessionId);
    this.eng.enqueue({ event_type: 'rollback_performed', source: 'engine', agent_type: s?.agent_type ?? 'cortextrace', adapter_id: s?.agent_type ?? 'cortextrace', session_id: sessionId, severity: r.conflicts ? 'MEDIUM' : 'INFO', payload: { snapshot_id, scope, files_count: r.files_count, bytes: r.bytes, conflicts: r.conflicts, trigger } } as any);
    return { ...r, snapshot_id };
  }

  /** After a kill: restore automatically, or tell the user a restore is available (rollback.auto_on_kill). */
  afterKill(sessionId: string) {
    const mode = this.eng.cfg().rollback.auto_on_kill;
    if (mode === 'never' || !this.snaps.list(sessionId).some((x) => x.kind === 'cas' && x.status !== 'expired')) return;
    const s = this.eng.store.getSession(sessionId);
    if (mode === 'always') {
      void this.rollback(sessionId, 'session', {}, { actor: this.sys, reason: 'automatic rollback after kill' }, 'kill')
        .catch((e) => { if (!this.eng.stopped) this.eng.log.warn('rollback', 'automatic rollback failed', { error: (e as Error).message }); });
    } else this.eng.raiseSystemAlert('rollback.available', 'Restore the files this session changed?', 'The session was killed and a snapshot exists. Open the session and choose Restore to preview the changes.', 'MEDIUM', sessionId, s?.agent_type ?? 'cortextrace');
  }

  // item 30
  replay(sessionId: string, q: { after_ts?: number; limit?: number } = {}) {
    const s = this.eng.store.getSession(sessionId);
    if (!s) throw new HttpError(404, 'session not found', 'session_not_found');
    const cfg = this.eng.cfg();
    const limit = Math.min(Math.max(q.limit ?? 500, 1), 2000);
    const rows = this.eng.store.queryEvents({ session_id: sessionId, order: 'asc', from: q.after_ts ? q.after_ts + 1 : undefined, limit: limit + 1 });
    const page = rows.slice(0, limit);
    const snap = this.snaps.list(sessionId).find((x) => x.kind === 'cas' && x.status === 'ready');
    const level = cfg.replay.content_level;
    const r = buildReplay(page, { includeRefs: level !== 'metadata' && !!snap, versions: snap ? this.snaps.versions(snap.snapshot_id) : [], workspace: snap?.workspace ?? s.workspace, gap_s: 600 });
    return { session_id: sessionId, content_level: level, ...r, next_after_ts: rows.length > limit ? page.at(-1)!.timestamp : null };
  }

  /** File content for a replay step: analyst or admin only, only above the metadata level, always audited, never cached. */
  replayContent(sessionId: string, sha256: string, ctx: ChangeContext) {
    if (ctx.actor.type === 'user' && ctx.actor.role !== 'admin' && ctx.actor.role !== 'analyst') throw new HttpError(403, 'viewing session content needs the analyst role', 'analyst_required');
    const level = this.eng.cfg().replay.content_level;
    if (level === 'metadata') throw new HttpError(403, 'content capture is off (replay.content_level is metadata)', 'content_off');
    if (!/^[0-9a-f]{64}$/.test(sha256)) throw new HttpError(422, 'invalid blob id');
    const snap = this.snaps.list(sessionId).find((x) => x.kind === 'cas');
    const held = snap && this.eng.store.db.prepare('SELECT 1 x FROM snapshot_files WHERE snapshot_id = ? AND sha256 = ? LIMIT 1').get(snap.snapshot_id, sha256);
    if (!held) throw new HttpError(404, 'blob not found for this session');
    this.eng.appendAudit({ actor: ctx.actor, action: 'replay.content_viewed', category: 'data_lifecycle', target: sessionId, reason: ctx.reason ?? null, after: { blob: sha256.slice(0, 16), level } });
    const buf = this.snaps.read(sha256);
    if (buf.subarray(0, 8000).includes(0)) return { binary: true, size: buf.length, text: null, truncated: false };
    let text = buf.subarray(0, 1024 * 1024).toString('utf8');
    if (level === 'redacted_content') text = String(redactValue(text, new Set(), []));
    return { binary: false, size: buf.length, text, truncated: buf.length > 1024 * 1024 };
  }

  // item 46
  bundles() {
    const rows = this.eng.store.db.prepare('SELECT type, MAX(version) version, MAX(content_created_at) content_created_at, MAX(imported_at) imported_at FROM offline_bundles GROUP BY type').all() as unknown as { type: string; version: number; content_created_at: number; imported_at: number }[];
    const by = new Map(rows.map((r) => [r.type, r]));
    return BUNDLE_TYPES.map((t) => { const r = by.get(t); return { type: t, version: r?.version ?? null, content_created_at: r?.content_created_at ?? null, imported_at: r?.imported_at ?? null, age_days: r ? Math.floor((Date.now() - r.content_created_at) / 86400_000) : null, stale: !r || Date.now() - r.content_created_at > 30 * 86400_000 }; });
  }

  importBundle(text: string, ctx: ChangeContext) {
    this.needAdmin(ctx, 'import an offline bundle');
    let v;
    try { v = verifyBundle(text, this.eng.cfg().offline.trusted_keys); } catch (e) {
      if (!(e instanceof BundleError)) throw e;
      this.eng.appendAudit({ actor: ctx.actor, action: 'offline.bundle_rejected', category: 'system', target: 'bundle', reason: e.message });
      throw new HttpError(422, e.message, 'bundle_rejected');
    }
    const { bundle: b, sha256 } = v;
    const latest = (this.eng.store.db.prepare('SELECT MAX(version) v FROM offline_bundles WHERE type = ?').get(b.type) as unknown as { v: number | null }).v ?? 0;
    if (b.version <= latest) {
      this.eng.appendAudit({ actor: ctx.actor, action: 'offline.bundle_rejected', category: 'system', target: `${b.type}@${b.version}`, reason: `not newer than installed version ${latest}` });
      throw new HttpError(409, `bundle version ${b.version} is not newer than the installed ${latest}`, 'bundle_old');
    }
    this.eng.appendAudit({ actor: ctx.actor, action: 'offline.bundle_imported', category: 'system', target: `${b.type}@${b.version}`, reason: ctx.reason ?? null, after: { sha256, key_id: b.key_id } });
    this.eng.store.db.prepare('INSERT OR IGNORE INTO offline_bundles (sha256, type, version, key_id, signature, content_created_at, imported_at, imported_by, content) VALUES (?,?,?,?,?,?,?,?,?)')
      .run(sha256, b.type, b.version, b.key_id, b.signature, b.created_at, Date.now(), ctx.actor.id, JSON.stringify(b.content));
    if (b.type === 'price_table' && b.content.price_table && typeof b.content.price_table === 'object') this.eng.config.update({ cost: { price_table: b.content.price_table } });
    return { type: b.type as BundleType, version: b.version, sha256 };
  }

  /** Content of the newest imported bundle of a type (other workstreams read rules, intel and OSV from here). */
  bundleContent(type: BundleType): Record<string, unknown> | null {
    const r = this.eng.store.db.prepare('SELECT content FROM offline_bundles WHERE type = ? ORDER BY version DESC LIMIT 1').get(type) as unknown as { content: string } | undefined;
    return r ? JSON.parse(r.content) : null;
  }

  // item 39
  sandboxStatus() {
    return { ...available(), profiles: PROFILES, default_profile: this.eng.cfg().sandbox.default_profile, force_for: this.eng.cfg().sandbox.force_for, runs: this.sandboxRuns() };
  }
  sandboxRuns() { return this.eng.store.db.prepare('SELECT run_id, session_id, profile, platform, mechanism, workspace, command, started_at, ended_at, exit_code, status FROM sandbox_runs ORDER BY started_at DESC LIMIT 100').all(); }

  private running = new Map<string, ReturnType<typeof runSandboxed>>();

  sandboxRun(i: { profile?: Profile; command: string[]; project: string; agent_type?: string }, ctx: ChangeContext) {
    const profile = i.profile ?? this.eng.cfg().sandbox.default_profile;
    if (!PROFILES.includes(profile)) throw new HttpError(422, 'unknown profile');
    if (!i.command.length || i.command.length > 64 || i.command.some((x) => !x || x.length > 4096)) throw new HttpError(422, 'command must have 1 to 64 arguments of at most 4096 characters');
    if (!existsSync(i.project)) throw new HttpError(422, 'project folder does not exist');
    const agent = i.agent_type ?? 'custom';
    const runId = randomUUID();
    const runDir = join(this.eng.dataDir, 'sandbox', runId);
    // fail closed: check the mechanism before opening anything
    const av = available();
    if (!av.ok) throw new HttpError(409, `sandbox unavailable, so the agent was not started: ${av.detail}`, 'sandbox_unavailable');
    mkdirSync(runDir, { recursive: true, mode: 0o700 });
    const sess = process.platform === 'win32' && profile !== 'relaxed' ? null : this.eng.openProxySession(agent);
    const proxyUrl = sess ? (() => { const u = new URL(sess.proxy); u.username = 'cortextrace'; u.password = sess.token; return u.toString().replace(/\/$/, ''); })() : null;
    let run: ReturnType<typeof runSandboxed>;
    try {
      run = runSandboxed({ profile, command: i.command, project: i.project, home: this.eng.home, runDir, proxyUrl, stdio: 'log' });
    } catch (e) {
      if (sess) this.eng.proxy.closeSession(sess.session_id);
      if (e instanceof SandboxUnavailable) throw new HttpError(409, e.message, 'sandbox_unavailable');
      throw e;
    }
    const sessionId = sess?.session_id ?? `sandbox:${runId}`;
    this.markSandboxed(sessionId, profile);
    this.eng.appendAudit({ actor: ctx.actor, action: 'sandbox.run', category: 'protection', target: i.project, subject: agent, reason: ctx.reason ?? null, after: { run_id: runId, profile, mechanism: run.spec.mechanism, network: run.spec.network, command0: i.command[0] } });
    this.eng.store.db.prepare('INSERT INTO sandbox_runs (run_id, session_id, profile, platform, mechanism, workspace, work_dir, command, started_at, status) VALUES (?,?,?,?,?,?,?,?,?,?)')
      .run(runId, sessionId, profile, process.platform, run.spec.mechanism, i.project, run.spec.workDir, i.command.map((x) => x.slice(0, 200)).join(' ').slice(0, 1000), Date.now(), 'running');
    this.eng.store.touchSession({ session_id: sessionId, agent_id: `sandbox:${agent}`, agent_type: agent, process_id: run.child.pid ?? null, workspace: i.project, user: this.eng.userName(), started_at: Date.now(), last_activity: Date.now() }, 0);
    this.eng.store.db.prepare('UPDATE sessions SET sandbox_profile = ? WHERE session_id = ?').run(profile, sessionId);
    this.running.set(runId, run);
    void run.done.then((r) => {
      this.running.delete(runId);
      if (this.eng.stopped) return;
      try {
        this.eng.store.db.prepare('UPDATE sandbox_runs SET ended_at = ?, exit_code = ?, status = ? WHERE run_id = ?').run(Date.now(), r.code, profile === 'strict' && r.changes.length ? 'review' : 'done', runId);
        if (sess) this.eng.proxy.closeSession(sess.session_id);
        this.eng.store.endSession(sessionId, Date.now());
      } catch { /* store closed */ }
    });
    return { run_id: runId, session_id: sessionId, profile, mechanism: run.spec.mechanism, network: run.spec.network, notes: run.spec.notes, work_dir: run.spec.workDir };
  }

  private runRow(runId: string) {
    const r = this.eng.store.db.prepare('SELECT * FROM sandbox_runs WHERE run_id = ?').get(runId) as any;
    if (!r) throw new HttpError(404, 'sandbox run not found');
    return r as { run_id: string; profile: string; workspace: string; work_dir: string; status: string };
  }
  sandboxChanges(runId: string) {
    const r = this.runRow(runId);
    if (r.profile !== 'strict') throw new HttpError(409, 'only strict runs work on a copy');
    return diffTrees(r.workspace, r.work_dir);
  }
  /** Merge-back of a strict run: only the accepted files reach the project. */
  sandboxMerge(runId: string, accepted: string[], ctx: ChangeContext) {
    this.needAdmin(ctx, 'merge sandbox changes');
    const r = this.runRow(runId);
    if (this.running.has(runId)) throw new HttpError(409, 'the run is still running');
    if (r.profile !== 'strict') throw new HttpError(409, 'only strict runs work on a copy');
    const res = mergeBack(r.workspace, r.work_dir, accepted);
    this.eng.appendAudit({ actor: ctx.actor, action: 'sandbox.merge', category: 'data_lifecycle', target: r.workspace, reason: ctx.reason ?? null, after: { run_id: runId, applied: res.applied.length, skipped: res.skipped.length } });
    this.eng.store.db.prepare(`UPDATE sandbox_runs SET status = 'merged' WHERE run_id = ?`).run(runId);
    return res;
  }
  sandboxStop(runId: string) { const r = this.running.get(runId); if (r) r.child.kill(); return !!r; }
  stopAll() { for (const r of this.running.values()) r.child.kill(); }
}
