import { randomUUID } from 'node:crypto';
import type { Store } from '../storage/db.ts';
import { SEVERITIES, type AgentEvent, type AuditInput, type DataClass, type EventInput, type Severity } from '../core/schema.ts';
import { gateModeFor, type Config, type ChangeContext, type GateMode, type Policy } from '../core/config.ts';
import { RULES, extractField } from '../detection/rules.ts';
import { evaluatePolicies } from '../detection/policy.ts';
import { actionHash, actionRequestSchema, eventFromAction, isRisky, type ActionInput, type ActionRequest } from './action.ts';
import { evaluate, mostRestrictive, type Decision } from './policy.ts';
import { escalationSchedule, approverTiers, approversAt, type Schedule } from './tiers.ts';
import { ApprovalStore, maxSeverity, severityAtLeast, verdictProblem, type Approval, type Verdict } from './approvals.ts';
import type { PolicyStore } from './policy-store.ts';
import { canonicalTarget } from '../egress/egress.ts';

/** Who or what produced a gate decision. Frozen contract (docs/V2_CONTRACTS.md, contract 2). */
export const DECIDED_BY = ['policy', 'rule', 'mode', 'user', 'timeout', 'cache', 'kill', 'fatigue', 'no_approver', 'abandoned', 'v1_policy'] as const;
export type DecidedBy = (typeof DECIDED_BY)[number];

export interface GateResult {
  decision_id: string;
  /** allow | deny, or ask: the agent's own permission prompt (v1 require_approval compatibility). Held asks resolve to allow or deny. */
  decision: Decision;
  would_decision: Decision;
  decided_by: DecidedBy;
  mode: GateMode;
  severity: Severity;
  risk_score: number;
  rule_ids: string[];
  policy_ids: string[];
  reason: string;
  approval_id: string | null;
  latency_ms: number;
}

export interface GateDeps {
  store: Store;
  cfg: () => Config;
  policies: PolicyStore;
  v1Policies: () => Policy[];
  audit: (a: AuditInput) => void;
  alert: (ruleId: string, title: string, reason: string, severity: Severity, sessionId: string | null, agentType: string) => void;
  emit: (e: EventInput) => void;
  /** true when a human can answer held actions here (desktop app). A headless engine has none (M2 decision D3). */
  hasApprover: () => boolean;
  onHeld: (a: Approval, matched?: { rule_ids: string[]; policy_ids: string[] }) => void;
  /** item 3.4: an approver asked the requester something */
  onQuestion?: (a: Approval) => void;
  onResolved: (a: Approval) => void;
  /** item 3: a pending approval moved to the next approver tier (notify the next tier on every channel) */
  onEscalated?: (a: Approval, notify: string[]) => void;
  killSession: (sessionId: string, ctx: ChangeContext) => Promise<unknown>;
  /** item 31: a reason string while the endpoint's own integrity check is failing; risky actions are then denied (fail closed) */
  integrityFailure?: () => string | null;
  onAccessGranted?: (a: Approval, ctx: ChangeContext) => void;
  /** WS-G: extra evidence (canaries, browser automation, forced sandbox) and absolute denials (paused session, exhausted budget) */
  extra?: (req: ActionRequest, ev: AgentEvent) => { hits: Hit[]; hold: boolean; deny: string | null };
  /**
   * Engine-side checks beyond the rule pack (WS-B: MCP server status, package risk, git guardrails, LLM endpoints,
   * agent identity, tainted sessions). Their findings join the rule findings; a finding's `decision` applies in every
   * gate mode except observe, where it only shapes `would_decision`.
   */
  checks?: (req: ActionRequest, ev: AgentEvent) => GateFinding[] | Promise<GateFinding[]>;
  /** called with every recorded decision (WS-B remembers remotes once a push is allowed) */
  decided?: (req: ActionRequest, r: GateResult) => void;
  /** engine-assigned data classification of the action's target (item 16, contract C-5) */
  classify?: (req: ActionRequest) => DataClass | null;
  /** extra rule hits from engine components (identity risk, account type, labels, mail correlation: WS-E); must be fast and never throw */
  extraHits?: (e: AgentEvent) => { rule_id: string; name: string; severity: Severity; reason: string }[];
}

export interface GateFinding { rule_id: string; name: string; severity: Severity; reason: string; decision?: Decision; /** raise the action's severity by one level (tainted session, item 14) */ raise?: boolean }

const SEV_SCORE: Record<Severity, number> = { INFO: 0, LOW: 20, MEDIUM: 45, HIGH: 70, CRITICAL: 95 };

/** Rule-based part of a decision, by gate mode (see config gate.mode). */
function ruleDecision(mode: GateMode, risky: boolean, sev: Severity): Decision {
  if (mode === 'observe') return 'allow';
  if (mode === 'ask_on_risky') return risky && severityAtLeast(sev, 'HIGH') ? 'ask' : 'allow';
  if (sev === 'CRITICAL') return 'deny';
  return risky && severityAtLeast(sev, 'MEDIUM') ? 'ask' : 'allow';
}

export interface Hit { rule_id: string; name: string; severity: Severity; reason: string }

const PAUSE_MS = 10 * 60_000;
const GRANT_MS = 10 * 60_000;
interface Track { id: string; sched: Schedule; tiers: string[][]; lifeMs: number; key: string; level: number; timers: ReturnType<typeof setTimeout>[]; startedAt: number; pausedTotal: number; pausedAt: number | null; pauseTimer: ReturnType<typeof setTimeout> | undefined; asked: boolean; elapsedAtPause: number }

export class Gate {
  readonly approvals: ApprovalStore;
  private d: GateDeps;
  private cache = new Map<string, number>(); // key -> expires (epoch ms)
  private asks = new Map<string, number[]>(); // fatigue: session|hash -> monotonic times
  private waiters = new Map<string, (v: Verdict | 'timeout' | 'abandoned') => void>();
  private killedSessions = new Set<string>();
  private respawnBlock = new Map<string, number>(); // agent_type -> until (epoch ms)

  constructor(d: GateDeps) {
    this.d = d;
    this.approvals = new ApprovalStore(d.store);
    this.approvals.expireStale();
    for (const r of d.store.db.prepare(`SELECT session_id FROM sessions WHERE status = 'killed'`).all() as { session_id: string }[]) this.killedSessions.add(r.session_id);
    // Respawn blocks survive restarts (kv table: gate.respawn_block.<agent_type> = until, epoch ms).
    for (const r of d.store.db.prepare(`SELECT key, value FROM kv WHERE key LIKE 'gate.respawn_block.%'`).all() as { key: string; value: string }[]) {
      const until = Number(r.value);
      if (until > Date.now()) this.respawnBlock.set(r.key.slice('gate.respawn_block.'.length), until);
    }
  }

  private rules(e: AgentEvent): Hit[] {
    const disabled = new Set(this.d.cfg().detection.disabled_rules);
    const out: Hit[] = [];
    for (const r of RULES) {
      if (disabled.has(r.id) || !r.event_types.includes(e.event_type)) continue;
      const text = extractField(e, r.field);
      if (!text || !r.pattern.test(text.slice(0, 20_000)) || r.exclude?.test(text)) continue;
      out.push({ rule_id: r.id, name: r.name, severity: r.severity, reason: r.description });
    }
    return out;
  }

  /**
   * Decides one action. Allow and deny are immediate; a held ask waits for a human (or the timeout, or the agent
   * disconnecting via `signal`). Pure in-process evaluation on the fast path (read-only allows): no I/O except one insert.
   */
  async decide(input: ActionInput, opts: { event?: AgentEvent; signal?: AbortSignal; event_id?: string; hold?: boolean } = {}): Promise<GateResult> {
    const t0 = performance.now();
    if (this.closed) return this.shuttingDown();
    const cfg = this.d.cfg();
    const parsed = actionRequestSchema.parse(input);
    // Network targets are decided on one spelling of the host (no trailing dot or case evasion of policies).
    const req = parsed.kind === 'network' ? { ...parsed, target: canonicalTarget(parsed.target) } : parsed;
    if (this.d.classify) req.classification = this.d.classify(req) ?? req.classification;
    const hash = actionHash(req);
    const mode = gateModeFor(cfg, req.agent_type);
    const risky = isRisky(req.kind);
    const base = { decision_id: randomUUID(), mode, approval_id: null as string | null };
    const finish = (r: Omit<GateResult, 'decision_id' | 'mode' | 'latency_ms' | 'approval_id'> & { approval_id?: string | null }): GateResult => {
      const res: GateResult = { ...base, approval_id: r.approval_id ?? base.approval_id, ...r, latency_ms: performance.now() - t0 };
      this.record(req, hash, res, opts.event_id ?? null);
      this.d.decided?.(req, res);
      return res;
    };

    if (!cfg.features.gate) return finish({ decision: 'allow', would_decision: 'allow', decided_by: 'mode', severity: 'INFO', risk_score: 0, rule_ids: [], policy_ids: [], reason: 'gate disabled (features.gate=false)' });

    // 1. killed sessions and agents blocked after a kill (respawn protection)
    const blockedUntil = this.respawnBlock.get(req.agent_type) ?? 0;
    if ((req.session_id && this.killedSessions.has(req.session_id)) || blockedUntil > Date.now()) {
      return finish({ decision: 'deny', would_decision: 'deny', decided_by: 'kill', severity: 'HIGH', risk_score: 100, rule_ids: [], policy_ids: [],
        reason: req.session_id && this.killedSessions.has(req.session_id) ? 'this session was killed' : `${req.agent_type} is blocked until ${new Date(blockedUntil).toISOString()} after a kill` });
    }

    // 1b. fail closed: with a failed integrity check (binary or config altered) nothing risky is allowed or even asked about
    const broken = risky ? this.d.integrityFailure?.() ?? null : null;
    if (broken) {
      return finish({ decision: 'deny', would_decision: 'deny', decided_by: 'rule', severity: 'CRITICAL', risk_score: 100, rule_ids: ['integrity.failed'], policy_ids: [], reason: `CorteXtrace failed its integrity check (${broken}); risky actions are refused until it is repaired` });
    }

    // 2. evaluation
    const ev = opts.event ?? eventFromAction(req);
    // Only async checks (registry lookups) yield; synchronous ones keep the decision path free of extra ticks.
    const checked = this.d.checks?.(req, ev);
    const findings = checked && typeof (checked as Promise<GateFinding[]>).then === 'function' ? await (checked as Promise<GateFinding[]>) : ((checked as GateFinding[] | undefined) ?? []);
    // An async check (registry lookup) may outlive engine shutdown: the store is closed, so nothing is recorded.
    if (this.closed) return this.shuttingDown();
    const findingSet = new Set<unknown>(findings);
    const hits = [...this.rules(ev), ...findings, ...(() => { try { return this.d.extraHits?.(ev) ?? []; } catch { return []; } })()];
    const x = this.d.extra?.(req, ev);
    if (x?.deny) return finish({ decision: 'deny', would_decision: 'deny', decided_by: 'rule', severity: 'HIGH', risk_score: SEV_SCORE.HIGH, rule_ids: [], policy_ids: [], reason: x.deny });
    if (x) hits.push(...x.hits);
    // item 5 (M2b-1): a secret is the most sensitive thing an agent can ask for. HIGH by default: held in ask_on_risky
    // and enforce, recorded (would_decision ask) in observe. Disabling it goes through detection.disabled_rules (audited).
    if (req.kind === 'secret_request' && !cfg.detection.disabled_rules.includes('secret.request')) {
      hits.push({ rule_id: 'secret.request', name: 'Secret requested', severity: 'HIGH', reason: `${req.agent_type} asked the broker for ${req.target}` });
    }
    let sev = maxSeverity(hits.map((h) => h.severity));
    if (findings.some((f) => f.raise)) sev = SEVERITIES[Math.min(SEVERITIES.length - 1, SEVERITIES.indexOf(sev) + 1)]!;
    const forced = findings.reduce<Decision>((d, f) => (f.decision ? mostRestrictive(d, f.decision) : d), 'allow');
    const pol = this.d.policies.policies();
    const enforce = evaluate(pol, req, ['enforce']);
    const dry = evaluate(pol, req, ['dry_run']);
    const rd = mode === 'observe' ? 'allow' : mostRestrictive(ruleDecision(mode, risky, sev), forced);
    let decision = enforce.winner ? mostRestrictive(enforce.winner.decision, rd) : rd;
    if (x?.hold) decision = mostRestrictive(decision, 'ask'); // automation on a sensitive site is held in every mode
    const decided_by: DecidedBy = enforce.winner && enforce.winner.decision === decision ? 'policy' : decision !== 'allow' ? 'rule' : 'mode';
    // would_decision: with dry-run policies enforced and at least ask_on_risky: what promoting would change.
    const would = [dry.winner?.decision ?? 'allow', mode === 'observe' ? mostRestrictive(ruleDecision('ask_on_risky', risky, sev), forced) : rd].reduce(mostRestrictive, decision);
    const policySev: Severity = enforce.winner ? (enforce.winner.decision === 'deny' ? 'HIGH' : 'MEDIUM') : 'INFO';
    const severity = maxSeverity([sev, policySev]);
    const common = {
      would_decision: would, severity, risk_score: Math.max(SEV_SCORE[sev], enforce.winner ? SEV_SCORE[policySev] : 0),
      rule_ids: hits.map((h) => h.rule_id), policy_ids: [...new Set([...enforce.matched, ...dry.matched].map((p) => p.metadata.id))],
    };
    const why = [enforce.winner ? `policy ${enforce.winner.policy.metadata.id}: ${enforce.winner.policy.spec.message ?? enforce.winner.decision}` : null, ...hits.map((h) => (findingSet.has(h) ? `${h.name} (${h.severity}): ${h.reason}` : `${h.name} (${h.severity})`))].filter(Boolean).join('; ');

    // 3. "allow always" cache, only for decisions that would otherwise be held
    const cacheKey = `${req.agent_type}|${req.session_id ?? '-'}|${hash}`;
    if (decision === 'ask' && (this.cache.get(cacheKey) ?? 0) > Date.now()) {
      return finish({ ...common, decision: 'allow', decided_by: 'cache', reason: `allowed earlier with "allow always" for this agent (${why})` });
    }

    if (decision === 'allow') {
      // v1 require_approval policies keep asking through the agent's own prompt, exactly as in v0.1.
      const v1 = evaluatePolicies(this.d.v1Policies(), ev).filter((p) => p.mode === 'require_approval');
      if (v1.length) return finish({ ...common, decision: 'ask', decided_by: 'v1_policy', policy_ids: [...common.policy_ids, ...v1.map((p) => p.id)], reason: v1.map((p) => p.name).join('; ') });
      return finish({ ...common, decision: 'allow', decided_by, reason: why || 'no policy or rule objects' });
    }
    if (decision === 'deny') return finish({ ...common, decision: 'deny', decided_by, reason: why });

    // 4. held ask
    const now = performance.now();
    const fk = `${req.session_id ?? req.agent_type}|${hash}`;
    const recent = (this.asks.get(fk) ?? []).filter((t) => now - t < cfg.gate.fatigue_window_s * 1000);
    recent.push(now);
    this.asks.set(fk, recent);
    if (recent.length > cfg.gate.fatigue_max_asks) {
      this.d.alert('gate.approval_fatigue', 'Repeated identical approval requests', `The same action was asked for ${recent.length} times in ${cfg.gate.fatigue_window_s} s; further requests are denied automatically (possible approval-fatigue attack).`, 'HIGH', req.session_id, req.agent_type);
      return finish({ ...common, decision: 'deny', decided_by: 'fatigue', reason: `asked more than ${cfg.gate.fatigue_max_asks} times in ${cfg.gate.fatigue_window_s} s` });
    }
    if (opts.hold === false) {
      // Callers that cannot wait (egress proxy): an ask is a block, and the developer can request access.
      return finish({ ...common, decision: 'deny', decided_by, reason: `needs approval (${why}); use Request access` });
    }
    if (!this.d.hasApprover()) {
      return finish({ ...common, decision: cfg.gate.default_on_timeout, decided_by: 'no_approver', reason: `held for approval, but no approver is available here (${why})` });
    }

    // A retry of an action whose approval is still open (the agent was released at gate.timeout_s but the tiers are still
    // working on it) neither piles up a second card nor waits again.
    const open = this.detached.get(cacheKey);
    const openA = open ? this.approvals.get(open) : null;
    if (openA?.status === 'pending') {
      return finish({ ...common, decision: cfg.gate.default_on_timeout, decided_by: 'timeout', approval_id: openA.approval_id, reason: `still waiting for approvers (tier ${openA.escalation_level + 1}); try again once it is decided (${why})` });
    }
    const grant = this.grants.get(cacheKey) ?? 0;
    if (grant > Date.now()) {
      this.grants.delete(cacheKey);
      return finish({ ...common, decision: 'allow', decided_by: 'user', reason: `approved after the hold ended, used once (${why})` });
    }

    // Lifetimes (item 3). The agent that is blocked waits gate.timeout_s and then gets the policy default: its hook has its own
    // timeout above ours (item 1), so that wait must not stretch. An approval that escalates (HIGH, MEDIUM) outlives the wait:
    // it stays open for the approver tiers, one escalate_after_s per tier plus one more, and then expires to the same default.
    const sched = escalationSchedule(cfg.approvals, severity);
    const holdMs = cfg.gate.timeout_s * 1000;
    const tiers = approverTiers(cfg.approvals, enforce.winner?.policy.spec.approvers ?? [], cfg.consent.device_mode === 'personal');
    const approval = this.approvals.create({
      decision_id: base.decision_id, created_at: Date.now(), expires_at: Date.now() + (sched ? Math.max(sched.final_ms, holdMs) : holdMs), kind: req.kind, request: req,
      severity, risk_score: common.risk_score, reasons: [enforce.winner?.policy.spec.message ?? '', ...hits.map((h) => `${h.name}: ${h.reason}`)].filter(Boolean),
      session_id: req.session_id, agent_type: req.agent_type, requester: req.user_id, approvers: tiers[0]!,
    });
    base.approval_id = approval.approval_id;
    this.d.onHeld(approval, { rule_ids: common.rule_ids, policy_ids: common.policy_ids });
    if (sched) this.track(approval, sched, tiers, Math.max(sched.final_ms, holdMs), cacheKey);
    const outcome = await new Promise<Verdict | 'timeout' | 'abandoned'>((resolve) => {
      const done = (v: Verdict | 'timeout' | 'abandoned') => { clearTimeout(timer); this.waiters.delete(approval.approval_id); resolve(v); };
      const timer = setTimeout(() => done('timeout'), holdMs); // timers are monotonic
      this.waiters.set(approval.approval_id, done);
      if (opts.signal?.aborted) done('abandoned');
      opts.signal?.addEventListener('abort', () => done('abandoned'), { once: true });
    });
    if (outcome === 'timeout' && sched) {
      // released with the default; the approval stays open (a later "allow" is honoured once, see respond)
      this.detached.set(cacheKey, approval.approval_id);
      return finish({ ...common, decision: cfg.gate.default_on_timeout, decided_by: 'timeout', reason: `no answer within ${cfg.gate.timeout_s} s; the approval stays open for escalation` });
    }
    if (outcome === 'timeout' || outcome === 'abandoned') {
      this.untrack(approval.approval_id);
      const fin = this.approvals.finish(approval.approval_id, outcome === 'timeout' ? 'expired' : 'abandoned', {});
      if (fin.approval) this.d.onResolved(fin.approval);
      const dec = outcome === 'timeout' ? cfg.gate.default_on_timeout : 'deny';
      return finish({ ...common, decision: dec, decided_by: outcome === 'timeout' ? 'timeout' : 'abandoned', reason: outcome === 'timeout' ? `no answer within ${cfg.gate.timeout_s} s` : 'the agent stopped waiting' });
    }
    const allow = outcome === 'allow_once' || outcome === 'allow_always';
    if (outcome === 'allow_always') this.cache.set(cacheKey, Date.now() + cfg.gate.cache_hours * 3600_000);
    const a = this.approvals.get(approval.approval_id)!;
    return finish({ ...common, decision: allow ? 'allow' : 'deny', decided_by: 'user', reason: `${a.approver ?? 'user'}: ${outcome}${a.reason ? ` (${a.reason})` : ''}` });
  }

  // ---- approval lifecycle after the first approver: escalation tiers, pause, expiry (item 3) ----
  private tracks = new Map<string, Track>();
  /** cacheKey -> approval still open after its agent was released */
  private detached = new Map<string, string>();
  /** cacheKey -> until: a late "allow" lets the next identical request through once */
  private grants = new Map<string, number>();

  private track(a: Approval, sched: Schedule, tiers: string[][], lifeMs: number, key: string) {
    const tr: Track = { id: a.approval_id, sched, tiers, lifeMs, key, level: 0, timers: [], startedAt: Date.now(), pausedTotal: 0, pausedAt: null, pauseTimer: undefined, asked: false, elapsedAtPause: 0 };
    this.tracks.set(a.approval_id, tr);
    this.arm(tr, 0);
  }

  /** Schedules what is left after `elapsed` ms of un-paused waiting. Only reads the clock when resuming, so fake timers stay exact. */
  private arm(tr: Track, elapsed: number) {
    for (const t of tr.timers) clearTimeout(t);
    tr.timers = [];
    for (let k = tr.level + 1; k <= tr.sched.max_level; k++) {
      if (k * tr.sched.step_ms < tr.lifeMs) tr.timers.push(setTimeout(() => this.escalate(tr, k), Math.max(0, k * tr.sched.step_ms - elapsed)));
    }
    tr.timers.push(setTimeout(() => this.expire(tr), Math.max(0, tr.lifeMs - elapsed)));
  }

  private escalate(tr: Track, level: number) {
    const a = this.approvals.escalate(tr.id, level);
    if (!a) return this.untrack(tr.id);
    tr.level = level;
    this.d.audit({ actor: { type: 'system', id: 'cortextrace', role: null, via: 'gate' }, action: 'approval.escalated', category: 'policy', target: `${a.kind}: ${a.request.target}`.slice(0, 500), subject: a.agent_type, reason: `no decision after ${level * tr.sched.step_ms / 1000} s`, after: { severity: a.severity, escalation_level: level, notified: approversAt(tr.tiers, level) }, links: { approval_id: a.approval_id } });
    this.d.onEscalated?.(a, approversAt(tr.tiers, level));
  }

  private expire(tr: Track) {
    this.untrack(tr.id);
    const fin = this.approvals.finish(tr.id, 'expired', {});
    if (fin.won && fin.approval) this.d.onResolved(fin.approval);
    this.waiters.get(tr.id)?.('timeout');
  }

  private untrack(id: string) {
    const tr = this.tracks.get(id);
    if (!tr) return;
    for (const t of tr.timers) clearTimeout(t);
    clearTimeout(tr.pauseTimer);
    this.tracks.delete(id);
    if (this.detached.get(tr.key) === id) this.detached.delete(tr.key);
  }

  /**
   * The approver asks the requester a question (item 3.4). The first question pauses the escalation and expiry clock for up to
   * PAUSE_MS (an answer resumes it sooner). The agent's own wait is not stretched: its hook timeout sits just above gate.timeout_s.
   */
  askInfo(approvalId: string, question: string, ctx: ChangeContext, at = Date.now()): Approval {
    const tr = this.tracks.get(approvalId);
    const first = !this.approvals.get(approvalId)?.asked_info.length;
    const pause = tr && first ? PAUSE_MS : 0;
    const a = this.approvals.addQuestion(approvalId, { question: question.trim().slice(0, 1000), asked_by: ctx.actor.id, at }, pause);
    if (!a) throw new Error('approval is not pending');
    this.d.audit({ actor: ctx.actor, action: 'approval.info_requested', category: 'policy', target: `${a.kind}: ${a.request.target}`.slice(0, 500), subject: a.agent_type, reason: ctx.reason ?? null, links: { approval_id: a.approval_id } });
    if (tr && pause) {
      for (const t of tr.timers) clearTimeout(t);
      tr.timers = [];
      tr.pausedAt = Date.now();
      tr.elapsedAtPause = tr.pausedAt - tr.startedAt - tr.pausedTotal;
      tr.pauseTimer = setTimeout(() => this.resume(tr), PAUSE_MS);
      tr.lifeMs += PAUSE_MS; // matches the expires_at pushed out in the store
    }
    this.d.onQuestion?.(a);
    return a;
  }

  /** The requester answered: the clock resumes now instead of after the full pause. */
  answerInfo(approvalId: string, answer: string): Approval {
    const a = this.approvals.answerQuestion(approvalId, answer.slice(0, 2000));
    if (!a) throw new Error('no open question on this approval');
    const tr = this.tracks.get(approvalId);
    if (tr?.pausedAt != null) {
      const left = Math.max(0, PAUSE_MS - (Date.now() - tr.pausedAt));
      tr.lifeMs -= left;
      this.approvals.shortenExpiry(approvalId, left);
      this.resume(tr);
    }
    return a;
  }

  private resume(tr: Track) {
    if (tr.pausedAt == null) return;
    clearTimeout(tr.pauseTimer);
    tr.pausedTotal += Date.now() - tr.pausedAt;
    tr.pausedAt = null;
    this.arm(tr, tr.elapsedAtPause);
  }

  /**
   * The only way to answer a held action. Called from Electron IPC (desktop UI), a verified chat callback or a signed verdict from the
   * fleet server (`fleet_verdict`: the server already applied the tenant's self-approval rule to the signed-in approver), never from the agent-facing API.
   * Throws with a message when the verdict is not allowed (reason, confirmation, self-approval) or someone else decided first.
   */
  async respond(approvalId: string, verdict: Verdict, ctx: ChangeContext & { confirmed?: boolean; channel?: string; fleet_verdict?: boolean }): Promise<Approval> {
    const cfg = this.d.cfg();
    const a = this.approvals.get(approvalId);
    if (!a) throw new Error('approval not found');
    if (a.status !== 'pending') throw new Error(`already decided by ${a.approver ?? a.status}`);
    const problem = verdictProblem(a, verdict, { reason: ctx.reason, confirmed: ctx.confirmed, selfApproval: ctx.fleet_verdict ? 'all' : cfg.approvals.self_approval, requireReason: cfg.approvals.require_reason });
    if (problem) throw new Error(problem);
    const allow = verdict === 'allow_once' || verdict === 'allow_always';
    // Evidence first: the decision is audited before it takes effect.
    this.d.audit({
      actor: ctx.actor, action: `approval.${verdict}`, category: allow && severityAtLeast(a.severity, 'HIGH') ? 'protection' : 'policy',
      target: `${a.kind}: ${a.request.target}`.slice(0, 500), subject: a.agent_type, reason: ctx.reason ?? null,
      after: { severity: a.severity, session_id: a.session_id }, links: { approval_id: a.approval_id },
    });
    const fin = this.approvals.finish(approvalId, allow ? 'approved' : 'denied', { approver: ctx.actor.id, channel: ctx.channel ?? 'desktop', verdict, reason: ctx.reason ?? null });
    if (!fin.won) throw new Error(`already decided by ${fin.approval?.approver ?? fin.approval?.status}`);
    const waiting = this.waiters.get(approvalId);
    waiting?.(verdict);
    this.untrack(approvalId);
    if (!waiting && allow && a.session_id !== undefined && a.request.arguments.access_request !== true) {
      // the agent was released at gate.timeout_s; honour the late decision for the next identical request, once
      const key = `${a.agent_type}|${a.session_id ?? '-'}|${actionHash(a.request)}`;
      if (verdict === 'allow_always') this.cache.set(key, Date.now() + cfg.gate.cache_hours * 3600_000); else this.grants.set(key, Date.now() + GRANT_MS);
    }
    if (allow && a.request.arguments.access_request === true) this.d.onAccessGranted?.(fin.approval!, ctx);
    if (verdict === 'deny_kill' && a.session_id) await this.d.killSession(a.session_id, ctx);
    this.d.onResolved(fin.approval!);
    return fin.approval!;
  }

  /** Bulk decisions: only identical, low-risk requests (item 3). */
  async respondBulk(ids: string[], verdict: Verdict, ctx: ChangeContext) {
    const list = ids.map((id) => this.approvals.get(id));
    if (list.some((a) => !a || a.status !== 'pending')) throw new Error('every selected approval must still be pending');
    if (list.some((a) => severityAtLeast(a!.severity, 'MEDIUM'))) throw new Error('bulk decisions are only allowed for low-risk requests; a MEDIUM or higher card is selected');
    if (new Set(list.map((a) => actionHash(a!.request))).size > 1) throw new Error('bulk decisions are only allowed for identical requests');
    const out: Approval[] = [];
    for (const id of ids) out.push(await this.respond(id, verdict, ctx));
    return out;
  }

  /** Creates an approval nobody waits on: the developer's "Request access" for a blocked destination. */
  requestAccess(req: ActionRequest, why: string): Approval {
    const a = this.approvals.create({
      decision_id: randomUUID(), created_at: Date.now(), expires_at: Date.now() + 7 * 86400_000, kind: req.kind,
      request: { ...req, arguments: { ...req.arguments, access_request: true } }, severity: 'LOW', risk_score: 20, reasons: [why],
      session_id: req.session_id, agent_type: req.agent_type, requester: req.user_id,
    });
    this.d.onHeld(a);
    return a;
  }

  pending(): Approval[] { return this.approvals.list({ status: 'pending' }); }

  private closed = false;
  private shuttingDown(): GateResult {
    return { decision_id: randomUUID(), decision: 'deny', would_decision: 'deny', decided_by: 'abandoned', mode: 'enforce', severity: 'INFO', risk_score: 0, rule_ids: [], policy_ids: [], reason: 'Cortextrace is shutting down', approval_id: null, latency_ms: 0 };
  }
  /**
   * Engine shutdown: every held action resolves as abandoned now (recorded while the store is still open), so no hold
   * timer can fire into a closed store later. Decisions asked after this point are denied without being recorded.
   */
  shutdown() {
    this.closed = true;
    for (const done of [...this.waiters.values()]) done('abandoned');
    for (const id of [...this.tracks.keys()]) this.untrack(id);
  }

  sessionEnded(sessionId: string) {
    for (const k of this.cache.keys()) if (k.includes(`|${sessionId}|`)) this.cache.delete(k);
    for (const a of this.pending().filter((x) => x.session_id === sessionId)) this.waiters.get(a.approval_id)?.('abandoned');
  }

  markKilled(sessionId: string | null, agentType: string, blockMinutes: number) {
    if (sessionId) {
      this.killedSessions.add(sessionId);
      this.sessionEnded(sessionId);
    }
    if (blockMinutes > 0) {
      const until = Date.now() + blockMinutes * 60_000;
      this.respawnBlock.set(agentType, until);
      this.d.store.db.prepare('INSERT INTO kv (key, value) VALUES (?, ?) ON CONFLICT(key) DO UPDATE SET value = excluded.value').run(`gate.respawn_block.${agentType}`, String(until));
    }
  }

  isKilled(sessionId: string) { return this.killedSessions.has(sessionId); }

  private record(req: ActionRequest, hash: string, r: GateResult, eventId: string | null) {
    this.d.store.db.prepare(`INSERT INTO gate_decisions (decision_id,ts,event_id,session_id,agent_id,agent_type,action_kind,action_hash,target,rule_ids,policy_ids,decision,would_decision,decided_by,mode,severity,risk_score,latency_ms,reason,approval_id)
      VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)`).run(
      r.decision_id, Date.now(), eventId, req.session_id, `${req.agent_type}`, req.agent_type, req.kind, hash, req.target.slice(0, 1024),
      JSON.stringify(r.rule_ids), JSON.stringify(r.policy_ids), r.decision, r.would_decision, r.decided_by, r.mode, r.severity, r.risk_score, r.latency_ms, r.reason.slice(0, 1000), r.approval_id,
    );
    // Quiet allows in observe mode are not worth an event each; everything else is (gate_decision events, item 1).
    if (r.decision !== 'allow' || r.would_decision !== 'allow' || r.rule_ids.length || r.policy_ids.length) {
      this.d.emit({
        event_type: 'gate_decision', source: 'engine', agent_type: req.agent_type, session_id: req.session_id, workspace: req.workspace,
        decision: r.decision === 'ask' ? 'ask' : r.decision, severity: r.decision === 'deny' ? (severityAtLeast(r.severity, 'HIGH') ? r.severity : 'MEDIUM') : 'INFO',
        payload: { decision_id: r.decision_id, action_kind: req.kind, target: req.target.slice(0, 500), tool_name: req.tool_name, would_decision: r.would_decision, decided_by: r.decided_by, mode: r.mode, rule_ids: r.rule_ids, policy_ids: r.policy_ids, reason: r.reason.slice(0, 500), latency_ms: Math.round(r.latency_ms * 100) / 100 },
      });
    }
  }

  decisions(q: { cursor?: number; limit?: number; session_id?: string; decision?: string } = {}) {
    const w: string[] = [];
    const p: (string | number)[] = [];
    if (q.cursor) { w.push('ts < ?'); p.push(q.cursor); }
    if (q.session_id) { w.push('session_id = ?'); p.push(q.session_id); }
    if (q.decision) { w.push('decision = ?'); p.push(q.decision); }
    const limit = Math.min(Math.max(q.limit ?? 200, 1), 500);
    const rows = this.d.store.db.prepare(`SELECT * FROM gate_decisions ${w.length ? `WHERE ${w.join(' AND ')}` : ''} ORDER BY ts DESC LIMIT ?`).all(...p, limit + 1) as Record<string, any>[];
    const items = rows.slice(0, limit).map((r) => ({ ...r, rule_ids: JSON.parse(r.rule_ids), policy_ids: JSON.parse(r.policy_ids) }) as Record<string, any>);
    return { items, next_cursor: rows.length > limit ? items.at(-1)!.ts : null };
  }

  similar(hash: string, limit = 10) {
    return this.d.store.db.prepare('SELECT ts, decision, decided_by, reason FROM gate_decisions WHERE action_hash = ? ORDER BY ts DESC LIMIT ?').all(hash, limit);
  }
}
