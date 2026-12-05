import { randomUUID } from 'node:crypto';
import type { Store } from '../storage/db.ts';
import type { ActionRequest } from './action.ts';
import type { Severity } from '../core/schema.ts';

export type ApprovalStatus = 'pending' | 'approved' | 'denied' | 'expired' | 'abandoned';
/** What the approver chose. allow_always caches the decision for the agent and session; deny_kill also kills the session. */
export const VERDICTS = ['allow_once', 'allow_always', 'deny', 'deny_kill'] as const;
export type Verdict = (typeof VERDICTS)[number];

export interface Approval {
  approval_id: string; decision_id: string; created_at: number; expires_at: number; status: ApprovalStatus;
  kind: string; request: ActionRequest; severity: Severity; risk_score: number; reasons: string[];
  session_id: string | null; agent_type: string; requester: string | null; approver: string | null; channel: string | null;
  verdict: Verdict | null; reason: string | null; decided_at: number | null; escalation_level: number;
  /** who may decide at the first tier (policy approvers, the owner, or the default group); later tiers come from config */
  approvers: string[];
  asked_info: { question: string; asked_by: string; at: number; answer: string | null }[];
}

type Row = Record<string, any>;
const toApproval = (r: Row): Approval => ({ ...(r as Approval), request: JSON.parse(r.request), reasons: JSON.parse(r.reasons), approvers: JSON.parse(r.approvers ?? '[]'), asked_info: JSON.parse(r.asked_info ?? '[]') });

export class ApprovalStore {
  private store: Store;
  constructor(store: Store) { this.store = store; }

  create(a: Omit<Approval, 'approval_id' | 'status' | 'approver' | 'channel' | 'verdict' | 'reason' | 'decided_at' | 'escalation_level' | 'asked_info' | 'approvers'> & { approvers?: string[] }): Approval {
    const row: Approval = { ...a, approval_id: randomUUID(), status: 'pending', approver: null, channel: null, verdict: null, reason: null, decided_at: null, escalation_level: 0, asked_info: [], approvers: a.approvers ?? [] };
    this.store.db.prepare(`INSERT INTO approvals (approval_id,decision_id,created_at,expires_at,status,kind,request,severity,risk_score,reasons,session_id,agent_type,requester,approvers)
      VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?)`).run(row.approval_id, row.decision_id, row.created_at, row.expires_at, row.status, row.kind,
      JSON.stringify(row.request), row.severity, row.risk_score, JSON.stringify(row.reasons), row.session_id, row.agent_type, row.requester, JSON.stringify(row.approvers));
    return row;
  }

  get(id: string): Approval | null {
    const r = this.store.db.prepare('SELECT * FROM approvals WHERE approval_id = ?').get(id) as Row | undefined;
    return r ? toApproval(r) : null;
  }

  list(q: { status?: ApprovalStatus; limit?: number } = {}): Approval[] {
    const rows = q.status
      ? this.store.db.prepare('SELECT * FROM approvals WHERE status = ? ORDER BY created_at DESC LIMIT ?').all(q.status, Math.min(q.limit ?? 500, 2000))
      : this.store.db.prepare('SELECT * FROM approvals ORDER BY created_at DESC LIMIT ?').all(Math.min(q.limit ?? 500, 2000));
    return (rows as Row[]).map(toApproval);
  }

  /**
   * First write wins: the UPDATE only succeeds while the approval is still pending. Returns the approval as stored
   * afterwards, and whether this call was the one that decided it.
   */
  finish(id: string, status: Exclude<ApprovalStatus, 'pending'>, f: { approver?: string | null; channel?: string | null; verdict?: Verdict | null; reason?: string | null }): { won: boolean; approval: Approval | null } {
    const r = this.store.db.prepare(`UPDATE approvals SET status = ?, approver = ?, channel = ?, verdict = ?, reason = ?, decided_at = ? WHERE approval_id = ? AND status = 'pending'`)
      .run(status, f.approver ?? null, f.channel ?? null, f.verdict ?? null, f.reason ?? null, Date.now(), id);
    return { won: Number(r.changes) === 1, approval: this.get(id) };
  }

  /** Moves a still-pending approval to the next approver tier. Returns it, or null when it was decided meanwhile. */
  escalate(id: string, level: number): Approval | null {
    const r = this.store.db.prepare(`UPDATE approvals SET escalation_level = ? WHERE approval_id = ? AND status = 'pending'`).run(level, id);
    return Number(r.changes) === 1 ? this.get(id) : null;
  }

  /** First question to the requester: records it and (once) pushes the expiry out by the pause. Null when no longer pending. */
  addQuestion(id: string, q: { question: string; asked_by: string; at: number }, extendMs: number): Approval | null {
    const a = this.get(id);
    if (!a || a.status !== 'pending') return null;
    const asked = [...a.asked_info, { ...q, answer: null }];
    const r = this.store.db.prepare(`UPDATE approvals SET asked_info = ?, expires_at = expires_at + ? WHERE approval_id = ? AND status = 'pending'`).run(JSON.stringify(asked), extendMs, id);
    return Number(r.changes) === 1 ? this.get(id) : null;
  }

  shortenExpiry(id: string, ms: number) { this.store.db.prepare(`UPDATE approvals SET expires_at = expires_at - ? WHERE approval_id = ? AND status = 'pending'`).run(ms, id); }

  answerQuestion(id: string, answer: string): Approval | null {
    const a = this.get(id);
    if (!a || a.status !== 'pending') return null;
    const i = a.asked_info.findLastIndex((x) => x.answer === null);
    if (i < 0) return null;
    a.asked_info[i] = { ...a.asked_info[i]!, answer };
    this.store.db.prepare(`UPDATE approvals SET asked_info = ? WHERE approval_id = ? AND status = 'pending'`).run(JSON.stringify(a.asked_info), id);
    return this.get(id);
  }

  /** Decisions in a period, for approver metrics (median time to decide, decisions per approver, auto-timeouts). */
  rows(from: number, to: number): Approval[] {
    return (this.store.db.prepare('SELECT * FROM approvals WHERE created_at >= ? AND created_at <= ? ORDER BY created_at').all(from, to) as Row[]).map(toApproval);
  }

  /** Pending approvals left by a crash or restart: nobody can answer them any more. */
  expireStale() {
    this.store.db.prepare(`UPDATE approvals SET status = 'expired', decided_at = ? WHERE status = 'pending'`).run(Date.now());
  }
}

const SEV_RANK: Record<Severity, number> = { INFO: 0, LOW: 1, MEDIUM: 2, HIGH: 3, CRITICAL: 4 };

/**
 * Who may decide and what they must provide (item 3, M2 decision D7):
 *  - self_approval all: the device owner decides everything; low_only: only INFO/LOW; none: never (approvers come with M4).
 *  - a reason is required for any deny and for approving HIGH or CRITICAL (approvals.require_reason).
 *  - approving CRITICAL also needs an explicit second confirmation: no single-click allow.
 */
export function verdictProblem(a: Approval, v: Verdict, opts: { reason?: string | null; confirmed?: boolean; selfApproval: 'all' | 'low_only' | 'none'; requireReason: boolean }): string | null {
  const allow = v === 'allow_once' || v === 'allow_always';
  const sev = SEV_RANK[a.severity];
  if (allow && opts.selfApproval === 'none') return 'self-approval is disabled; an approver must decide';
  if (allow && opts.selfApproval === 'low_only' && sev > SEV_RANK.LOW) return `self-approval is limited to low-risk actions; this one is ${a.severity}`;
  const needsReason = opts.requireReason && (!allow || sev >= SEV_RANK.HIGH);
  if (needsReason && !opts.reason?.trim()) return allow ? `a reason is required to allow a ${a.severity} action` : 'a reason is required to deny';
  if (allow && a.severity === 'CRITICAL' && opts.confirmed !== true) return 'allowing a CRITICAL action needs a second confirmation';
  if (v === 'allow_always' && sev >= SEV_RANK.HIGH) return `"allow always" is not available for ${a.severity} actions; allow once instead`;
  return null;
}

export const severityAtLeast = (s: Severity, min: Severity) => SEV_RANK[s] >= SEV_RANK[min];
export const maxSeverity = (xs: Severity[]): Severity => xs.reduce<Severity>((m, s) => (SEV_RANK[s] > SEV_RANK[m] ? s : m), 'INFO');
