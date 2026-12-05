// Approval routing and escalation (item 3), shared by the local gate and the fleet server so both read the same config.
//  Tier 0: the policy's approvers, else the device owner in personal mode, else the tenant's default security group.
//  Tier 1..n: approvals.escalation_tiers. An unanswered approval moves up one tier every escalate_after_s; tiers add to the
//  people who may decide (nobody loses the right), and the next tier is notified.
import type { Config } from '../core/config.ts';
import type { Severity } from '../core/schema.ts';

type A = Config['approvals'];
const RANK: Record<Severity, number> = { INFO: 0, LOW: 1, MEDIUM: 2, HIGH: 3, CRITICAL: 4 };

export interface Schedule { step_ms: number; max_level: number; /** lifetime of an escalating approval: one more interval after the last tier */ final_ms: number }

/** null when this severity never escalates (LOW and below, escalate_after_s 0, or no tiers configured). */
export function escalationSchedule(a: A, severity: Severity): Schedule | null {
  const s = (RANK[severity] >= RANK.HIGH ? a.escalate_after_s.high : severity === 'MEDIUM' ? a.escalate_after_s.medium : 0) * 1000;
  const max_level = a.escalation_tiers.length;
  return s > 0 && max_level > 0 ? { step_ms: s, max_level, final_ms: s * (max_level + 1) } : null;
}

export function approverTiers(a: A, policyApprovers: readonly string[], personal: boolean): string[][] {
  const first = policyApprovers.length ? [...policyApprovers] : personal ? ['owner'] : [a.default_group];
  return [first, ...a.escalation_tiers.map((t) => [...t])];
}

/** Level reached after `elapsedMs` of un-paused waiting. */
export const levelAt = (s: Schedule, elapsedMs: number) => Math.min(s.max_level, Math.max(0, Math.floor(elapsedMs / s.step_ms)));

/** Everyone who may decide at `level`: tiers 0..level plus delegates. */
export const approversAt = (tiers: readonly (readonly string[])[], level: number, delegated: readonly string[] = []) => [...new Set([...tiers.slice(0, level + 1).flat(), ...delegated])];

export interface Who { id: string; roles: readonly string[]; groups: readonly string[] }
/** "user:<id>" or a bare id, "role:<role>", "group:<name>". */
export function matchesApprover(spec: string, who: Who): boolean {
  if (spec.startsWith('role:')) return who.roles.includes(spec.slice(5));
  if (spec.startsWith('group:')) return who.groups.includes(spec.slice(6));
  return spec === who.id || spec === `user:${who.id}`;
}

export interface DecidedRow { created_at: number; decided_at: number | null; status: string; approver: string | null; escalation_level: number }
export interface ApproverMetrics {
  total: number; pending: number; decided_by_people: number; median_time_to_decide_ms: number | null; p90_time_to_decide_ms: number | null;
  decisions_per_approver: Record<string, number>; auto_timeouts: number; abandoned: number; escalated: number;
}
const quantile = (xs: number[], q: number) => { if (!xs.length) return null; const s = [...xs].sort((x, y) => x - y); const i = (s.length - 1) * q; const lo = Math.floor(i); return Math.round(s[lo]! + (s[Math.ceil(i)]! - s[lo]!) * (i - lo)); };
/** Pure, so the desktop, the server and the tests compute the same numbers. A person decided it when status is approved or denied and an approver is recorded. */
export function approverMetrics(rows: readonly DecidedRow[]): ApproverMetrics {
  const people = rows.filter((r) => (r.status === 'approved' || r.status === 'denied') && r.decided_at != null);
  const per: Record<string, number> = {};
  for (const r of people) per[r.approver ?? 'unknown'] = (per[r.approver ?? 'unknown'] ?? 0) + 1;
  const times = people.map((r) => r.decided_at! - r.created_at).filter((t) => t >= 0);
  return {
    total: rows.length, pending: rows.filter((r) => r.status === 'pending').length, decided_by_people: people.length,
    median_time_to_decide_ms: quantile(times, 0.5), p90_time_to_decide_ms: quantile(times, 0.9), decisions_per_approver: per,
    auto_timeouts: rows.filter((r) => r.status === 'expired').length, abandoned: rows.filter((r) => r.status === 'abandoned').length, escalated: rows.filter((r) => r.escalation_level > 0).length,
  };
}
