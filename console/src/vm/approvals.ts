// Approval inbox rules (item 56): urgency order, "mine" filter, and when a reason is mandatory.
import type { Approval, Me, Severity } from '../types.ts';
import { sevRank } from './events.ts';

/** Severity first (critical on top), then the longest wait. */
export function byUrgency(a: Approval, b: Approval): number {
  return sevRank(b.severity as Severity) - sevRank(a.severity as Severity) || a.created_at - b.created_at;
}
/** An approval is "mine" when it names me as an approver, or names nobody (any eligible approver may decide). */
export function isMine(a: Pick<Approval, 'approvers'>, me: Pick<Me, 'user_id' | 'email'>): boolean {
  return a.approvers.length === 0 || a.approvers.some((x) => x === me.user_id || x === `user:${me.user_id}` || x.toLowerCase() === me.email.toLowerCase());
}
/** The server requires a reason for deny, and for approving HIGH or CRITICAL (docs: contracts/fleet.ts approvalApprove). */
export const reasonRequired = (verdict: 'approve' | 'deny' | 'ask', severity: Severity): boolean =>
  verdict === 'deny' || (verdict === 'approve' && (severity === 'HIGH' || severity === 'CRITICAL'));
/** Key handling of the inbox: J and K move, A approve, D deny, I ask, Enter open; ignored while typing. */
export type InboxKey = 'next' | 'prev' | 'approve' | 'deny' | 'ask' | 'open' | null;
export function inboxKey(key: string, typing: boolean, modifier: boolean): InboxKey {
  if (typing || modifier) return null;
  switch (key.toLowerCase()) {
    case 'j': return 'next';
    case 'k': return 'prev';
    case 'a': return 'approve';
    case 'd': return 'deny';
    case 'i': return 'ask';
    case 'enter': return 'open';
    default: return null;
  }
}
export const isOpen = (a: Pick<Approval, 'status'>) => a.status === 'pending';

/** "90 s", "12 min", "3.5 h": for medians and countdowns. */
export function fmtDuration(ms: number | null): string {
  if (ms == null) return '-';
  const s = ms / 1000;
  if (s < 90) return `${Math.round(s)} s`;
  const m = s / 60;
  if (m < 90) return `${Math.round(m)} min`;
  return `${(m / 60).toFixed(1)} h`;
}
export type DelegateKind = 'user' | 'group' | 'role';
export const delegateValid = (v: string) => /^[A-Za-z0-9._@:-]{1,150}$/.test(v.trim());
/** The `to` field of POST /v2/approvals/{id}/delegate. */
export const delegateTarget = (kind: DelegateKind, v: string) => `${kind}:${v.trim()}`;
/** Where an approval stands in its tiers: 1-based tier and the total, from the server's escalation_level and tier_count. */
export const tierOf = (a: Pick<import('../types.ts').Approval, 'escalation_level' | 'tier_count'>) => ({ tier: Math.min(a.escalation_level + 1, a.tier_count), of: a.tier_count });
