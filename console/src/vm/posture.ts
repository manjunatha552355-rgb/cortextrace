// Fleet posture score and the top actions (item 52), computed from what the server returns today.
// The server keeps no posture history, so there is no trend: the console says so instead of inventing one.
import type { Approval, Device } from '../types.ts';

export const SILENT_AFTER_MS = 15 * 60_000;
export const WAIT_FLAG_MS = 15 * 60_000;
export type Band = 'strong' | 'fair' | 'at_risk' | 'critical';
export const bandOf = (score: number): Band => (score >= 90 ? 'strong' : score >= 70 ? 'fair' : score >= 50 ? 'at_risk' : 'critical');

export interface PostureInput {
  devices: Device[];
  /** pending approvals */
  approvals: Pick<Approval, 'created_at'>[];
  /** event counts in the last 24 hours by severity (null: the caller cannot read events) */
  severity24h: Partial<Record<'CRITICAL' | 'HIGH' | 'MEDIUM' | 'LOW' | 'INFO', number>> | null;
  now: number;
}
export interface Factor { id: 'silent' | 'risk' | 'approvals' | 'critical' | 'high' | 'bundle' | 'mdm'; count: number; cost: number; route: string }
export interface Posture {
  /** null when there is nothing to score (no devices) */
  score: number | null; band: Band | null; factors: Factor[];
  online: number; silent: number; isolated: number; active: number;
  approvalsWaiting: number; oldestApprovalAt: number | null;
}

/** Same bands as the server's device filter (healthy 80 and up, needs attention 50 to 79, at risk below 50). */
export const healthOf = (score: number | null): 'healthy' | 'needs_attention' | 'at_risk' | 'unknown' => (score == null ? 'unknown' : score >= 80 ? 'healthy' : score >= 50 ? 'needs_attention' : 'at_risk');

export const isSilent = (d: Pick<Device, 'status' | 'last_seen'>, now: number) => d.status === 'active' && (d.last_seen == null || now - d.last_seen > SILENT_AFTER_MS);
export const isOnline = (d: Pick<Device, 'status' | 'last_seen'>, now: number) => d.status === 'active' && d.last_seen != null && now - d.last_seen <= SILENT_AFTER_MS;

/** The counts a score is made of: from the device list (computePosture) or from GET /v2/dashboard/summary (an executive cannot read the list). */
export interface PostureCounts {
  active: number; online: number; silent: number; isolated: number; risky: number; noBundle: number; mdmBad: number;
  approvalsPending: number; approvalsWaiting: number; oldestApprovalAt: number | null;
  severity24h: PostureInput['severity24h'];
}

export function computePosture(i: PostureInput): Posture {
  const active = i.devices.filter((d) => d.status === 'active');
  return scorePosture({
    active: active.length, silent: active.filter((d) => isSilent(d, i.now)).length, online: active.filter((d) => isOnline(d, i.now)).length,
    isolated: i.devices.filter((d) => d.isolation_state === 'isolated').length,
    risky: active.filter((d) => d.health_score != null && d.health_score < 80).length, noBundle: active.filter((d) => d.bundle_sha256 == null).length, mdmBad: active.filter((d) => d.mdm_compliant === false).length,
    approvalsPending: i.approvals.length, approvalsWaiting: i.approvals.filter((a) => i.now - a.created_at > WAIT_FLAG_MS).length,
    oldestApprovalAt: i.approvals.length ? Math.min(...i.approvals.map((a) => a.created_at)) : null, severity24h: i.severity24h,
  });
}

/** Each factor costs points up to a cap, scaled by how much of the fleet it touches; the score is 100 minus the costs. */
export function scorePosture(c: PostureCounts): Posture {
  const { active: n, silent, online, risky, noBundle, mdmBad, approvalsWaiting: waiting } = c;
  const sev = c.severity24h ?? {};
  const share = (c: number, cap: number) => (n ? Math.round(cap * (c / n) * 10) / 10 : 0);
  const all: Factor[] = [
    { id: 'silent', count: silent, cost: share(silent, 30), route: '/devices' },
    { id: 'risk', count: risky, cost: share(risky, 20), route: '/devices' },
    { id: 'approvals', count: waiting, cost: Math.min(10, waiting * 2), route: '/approvals' },
    { id: 'critical', count: sev.CRITICAL ?? 0, cost: Math.min(25, (sev.CRITICAL ?? 0) * 5), route: '/alerts' },
    { id: 'high', count: sev.HIGH ?? 0, cost: Math.min(10, (sev.HIGH ?? 0) * 1), route: '/alerts' },
    { id: 'bundle', count: noBundle, cost: share(noBundle, 10), route: '/policies' },
    { id: 'mdm', count: mdmBad, cost: share(mdmBad, 5), route: '/devices' },
  ];
  const factors = all.filter((f) => f.count > 0 && f.cost > 0).sort((a, b) => b.cost - a.cost);
  const score = n === 0 ? null : Math.max(0, Math.round(100 - factors.reduce((s, f) => s + f.cost, 0)));
  return {
    score, band: score == null ? null : bandOf(score), factors, online, silent, active: n, isolated: c.isolated,
    approvalsWaiting: c.approvalsPending, oldestApprovalAt: c.oldestApprovalAt,
  };
}
