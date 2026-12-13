// Fleet API reads shared by several screens.
import { allPages, get, pageOf, post } from '../api.ts';
import type { AgentEvent, Approval, Device, Page, QueryResponse, Severity } from '../types.ts';

export const loadDevices = (cap = 10) => allPages(pageOf<Device>('/v2/devices'), cap);
export const loadPendingApprovals = () => allPages(pageOf<Approval>('/v2/approvals', { status: 'pending' }), 5);
export const latestEvents = (minSeverity: Severity, limit = 5, extra: Record<string, string | number> = {}) => get<Page<AgentEvent>>('/v2/events', { min_severity: minSeverity, limit, ...extra });

/** Event counts by severity over the last 24 hours (one grouped query, no raw events). */
export async function posture24h(): Promise<Partial<Record<Severity, number>>> {
  const now = Date.now();
  const r = await post<QueryResponse>('/v2/query', { from: now - 86_400_000, to: now, group_by: ['severity'], limit: 1 });
  const out: Partial<Record<Severity, number>> = {};
  for (const b of r.buckets ?? []) out[String(b.key.severity) as Severity] = (out[String(b.key.severity) as Severity] ?? 0) + b.count;
  return out;
}
