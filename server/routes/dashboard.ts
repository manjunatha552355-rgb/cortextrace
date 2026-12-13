// Aggregate read for the home and executive views (items 52, 58; WSC-28): counts only, no device names, no event content.
import { deviceVisibility, type Handler } from '../app.ts';
import { severityCounts } from './ingest.ts';

const SILENT_MS = 15 * 60_000;

export const dashboardHandlers: Record<string, Handler> = {
  // ponytail: scans the shipped chains until it finds a match; index entry->>'action' if a large tenant without a SIEM opens this page slowly
  async getOnboarding(ctx) {
    const r = (await ctx.q<{ siem_or_chat: boolean; compliance_report: boolean }>(`SELECT
      EXISTS (SELECT 1 FROM device_audit c WHERE c.entry->>'action' IN ('export.destination_created', 'channel.created') AND NOT EXISTS (
        SELECT 1 FROM device_audit r WHERE r.device_id = c.device_id AND r.seq > c.seq AND r.entry->>'target' = c.entry->>'target'
          AND r.entry->>'action' = CASE c.entry->>'action' WHEN 'channel.created' THEN 'channel.removed' ELSE 'export.destination_removed' END)) AS siem_or_chat,
      EXISTS (SELECT 1 FROM device_audit WHERE entry->>'action' = 'compliance.pack_generated') AS compliance_report`))[0]!;
    return { siem_or_chat: r.siem_or_chat, compliance_report: r.compliance_report };
  },

  async getDashboardSummary(ctx) {
    const now = ctx.app.now();
    const p: unknown[] = [now - SILENT_MS];
    const vis = deviceVisibility(ctx.principal, p, 'd');
    const d = (await ctx.q<Record<string, number>>(`SELECT count(*)::int AS total,
      count(*) FILTER (WHERE d.status = 'active')::int AS active,
      count(*) FILTER (WHERE d.status = 'active' AND d.last_seen >= $1)::int AS online,
      count(*) FILTER (WHERE d.status = 'active' AND (d.last_seen IS NULL OR d.last_seen < $1))::int AS silent,
      count(*) FILTER (WHERE d.isolation_state = 'isolated')::int AS isolated,
      count(*) FILTER (WHERE d.status = 'active' AND d.health_score < 80)::int AS at_risk,
      count(*) FILTER (WHERE d.status = 'active' AND d.bundle_sha256 IS NULL)::int AS no_bundle
      FROM devices d WHERE ${vis}`, p))[0]!;
    const ap: unknown[] = [now];
    const avis = deviceVisibility(ctx.principal, ap, 'd');
    const a = (await ctx.q<{ pending: number; waiting: number; oldest: number | null }>(`SELECT count(*)::int AS pending, count(*) FILTER (WHERE a.created_at < $1::bigint - ${SILENT_MS})::int AS waiting, min(a.created_at) AS oldest
      FROM approvals a JOIN devices d ON d.device_id = a.device_id AND d.tenant_id = a.tenant_id WHERE a.status = 'pending' AND a.expires_at > $1 AND ${avis}`, ap))[0]!;
    return {
      generated_at: now, devices: d as never,
      approvals: { pending: a.pending, waiting_over_15m: a.waiting, oldest_at: a.oldest == null ? null : Number(a.oldest) },
      alerts_24h: await severityCounts(ctx, now - 86_400_000, now),
    };
  },
};
