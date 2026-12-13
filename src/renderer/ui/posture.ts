// Posture score presentation and the local (personal mode) estimate (items 27 and 52). Pure TypeScript.
// The fleet score is computed by the server (item 27, GET /v2/posture); the desktop computes the same shape locally
// from what one device knows, with the same rules: 100 minus weighted penalties, any one factor capped at 40 points,
// suppressed items still count at half weight.

export const FACTOR_CAP = 40;
export const LOCAL_WEIGHTS_VERSION = 'local-1';

export interface PostureFactor {
  id: string;
  /** plain-language line, for example "12 MCP servers waiting for review" */
  label: string;
  count: number;
  /** penalty per item */
  weight: number;
  /** suppressed items count at half weight and are listed (item 27 security) */
  suppressed?: number;
  fix: { label: string; target: string; params?: Record<string, string> };
}
export interface ScoredFactor extends PostureFactor { lost: number }
export interface Posture { score: number; factors: ScoredFactor[]; weights_version: string; computed_at: number }

export const BANDS = [
  { min: 90, id: 'strong', label: 'Strong' },
  { min: 70, id: 'fair', label: 'Fair' },
  { min: 50, id: 'at_risk', label: 'At risk' },
  { min: 0, id: 'critical', label: 'Critical' },
] as const;
export type Band = (typeof BANDS)[number];
export const band = (score: number): Band => BANDS.find((b) => score >= b.min) ?? BANDS[BANDS.length - 1]!;
/** Severity used to colour the ring (never colour alone: the band label is always shown next to it). */
export const bandSeverity = (b: Band['id']) => (b === 'strong' ? 'INFO' : b === 'fair' ? 'LOW' : b === 'at_risk' ? 'HIGH' : 'CRITICAL') as 'INFO' | 'LOW' | 'HIGH' | 'CRITICAL';

export function scorePosture(factors: PostureFactor[], now = Date.now(), weights_version = LOCAL_WEIGHTS_VERSION): Posture {
  const scored = factors.map((f) => ({ ...f, lost: Math.min(FACTOR_CAP, Math.round((f.count * f.weight + (f.suppressed ?? 0) * f.weight * 0.5) * 10) / 10) }))
    .filter((f) => f.lost > 0)
    .sort((a, b) => b.lost - a.lost || a.id.localeCompare(b.id));
  const score = Math.max(0, Math.min(100, Math.round(100 - scored.reduce((a, f) => a + f.lost, 0))));
  return { score, factors: scored, weights_version, computed_at: now };
}

/** What one desktop knows about its own posture (personal mode, no fleet tiles). */
export interface LocalPostureInput {
  open_alerts: Record<'CRITICAL' | 'HIGH' | 'MEDIUM' | 'LOW', number>;
  suppressed_alerts: number;
  /** agents seen running whose hooks or telemetry are not connected (coverage gaps) */
  agents_without_hooks: number;
  gate_mode: 'observe' | 'ask_on_risky' | 'enforce';
  egress_mode: 'learn' | 'enforce';
  untrusted_agents_active: number;
  pending_approvals: number;
  monitoring_paused: boolean;
  collectors_degraded: number;
}

const s = (n: number, one: string, many: string) => `${n} ${n === 1 ? one : many}`;

interface Sources { alerts: any[]; suppressed: any[] | null; pending: any[]; agents: any[]; sys: any; cfg: any; integ: any[] | null }

/** Maps IPC data (alerts, agents, system, config, integrations) to the local posture input; used by the screens and the report scheduler. */
export function localPostureInput(d: Sources): LocalPostureInput {
  const open = { CRITICAL: 0, HIGH: 0, MEDIUM: 0, LOW: 0 };
  for (const a of d.alerts) if (a.severity in open) open[a.severity as keyof typeof open]++;
  const hooked = new Set((d.integ ?? []).filter((i) => i.kind === 'hooks' && i.installed).map((i) => i.adapter_id));
  const hookable = new Set((d.integ ?? []).filter((i) => i.kind === 'hooks').map((i) => i.adapter_id));
  const running = d.agents.filter((a) => a.running);
  return {
    open_alerts: open, suppressed_alerts: d.suppressed?.length ?? 0,
    agents_without_hooks: running.filter((a) => hookable.has(a.agent_type) && !hooked.has(a.agent_type)).length,
    gate_mode: d.cfg.config.gate.mode, egress_mode: d.cfg.config.egress.mode,
    untrusted_agents_active: running.filter((a) => a.trust === 'untrusted').length, pending_approvals: d.pending.length,
    monitoring_paused: !!d.cfg.config.monitoring.paused, collectors_degraded: d.sys.collectors.filter((c: any) => c.state === 'degraded').length,
  };
}

export function localPostureFactors(i: LocalPostureInput): PostureFactor[] {
  const f: PostureFactor[] = [
    { id: 'incidents.critical', label: `${s(i.open_alerts.CRITICAL, 'critical alert', 'critical alerts')} open`, count: i.open_alerts.CRITICAL, weight: 12, fix: { label: 'Investigate', target: 'threats' } },
    { id: 'incidents.high', label: `${s(i.open_alerts.HIGH, 'high alert', 'high alerts')} open`, count: i.open_alerts.HIGH, weight: 5, fix: { label: 'Investigate', target: 'threats' } },
    { id: 'incidents.medium', label: `${s(i.open_alerts.MEDIUM, 'medium alert', 'medium alerts')} open`, count: i.open_alerts.MEDIUM, weight: 1.5, fix: { label: 'Review', target: 'threats' } },
    { id: 'incidents.low', label: `${s(i.open_alerts.LOW, 'low alert', 'low alerts')} open`, count: i.open_alerts.LOW, weight: 0.3, fix: { label: 'Review', target: 'threats' } },
    { id: 'alerts.suppressed', label: `${s(i.suppressed_alerts, 'suppressed alert', 'suppressed alerts')} (counted at half weight)`, count: 0, suppressed: i.suppressed_alerts, weight: 1, fix: { label: 'Review suppressions', target: 'threats' } },
    { id: 'coverage.hooks', label: `${s(i.agents_without_hooks, 'agent runs', 'agents run')} without hooks`, count: i.agents_without_hooks, weight: 6, fix: { label: 'Connect hooks', target: 'settings', params: { tab: 'integrations' } } },
    { id: 'gate.observe', label: 'The gate only observes: risky actions are never held', count: i.gate_mode === 'observe' ? 1 : 0, weight: 10, fix: { label: 'Turn on', target: 'settings', params: { tab: 'gate' } } },
    { id: 'egress.learn', label: 'Egress allowlists are still learning', count: i.egress_mode === 'learn' ? 1 : 0, weight: 4, fix: { label: 'Review allowlist', target: 'network-control' } },
    { id: 'agents.untrusted', label: `${s(i.untrusted_agents_active, 'untrusted agent', 'untrusted agents')} active`, count: i.untrusted_agents_active, weight: 8, fix: { label: 'Review agents', target: 'agents' } },
    { id: 'approvals.pending', label: `${s(i.pending_approvals, 'approval', 'approvals')} waiting`, count: i.pending_approvals, weight: 2, fix: { label: 'Review now', target: 'approvals' } },
    { id: 'monitoring.paused', label: 'Monitoring is paused', count: i.monitoring_paused ? 1 : 0, weight: 40, fix: { label: 'Resume', target: 'settings', params: { tab: 'general' } } },
    { id: 'health.collectors', label: `${s(i.collectors_degraded, 'collector', 'collectors')} degraded`, count: i.collectors_degraded, weight: 5, fix: { label: 'Open health check', target: 'health' } },
  ];
  return f;
}

export interface PostureSnapshot { at: number; score: number }

/** Change against the newest snapshot at or before `now - ago` (null when history does not reach back that far). */
export function deltaSince(history: PostureSnapshot[], score: number, ago: number, now = Date.now()): number | null {
  let best: PostureSnapshot | null = null;
  for (const h of history) if (h.at <= now - ago && (!best || h.at > best.at)) best = h;
  return best ? score - best.score : null;
}

/** Appends at most one snapshot per hour and keeps 90 days. */
export function recordSnapshot(history: PostureSnapshot[], score: number, now = Date.now()): PostureSnapshot[] {
  const last = history[history.length - 1];
  const kept = history.filter((h) => h.at >= now - 90 * 86400_000);
  if (last && now - last.at < 3600_000) return kept;
  return [...kept, { at: now, score }];
}
