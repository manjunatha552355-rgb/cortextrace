// Item 27: live posture score, 0 to 100 = 100 minus weighted, capped penalties. Computed from the engine's own data every
// 60 s for the tenant (this endpoint), the device, each person and each IdP group with sessions; history is kept 90 days.
// Weights are documented here, versioned, and adjustable per tenant within bounds (posture.weights). Suppressed alerts
// still count at half weight and are listed, so the score cannot be raised by suppressing without a trail.
import { createHash } from 'node:crypto';
import type { DatabaseSync } from 'node:sqlite';
import type { Config } from '../core/config.ts';
import type { IdentityService } from './identity.ts';

/** default weight, and the range a tenant may move it within */
export const FACTORS = {
  open_critical: { weight: 15, min: 8, max: 25, label: 'Open critical incidents', fix: 'Review and resolve critical alerts' },
  open_high: { weight: 8, min: 4, max: 15, label: 'Open high incidents', fix: 'Review and resolve high alerts' },
  open_medium: { weight: 2, min: 1, max: 5, label: 'Open medium incidents', fix: 'Review medium alerts' },
  open_low: { weight: 0.5, min: 0, max: 2, label: 'Open low incidents', fix: 'Review low alerts' },
  no_policy_bundle: { weight: 10, min: 5, max: 20, label: 'Devices without a current policy bundle', fix: 'Apply a policy bundle' },
  untrusted_agents: { weight: 4, min: 2, max: 10, label: 'Running agents not trusted or unsigned', fix: 'Review agent trust' },
  unapproved_mcp: { weight: 3, min: 1, max: 8, label: 'Unapproved MCP servers in use', fix: 'Review MCP servers' },
  raw_keys: { weight: 5, min: 2, max: 12, label: 'Raw long-lived keys seen in agent activity (7 days)', fix: 'Rotate the keys and move them to the vault' },
  no_egress_allowlist: { weight: 8, min: 4, max: 15, label: 'Agents without an egress allowlist', fix: 'Switch egress to Enforce' },
  health_failing: { weight: 6, min: 3, max: 12, label: 'Health checks failing', fix: 'Open the Health screen' },
  protection_disabled: { weight: 15, min: 10, max: 25, label: 'Protection paused or consent withdrawn', fix: 'Resume monitoring' },
  stale_threat_intel: { weight: 3, min: 1, max: 6, label: 'Threat intelligence is stale', fix: 'Update threat intelligence' },
  coverage_gaps: { weight: 5, min: 2, max: 12, label: 'Agents running without hooks', fix: 'Install the agent integration' },
} as const;
export type FactorId = keyof typeof FACTORS;
export const FACTOR_CAP = 40;
export const WEIGHTS_VERSION = 1;

export interface Factor { id: FactorId; label: string; count: number; suppressed: number; points: number; fix: string; entities: string[] }
export interface PostureResult { scope: string; score: number | null; band: 'strong' | 'fair' | 'at_risk' | 'critical' | null; factors: Factor[]; weights_version: string; computed_at: number; reason?: string }

export interface PostureHost {
  db: () => DatabaseSync; cfg: () => Config; identity: IdentityService; now: () => number; deviceId: string;
  health: () => { paused: boolean; db_ok: boolean; collectors_failing: number };
  uninstrumented: () => string[];
}

export const band = (s: number) => (s >= 90 ? 'strong' : s >= 70 ? 'fair' : s >= 50 ? 'at_risk' : 'critical') as 'strong' | 'fair' | 'at_risk' | 'critical';

/** Effective weights: tenant overrides clamped to each factor's bounds. */
export function effectiveWeights(cfg: Config): Record<FactorId, number> {
  const out = {} as Record<FactorId, number>;
  for (const [k, f] of Object.entries(FACTORS) as [FactorId, (typeof FACTORS)[FactorId]][]) out[k] = Math.min(f.max, Math.max(f.min, cfg.posture.weights[k] ?? f.weight));
  return out;
}
const versionOf = (cfg: Config) => `${WEIGHTS_VERSION}.${createHash('sha256').update(JSON.stringify(effectiveWeights(cfg))).digest('hex').slice(0, 6)}`;

export class PostureService {
  private h: PostureHost;
  constructor(h: PostureHost) { this.h = h; }

  /** The sessions (and alerts) in scope: tenant = everything; user:<id>, group:<name>, device:<id>. */
  private sessionFilter(scope: string): { ids: Set<string> | null; users: string[] | null } {
    if (scope === 'tenant' || scope === `device:${this.h.deviceId}`) return { ids: null, users: null };
    const [kind, ...rest] = scope.split(':'); const key = rest.join(':');
    let users: string[] = [];
    if (kind === 'user') users = [key, ...this.h.identity.find(key).map((u) => u.idp_id)];
    else if (kind === 'group') users = this.h.identity.users().filter((u) => u.groups.some((g) => g.toLowerCase() === key.toLowerCase())).map((u) => u.idp_id);
    else return { ids: new Set(), users: [] };
    if (!users.length) return { ids: new Set(), users };
    const ph = users.map(() => '?').join(',');
    return { ids: new Set((this.h.db().prepare(`SELECT session_id FROM sessions WHERE user_id IN (${ph})`).all(...users) as { session_id: string }[]).map((r) => r.session_id)), users };
  }

  compute(scope = 'tenant'): PostureResult {
    const db = this.h.db(); const cfg = this.h.cfg(); const now = this.h.now();
    const w = effectiveWeights(cfg);
    const f = this.sessionFilter(scope);
    const agents = db.prepare('SELECT agent_id, agent_type, trust, running FROM agents').all() as { agent_id: string; agent_type: string; trust: string; running: number }[];
    const events = Number((db.prepare('SELECT COUNT(*) n FROM events').get() as { n: number }).n);
    if (!agents.length && events === 0) return { scope, score: null, band: null, factors: [], weights_version: versionOf(cfg), computed_at: now, reason: 'No agents or devices seen yet: finish onboarding first.' };

    const factors: Factor[] = [];
    const add = (id: FactorId, count: number, suppressed: number, entities: string[], perUnit = w[id]) => {
      const points = Math.min(FACTOR_CAP, (count + suppressed * 0.5) * perUnit);
      if (count || suppressed) factors.push({ id, label: FACTORS[id].label, count, suppressed, points: Math.round(points * 10) / 10, fix: FACTORS[id].fix, entities: entities.slice(0, 20) });
    };

    // open alerts (one per incident per severity bucket would hide detail; count alerts)
    const alerts = (db.prepare(`SELECT alert_id, title, severity, status, session_id FROM alerts WHERE status IN ('open','suppressed')`).all() as { alert_id: string; title: string; severity: number; status: string; session_id: string | null }[])
      .filter((a) => !f.ids || (a.session_id != null && f.ids.has(a.session_id)));
    const SEV: Record<number, FactorId> = { 4: 'open_critical', 3: 'open_high', 2: 'open_medium', 1: 'open_low' };
    for (const [rank, id] of Object.entries(SEV)) {
      const xs = alerts.filter((a) => a.severity === Number(rank));
      add(id, xs.filter((a) => a.status === 'open').length, xs.filter((a) => a.status === 'suppressed').length, xs.map((a) => `alert:${a.alert_id}`));
    }
    const tenantWide = !f.ids;
    const running = agents.filter((a) => a.running);
    if (tenantWide) {
      add('untrusted_agents', running.filter((a) => a.trust !== 'trusted').length, 0, running.filter((a) => a.trust !== 'trusted').map((a) => `agent:${a.agent_type}`));
      const mcp = db.prepare(`SELECT name FROM wse_inventory_items WHERE kind = 'mcp_server' AND approval = 'unreviewed'`).all() as { name: string }[];
      add('unapproved_mcp', mcp.length, 0, mcp.map((m) => `mcp:${m.name}`));
      const keys = Number((db.prepare(`SELECT COUNT(DISTINCT session_id) n FROM detections WHERE rule_id = 'secret.exposed_in_activity' AND ts >= ?`).get(now - 7 * 86400_000) as { n: number }).n);
      add('raw_keys', keys, 0, []);
      add('no_egress_allowlist', cfg.egress.mode === 'enforce' || !running.length ? 0 : running.length, 0, running.map((a) => `agent:${a.agent_type}`), w.no_egress_allowlist / Math.max(1, running.length));
      const hl = this.h.health();
      add('health_failing', (hl.db_ok ? 0 : 1) + hl.collectors_failing, 0, []);
      add('protection_disabled', hl.paused ? 1 : 0, 0, hl.paused ? ['monitoring paused'] : []);
      const gaps = this.h.uninstrumented();
      add('coverage_gaps', gaps.length, 0, gaps.map((g) => `agent:${g}`));
      const pol = Number((db.prepare('SELECT COUNT(*) n FROM gate_policies WHERE deleted = 0').get() as { n: number }).n);
      add('no_policy_bundle', cfg.features.gate && pol === 0 && cfg.policy.require_signature ? 1 : 0, 0, ['this device']);
      const ti = (db.prepare(`SELECT value FROM kv WHERE key = 'threat_intel.updated_at'`).get() as { value: string } | undefined);
      add('stale_threat_intel', ti && now - Number(ti.value) > 7 * 86400_000 ? 1 : 0, 0, []);
    }
    const lost = factors.reduce((s, x) => s + x.points, 0);
    const score = Math.max(0, Math.round((100 - lost) * 10) / 10);
    factors.sort((a, b) => b.points - a.points);
    return { scope, score, band: band(score), factors, weights_version: versionOf(cfg), computed_at: now };
  }

  /** Stores snapshots for the tenant, the device, and every person and group with sessions (bounded). */
  snapshot() {
    const db = this.h.db(); const now = this.h.now();
    const scopes = new Set<string>(['tenant', `device:${this.h.deviceId}`]);
    for (const r of db.prepare('SELECT DISTINCT user_id FROM sessions WHERE user_id IS NOT NULL LIMIT 200').all() as { user_id: string }[]) { scopes.add(`user:${r.user_id}`); for (const g of this.h.identity.groupsOf(r.user_id)) scopes.add(`group:${g}`); }
    const ins = db.prepare('INSERT INTO wse_posture_snapshots (scope, score, factors, computed_at, weights_version) VALUES (?,?,?,?,?)');
    for (const s of [...scopes].slice(0, 400)) { const r = this.compute(s); ins.run(s, r.score, JSON.stringify(r.factors), now, WEIGHTS_VERSION); }
    db.prepare('DELETE FROM wse_posture_snapshots WHERE computed_at < ?').run(now - 90 * 86400_000);
  }

  history(scope: string, from: number, to: number) {
    return (this.h.db().prepare('SELECT score, computed_at, weights_version FROM wse_posture_snapshots WHERE scope = ? AND computed_at BETWEEN ? AND ? ORDER BY computed_at LIMIT 5000').all(scope, from, to) as { score: number | null; computed_at: number; weights_version: number }[]);
  }
  /** Scores per group for comparison (latest snapshot). */
  groups() {
    return this.h.db().prepare(`SELECT scope, score, computed_at FROM wse_posture_snapshots WHERE id IN (SELECT MAX(id) FROM wse_posture_snapshots WHERE scope LIKE 'group:%' GROUP BY scope) ORDER BY score`).all();
  }
}
