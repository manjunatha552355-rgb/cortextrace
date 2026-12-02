// Staged bundle rollout, rollback and the rollout worker (item 18).
import type { ClickHouseEvents } from './storage/clickhouse-event-store.ts';
import { createHash } from 'node:crypto';
import { policyBundleSchema } from '../src/contracts/policy.ts';
import { signEnvelope } from '../src/fleet/envelope.ts';
import { ApiError } from './app.ts';
import type { Db, Q } from './db.ts';
import type { Tenancy } from './tenancy.ts';
import { pgConfigStore } from './storage/pg-config-store.ts';

export interface Stage { percent: number; selector?: { device_ids?: string[]; device_tags?: string[]; groups?: string[] }; min_soak_s?: number }
export interface RolloutDoc { stages: Stage[]; auto_rollback_multiplier: number; current: number; stage_started_at: number; baseline_block_rate: number | null; last_block_rate: number | null }
export interface Dev { device_id: string; tags: string[]; groups: string[]; last_seen: number | null; status: string }

const STALE_MS = 15 * 60_000;
const MIN_SAMPLE = 20;

export const bundleView = (r: Record<string, any>) => ({
  bundle_id: r.bundle_id as string, sha256: r.sha256 as string, sequence: Number(r.sequence), scope: { type: r.scope_type, id: r.scope_id }, status: r.status, created_by: r.created_by as string, created_at: Number(r.created_at),
});

/** Deterministic bucket 0..99 per (device, bundle): the same device is in the same cohort on every node and every poll. */
const bucket = (deviceId: string, sha: string) => parseInt(createHash('sha256').update(`${deviceId}:${sha}`).digest('hex').slice(0, 8), 16) % 100;
const matches = (d: Dev, s?: Stage['selector']) => !s || (!!s.device_ids?.includes(d.device_id) || !!s.device_tags?.some((t) => d.tags.includes(t)) || !!s.groups?.some((g) => d.groups.includes(g)));

/** Index of the first stage whose cohort contains the device (-1: never). */
export function cohortFor(d: Pick<Dev, 'device_id' | 'tags' | 'groups'>, sha: string, stages: Stage[]): number {
  const b = bucket(d.device_id, sha);
  return stages.findIndex((s) => matches(d as Dev, s.selector) && b < s.percent);
}

export async function scopeDevices(q: Q, type: string, id: string): Promise<Dev[]> {
  const rows = await q<Dev>(`SELECT device_id, tags, groups, last_seen, status FROM devices WHERE status NOT IN ('revoked','retired')`);
  return rows.filter((d) => type === 'tenant' || (type === 'group' && d.groups.includes(id)) || (type === 'device_tag' && d.tags.includes(id)) || (type === 'device' && d.device_id === id))
    .map((d) => ({ ...d, last_seen: d.last_seen == null ? null : Number(d.last_seen) }));
}

async function blockRate(q: Q, deviceIds: string[], since: number, ch?: ClickHouseEvents | null): Promise<{ n: number; rate: number | null }> {
  if (!deviceIds.length) return { n: 0, rate: null };
  if (ch) { const g = await ch.gateStats(deviceIds, since); return { n: g.n, rate: g.n ? g.denied / g.n : null }; }
  const r = (await q<{ n: number; d: number }>(`SELECT count(*)::int AS n, count(*) FILTER (WHERE doc->>'decision' = 'deny')::int AS d FROM events WHERE event_type = 'gate_decision' AND ts >= $1 AND device_id = ANY($2)`, [since, deviceIds]))[0]!;
  return { n: r.n, rate: r.n ? r.d / r.n : null };
}

export async function startRollout(q: Q, now: number, row: Record<string, any>, stages: Stage[], multiplier: number, ch?: ClickHouseEvents | null) {
  const devs = await scopeDevices(q, row.scope_type, row.scope_id);
  const base = await blockRate(q, devs.map((d) => d.device_id), now - 86_400_000, ch);
  const doc: RolloutDoc = { stages, auto_rollback_multiplier: multiplier, current: 0, stage_started_at: now, baseline_block_rate: base.n >= MIN_SAMPLE ? base.rate : null, last_block_rate: null };
  await q(`UPDATE bundles SET status = 'rolling_out', rollout = $2, updated_at = $3 WHERE bundle_id = $1`, [row.bundle_id, JSON.stringify(doc), now]);
}

/** Restores the previous bundle of the scope as a NEW bundle with a higher sequence (endpoints refuse lower sequences). */
export async function rollbackTo(q: Q, tenancy: Tenancy, tenantId: string, row: Record<string, any>, by: string, now: number) {
  if (row.status === 'rolled_back') throw new ApiError(409, 'conflict', 'this bundle was already rolled back');
  const prev = (await q(`SELECT * FROM bundles WHERE scope_type = $1 AND scope_id = $2 AND sequence < $3 AND status IN ('active','superseded') ORDER BY sequence DESC LIMIT 1`, [row.scope_type, row.scope_id, row.sequence]))[0];
  if (!prev) throw new ApiError(409, 'conflict', 'there is no earlier bundle to roll back to');
  const key = await tenancy.signingKey(q, tenantId);
  const old = JSON.parse(Buffer.from(prev.envelope.payload, 'base64').toString('utf8'));
  const seq = Number((await q<{ n: number }>('SELECT MAX(sequence) + 1 AS n FROM bundles WHERE scope_type = $1 AND scope_id = $2', [row.scope_type, row.scope_id]))[0]!.n);
  const draft = { ...old, sequence: seq, created_at: now, created_by: by, bundle_id: 'pending' };
  const id = `b_${signEnvelope('policy_bundle', draft, key.key_id, key.private).sha256.slice(0, 20)}`;
  const bundle = policyBundleSchema.parse({ ...draft, bundle_id: id });
  const env = signEnvelope('policy_bundle', bundle, key.key_id, key.private);
  await q(`UPDATE bundles SET status = 'rolled_back', updated_at = $2 WHERE bundle_id = $1`, [row.bundle_id, now]);
  await q(`UPDATE bundles SET status = 'superseded', updated_at = $3 WHERE scope_type = $1 AND scope_id = $2 AND status = 'active'`, [row.scope_type, row.scope_id, now]);
  await q(`INSERT INTO bundles (bundle_id, sha256, sequence, scope_type, scope_id, priority, envelope, status, created_by, created_at, updated_at) VALUES ($1,$2,$3,$4,$5,$6,$7,'active',$8,$9,$9)`,
    [id, env.sha256, seq, row.scope_type, row.scope_id, row.priority, JSON.stringify(env), by, now]);
  return (await q('SELECT * FROM bundles WHERE bundle_id = $1', [id]))[0]!;
}

/**
 * One pass of the rollout worker for one tenant (inside a tenant transaction): auto-rollback on a block-rate spike,
 * otherwise advance a stage once it has soaked and every online device of the cohort has applied it.
 */
export async function tickTenant(q: Q, tenancy: Tenancy, tenantId: string, now: number, onChange: () => void, ch?: ClickHouseEvents | null) {
  const store = pgConfigStore(q, tenantId);
  for (const row of await q(`SELECT * FROM bundles WHERE status = 'rolling_out' ORDER BY sequence`)) {
    const ro = row.rollout as RolloutDoc;
    const devs = await scopeDevices(q, row.scope_type, row.scope_id);
    const cohort = devs.filter((d) => { const c = cohortFor(d, row.sha256, ro.stages); return c >= 0 && c <= ro.current; });
    const st = new Map((await q('SELECT device_id, applied_at, error FROM device_bundle_state WHERE bundle_sha256 = $1', [row.sha256])).map((s) => [s.device_id, s]));
    const br = await blockRate(q, cohort.map((d) => d.device_id), ro.stage_started_at, ch);
    ro.last_block_rate = br.rate;
    // automatic rollback: block rate above a multiple of the pre-rollout baseline (floor 1% so a quiet baseline still protects)
    if (br.n >= MIN_SAMPLE && br.rate != null && ro.baseline_block_rate != null && br.rate > Math.max(ro.baseline_block_rate, 0.01) * ro.auto_rollback_multiplier) {
      const out = await rollbackTo(q, tenancy, tenantId, row, 'system:rollout', now);
      await store.appendAudit({ actor: { type: 'system', id: 'rollout', role: null, via: 'fleet' }, action: 'bundle.auto_rolled_back', category: 'policy', target: row.bundle_id, subject: `${row.scope_type}:${row.scope_id}`, tenant_id: tenantId,
        reason: `block rate ${(br.rate * 100).toFixed(1)}% is above ${ro.auto_rollback_multiplier}x the baseline ${(ro.baseline_block_rate * 100).toFixed(1)}%`, after: { restored_as: out.bundle_id, sequence: out.sequence } });
      onChange();
      continue;
    }
    const soaked = now - ro.stage_started_at >= (ro.stages[ro.current]!.min_soak_s ?? 600) * 1000;
    const pendingOnline = cohort.filter((d) => d.last_seen != null && now - d.last_seen < STALE_MS && !(st.get(d.device_id)?.applied_at != null && !st.get(d.device_id)?.error)).length;
    const errors = cohort.filter((d) => st.get(d.device_id)?.error).length;
    if (soaked && pendingOnline === 0 && errors === 0) {
      if (ro.current === ro.stages.length - 1) {
        await q(`UPDATE bundles SET status = 'superseded', updated_at = $3 WHERE scope_type = $1 AND scope_id = $2 AND status = 'active'`, [row.scope_type, row.scope_id, now]);
        await q(`UPDATE bundles SET status = 'active', rollout = $2, updated_at = $3 WHERE bundle_id = $1`, [row.bundle_id, JSON.stringify(ro), now]);
        await store.appendAudit({ actor: { type: 'system', id: 'rollout', role: null, via: 'fleet' }, action: 'bundle.rollout_completed', category: 'policy', target: row.bundle_id, subject: `${row.scope_type}:${row.scope_id}`, tenant_id: tenantId });
      } else {
        ro.current++; ro.stage_started_at = now;
        await q('UPDATE bundles SET rollout = $2, updated_at = $3 WHERE bundle_id = $1', [row.bundle_id, JSON.stringify(ro), now]);
        await store.appendAudit({ actor: { type: 'system', id: 'rollout', role: null, via: 'fleet' }, action: 'bundle.rollout_advanced', category: 'policy', target: row.bundle_id, subject: `${row.scope_type}:${row.scope_id}`, tenant_id: tenantId, after: { stage: ro.current, percent: ro.stages[ro.current]!.percent } });
      }
      onChange();
    } else {
      await q('UPDATE bundles SET rollout = $2 WHERE bundle_id = $1', [row.bundle_id, JSON.stringify(ro)]);
    }
  }
}

/** `chFor`: the tenant's ClickHouse event store when events live there (block rates are read from it), else null. */
export async function tickAll(db: Db, tenancy: Tenancy, now: number, onChange: (tenantId: string) => void, chFor?: (tenantId: string) => ClickHouseEvents | null) {
  const tenants = (await db.tx('', (q) => q<{ ct_active_tenants: string }>('SELECT ct_active_tenants()'))).map((r) => r.ct_active_tenants);
  for (const t of tenants) await db.tx(t, (q) => tickTenant(q, tenancy, t, now, () => onChange(t), chFor?.(t)));
}
