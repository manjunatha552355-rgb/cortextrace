// Fleet policy management and signed bundles (items 2 server side, 18).
// A bundle is the tenant's current policies + managed settings, compiled for one scope, content-addressed and signed
// with the tenant's Ed25519 key. Rollout is staged by a deterministic per-device bucket; a worker (rollout.ts) advances
// stages and rolls back automatically when the block rate rises above a multiple of the baseline.
import { createHash } from 'node:crypto';
import { stringify as yamlStringify } from 'yaml';
import { checkChange, ChangeRefused } from '../../src/core/config.ts';
import { actionFromEvent, actionRequestSchema } from '../../src/gate/action.ts';
import { evaluate, parsePolicies, restrictiveness, shadowed, yamlSha256 } from '../../src/gate/policy.ts';
import { policyBundleSchema } from '../../src/contracts/policy.ts';
import { envelopeSha256, signEnvelopeWith } from '../../src/fleet/envelope.ts';
import { ApiError, notFound, changeCtx, reply, type Ctx, type FleetApp, type Handler } from '../app.ts';
import { randomId } from '../crypto.ts';
import type { Tenancy } from '../tenancy.ts';
import { touchDevice } from './devices.ts';
import { cohortFor, scopeDevices, startRollout, bundleView, rollbackTo, type RolloutDoc } from '../rollout.ts';
import type { GatePolicy } from '../../src/gate/policy.ts';
import type { Q } from '../db.ts';
import { sensorBundleParts } from './sensor.ts';
import type { ClickHouseEvents } from '../storage/clickhouse-event-store.ts';

const refuse = (e: unknown): never => {
  if (e instanceof ChangeRefused) throw new ApiError(e.code === 'admin_required' ? 403 : 422, e.code === 'admin_required' ? 'forbidden' : 'validation_failed', `${e.code === 'admin_required' ? 'this weakening change needs the admin role' : 'a reason is required for this weakening change'}: ${e.weakenings.join('; ')}`);
  throw e;
};

async function currentPolicies(q: Q): Promise<{ policy: GatePolicy; yaml: string; version: number; updated_at: number; updated_by: string }[]> {
  const rows = await q(`SELECT h.policy_id, h.current_version, h.updated_at, h.updated_by, v.yaml FROM policies h JOIN policy_versions v ON v.policy_id = h.policy_id AND v.version = h.current_version WHERE NOT h.deleted ORDER BY h.policy_id`);
  return rows.map((r) => ({ policy: parsePolicies(r.yaml).policies[0]!, yaml: r.yaml, version: r.current_version, updated_at: Number(r.updated_at), updated_by: r.updated_by }));
}

/** Saves linted documents as new versions: weakening needs the admin role and a reason; separation of duties for disabling enforce. */
async function save(ctx: Ctx, yaml: string, comment: string, reason: string | null | undefined) {
  const lint = parsePolicies(yaml);
  if (lint.errors.length) throw new ApiError(422, 'validation_failed', lint.errors.slice(0, 5).join('; '));
  if (!lint.policies.length) throw new ApiError(422, 'validation_failed', 'no policy found in the YAML');
  const cur = await currentPolicies(ctx.q);
  const byId = new Map(cur.map((c) => [c.policy.metadata.id, c.policy]));
  const weak: string[] = [];
  for (const p of lint.policies) {
    const prev = byId.get(p.metadata.id);
    if (prev?.spec.mode === 'enforce' && p.spec.mode !== 'enforce') weak.push(`take policy ${p.metadata.id} out of enforce mode`);
    if (prev?.spec.mode === 'enforce' && restrictiveness(p.spec.decision) < restrictiveness(prev.spec.decision)) weak.push(`relax policy ${p.metadata.id} from ${prev.spec.decision} to ${p.spec.decision}`);
  }
  try { checkChange(changeCtx(ctx.principal, reason ?? comment), weak); } catch (e) { refuse(e); }
  const ids = new Set(lint.policies.map((p) => p.metadata.id));
  const warnings = [...lint.warnings, ...shadowed([...cur.map((c) => c.policy).filter((p) => !ids.has(p.metadata.id)), ...lint.policies])
    .filter((w) => lint.policies.some((p) => w.startsWith(`${p.metadata.id} `) || w.includes(` ${p.metadata.id} `)))];
  // each document is stored as its own YAML text so its sha256 is stable
  const saved = await ctx.store.savePolicyVersions(lint.policies.map((policy) => ({ policy, yaml: yamlStringify(policy) })), comment, ctx.principal.id);
  for (const s of saved) {
    const p = lint.policies.find((x) => x.metadata.id === s.policy_id)!;
    const prev = byId.get(s.policy_id);
    await ctx.audit({ action: prev ? 'policy.changed' : 'policy.created', category: weak.length ? 'protection' : 'policy', target: s.policy_id, subject: s.policy_id, reason: reason ?? comment,
      before: prev ? { mode: prev.spec.mode, decision: prev.spec.decision } : null, after: { version: s.version, mode: p.spec.mode, decision: p.spec.decision, weakens: weak } });
  }
  return { saved, warnings };
}

const scopeOf = (p: GatePolicy) => Object.fromEntries(Object.entries(p.spec.scope).filter(([, v]) => Array.isArray(v) && v.length)) as Record<string, string[]>;

async function bundleStatusDoc(q: Q, row: Record<string, any>) {
  const devices = await scopeDevices(q, row.scope_type, row.scope_id);
  const ro = row.rollout as RolloutDoc | null;
  const states = await q('SELECT device_id, applied_at, error FROM device_bundle_state WHERE bundle_sha256 = $1', [row.sha256]);
  const st = new Map(states.map((s) => [s.device_id, s]));
  const defs = ro?.stages ?? [{ percent: 100 }];
  const stages = defs.map((s, i) => {
    const cohort = devices.filter((dv) => cohortFor(dv, row.sha256, defs) === i);
    const applied = cohort.filter((dv) => st.get(dv.device_id)?.applied_at != null && !st.get(dv.device_id)?.error).length;
    const errors = cohort.filter((dv) => st.get(dv.device_id)?.error).length;
    const state = row.status === 'rolled_back' ? 'rolled_back' : !ro ? (row.status === 'active' ? 'done' : 'pending') : i < ro.current ? 'done' : i === ro.current && row.status === 'rolling_out' ? 'active' : row.status === 'active' ? 'done' : 'pending';
    return { percent: s.percent, state: state as 'pending' | 'active' | 'done' | 'rolled_back', applied, pending: cohort.length - applied - errors, errors };
  });
  return { ...bundleView(row), stages, block_rate: ro?.last_block_rate ?? null, baseline_block_rate: ro?.baseline_block_rate ?? null };
}

/** The signed bundles that apply to one device now: per scope the newest one it is in the cohort for. null: no such device. */
export async function deviceBundleSet(q: Q, deviceId: string): Promise<unknown[] | null> {
  const dv = (await q<{ device_id: string; tags: string[]; groups: string[] }>('SELECT device_id, tags, groups, status FROM devices WHERE device_id = $1', [deviceId]))[0];
  if (!dv) return null;
  const rows = await q(`SELECT * FROM bundles WHERE status IN ('rolling_out','active') ORDER BY sequence DESC`);
  const out: unknown[] = [];
  const seen = new Set<string>();
  for (const r of rows) {
    const sk = `${r.scope_type}:${r.scope_id}`;
    const applies = r.scope_type === 'tenant' || (r.scope_type === 'group' && dv.groups.includes(r.scope_id)) || (r.scope_type === 'device_tag' && dv.tags.includes(r.scope_id)) || (r.scope_type === 'device' && r.scope_id === dv.device_id);
    if (!applies || seen.has(sk)) continue;
    // in rollout only the cohort gets the new bundle; everyone else keeps the active one (next row of this scope)
    if (r.status === 'rolling_out') {
      const ro = r.rollout as RolloutDoc;
      const c = cohortFor(dv, r.sha256, ro.stages);
      if (c < 0 || c > ro.current) continue;
    }
    seen.add(sk);
    out.push(r.envelope);
  }
  return out;
}
/** WSC-18: a stable token for "this exact set of bundles" (hashes only, order independent). */
export const bundleSetVersion = (envs: unknown[]) => createHash('sha256').update(envs.map((e) => (e as { sha256: string }).sha256).sort().join(',')).digest('hex');

/**
 * WSC-18: bundle long-poll. Called before the request's transaction opens, so a waiting device never holds a database
 * connection: each check is its own short transaction. Returns when the device's bundle set differs from `have`, when
 * `wait` seconds are over, or at once when `have` is absent. A local bundle change wakes waiters immediately; a change made
 * on another node is seen at the next 5-second check (the 60-second distribution target holds).
 * ponytail: unbounded waiters per node (a socket each); add a cap and 503 + Retry-After when one node holds more than ~50k.
 */
export function registerBundleLongPoll(app: FleetApp, pollMs = 5000) {
  const waiters = new Map<string, Set<() => void>>();
  app.services.notifyBundles = (tenant: string) => {
    // wake after the writer's transaction has committed
    setTimeout(() => { for (const w of [...(waiters.get(tenant) ?? [])]) w(); }, 100).unref();
  };
  app.preflight.getDeviceBundles = async ({ principal, query }) => {
    if (principal.kind !== 'device' || !query.wait || !query.have) return;
    const end = Date.now() + query.wait * 1000;
    for (;;) {
      const envs = await app.db.tx(principal.tenant_id, (q) => deviceBundleSet(q, principal.device_id));
      if (!envs || bundleSetVersion(envs) !== query.have) return;
      const left = end - Date.now();
      if (left <= 0) return;
      await new Promise<void>((resolve) => {
        const set = waiters.get(principal.tenant_id) ?? waiters.set(principal.tenant_id, new Set()).get(principal.tenant_id)!;
        const done = () => { clearTimeout(t); set.delete(done); resolve(); };
        const t = setTimeout(done, Math.min(left, pollMs));
        set.add(done);
      });
    }
  };
}

export function policyHandlers(d: { tenancy: Tenancy }): Record<string, Handler> {
  return {
    async listPolicies(ctx) {
      const limit = ctx.query.limit ?? 100;
      const rows = (await currentPolicies(ctx.q)).filter((r) => r.policy.metadata.id > (ctx.query.cursor ?? ''));
      const since = ctx.app.now() - 86_400_000;
      const ch = ctx.app.services.clickhouse?.(ctx.principal.tenant_id) as ClickHouseEvents | null | undefined;
      const hits = ch ? await ch.policyHits(since) : new Map((await ctx.q<{ id: string; n: number }>(`SELECT p AS id, count(*)::int AS n FROM events, jsonb_array_elements_text(doc->'payload'->'policy_ids') AS p WHERE event_type = 'gate_decision' AND ts >= $1 GROUP BY p`, [since])).map((h) => [h.id, h.n]));
      const items = rows.slice(0, limit).map((r) => ({
        policy_id: r.policy.metadata.id, name: r.policy.metadata.name, version: r.version, mode: r.policy.spec.mode, decision: r.policy.spec.decision,
        scope: scopeOf(r.policy), updated_at: r.updated_at, updated_by: r.updated_by, hits_24h: hits.get(r.policy.metadata.id) ?? 0,
      }));
      return { items, next_cursor: rows.length > limit ? items.at(-1)!.policy_id : null };
    },
    async createPolicies(ctx) { return reply(201, await save(ctx, ctx.body.yaml, ctx.body.comment, null)); },
    async updatePolicy(ctx) {
      if (!(await ctx.store.getPolicyVersion(ctx.params.id!))) throw notFound('policy not found');
      const lint = parsePolicies(ctx.body.yaml);
      if (lint.errors.length) throw new ApiError(422, 'validation_failed', lint.errors.slice(0, 5).join('; '));
      if (lint.policies.length !== 1 || lint.policies[0]!.metadata.id !== ctx.params.id) throw new ApiError(422, 'validation_failed', 'the YAML must contain exactly the policy in the path');
      return save(ctx, ctx.body.yaml, ctx.body.comment, ctx.body.reason);
    },
    async listPolicyVersions(ctx) {
      if (!(await ctx.store.getPolicyVersion(ctx.params.id!))) throw notFound('policy not found');
      const all = await ctx.store.listPolicyVersions(ctx.params.id!);
      const before = ctx.query.cursor ? Number(ctx.query.cursor) : Infinity;
      const limit = ctx.query.limit ?? 100;
      const rows = all.filter((v) => v.version < before);
      return { items: rows.slice(0, limit).map((v) => ({ policy_id: v.policy_id, version: v.version, yaml: v.yaml, sha256: v.sha256, signature: null, change_comment: v.change_comment, author: v.author, created_at: v.created_at })), next_cursor: rows.length > limit ? String(rows[limit - 1]!.version) : null };
    },
    async testPolicy(ctx) {
      const v = await ctx.store.getPolicyVersion(ctx.params.id!);
      if (!v) throw notFound('policy not found');
      const policy = parsePolicies(v.yaml).policies[0]!;
      const b = ctx.body as { event_id?: string; event?: any };
      let event = b.event;
      if (b.event_id) {
        const ch = ctx.app.services.clickhouse?.(ctx.principal.tenant_id) as ClickHouseEvents | null | undefined;
        event = ch ? await ch.getEvent(b.event_id) : (await ctx.q('SELECT doc FROM events WHERE event_id = $1', [b.event_id]))[0]?.doc;
        if (!event) throw notFound('event not found');
      }
      const req = actionFromEvent(event);
      if (!req) throw new ApiError(422, 'validation_failed', 'that event is not an action the gate decides');
      const r = evaluate([{ ...policy, spec: { ...policy.spec, mode: 'enforce' } }], actionRequestSchema.parse(req));
      return { decision: r.winner?.decision ?? 'allow', matched: r.matched.map((p) => p.metadata.id), winner: r.winner?.policy.metadata.id ?? null, explanation: r.winner ? `${policy.metadata.id} matched and decides ${r.winner.decision}` : `${policy.metadata.id} does not match this action` };
    },
    async promotePolicy(ctx) {
      const v = await ctx.store.getPolicyVersion(ctx.params.id!);
      if (!v) throw notFound('policy not found');
      const p = parsePolicies(v.yaml).policies[0]!;
      if (p.spec.mode === 'enforce') return { saved: [], warnings: ['already enforced'] };
      return save(ctx, yamlStringify({ ...p, spec: { ...p.spec, mode: 'enforce' } }), `promoted from ${p.spec.mode} to enforce: ${ctx.body.comment}`, null);
    },
    async rollbackPolicy(ctx) {
      const v = await ctx.store.getPolicyVersion(ctx.params.id!, ctx.body.version);
      if (!v || !(await ctx.store.getPolicyVersion(ctx.params.id!))) throw notFound('policy version not found');
      return save(ctx, v.yaml, `rollback to v${ctx.body.version}: ${ctx.body.comment}`, ctx.body.reason);
    },

    // ---------- bundles ----------
    async buildBundle(ctx) {
      const b = ctx.body;
      const now = ctx.app.now();
      const key = await d.tenancy.signingKey(ctx.q, ctx.principal.tenant_id);
      const pols = await currentPolicies(ctx.q);
      const seq = Number((await ctx.q<{ n: number }>('SELECT COALESCE(MAX(sequence), 0) + 1 AS n FROM bundles WHERE scope_type = $1 AND scope_id = $2', [b.scope.type, b.scope.id]))[0]!.n);
      const cfg = await ctx.store.getSettings();
      const sensorParts = await sensorBundleParts(ctx.q, b.scope, now);
      const bundleBody = {
        apiVersion: 'cortextrace.io/v2' as const, kind: 'PolicyBundle' as const, bundle_id: 'pending', tenant_id: ctx.principal.tenant_id, sequence: seq, scope: b.scope, priority: b.priority,
        created_at: now, created_by: ctx.principal.id, expires_at: null, min_engine_version: '2.0.0',
        policies: pols.map((p) => ({ policy_id: p.policy.metadata.id, version: p.version, sha256: yamlSha256(p.yaml), yaml: p.yaml })),
        // the whole of gate, approvals and kill: a per-agent override or an open fail mode would undo a locked gate.mode (item 1)
        settings: { values: { features: { gate: cfg.features.gate }, gate: cfg.gate, approvals: cfg.approvals, kill: cfg.kill, policy: { require_signature: true }, ...sensorParts.settings }, locked: ['features.gate', 'gate', 'approvals', 'kill', 'policy.require_signature', ...sensorParts.locked] },
        notice: null, privileged_mode: sensorParts.privileged_mode, sections: sensorParts.sections,
      };
      // the bundle id is derived from the signed content so it is stable and content-addressed; sequence is part of the content
      const bundle = policyBundleSchema.parse({ ...bundleBody, bundle_id: `b_${envelopeSha256(bundleBody).slice(0, 20)}` });
      const env = await signEnvelopeWith('policy_bundle', bundle, key);
      await ctx.q(`INSERT INTO bundles (bundle_id, sha256, sequence, scope_type, scope_id, priority, envelope, status, created_by, created_at, updated_at) VALUES ($1,$2,$3,$4,$5,$6,$7,'built',$8,$9,$9)`,
        [bundle.bundle_id, env.sha256, seq, b.scope.type, b.scope.id, b.priority, JSON.stringify(env), ctx.principal.id, now]);
      await ctx.audit({ action: 'bundle.built', category: 'policy', target: bundle.bundle_id, subject: `${b.scope.type}:${b.scope.id}`, reason: b.comment, after: { sha256: env.sha256, sequence: seq, policies: pols.length } });
      return bundleView({ bundle_id: bundle.bundle_id, sha256: env.sha256, sequence: seq, scope_type: b.scope.type, scope_id: b.scope.id, status: 'built', created_by: ctx.principal.id, created_at: now });
    },
    async rolloutBundle(ctx) {
      const row = (await ctx.q('SELECT * FROM bundles WHERE bundle_id = $1', [ctx.params.id]))[0];
      if (!row) throw notFound('bundle not found');
      if (row.status !== 'built') throw new ApiError(409, 'conflict', `a ${row.status} bundle cannot start a rollout`);
      const newer = await ctx.q('SELECT 1 FROM bundles WHERE scope_type = $1 AND scope_id = $2 AND sequence > $3', [row.scope_type, row.scope_id, row.sequence]);
      if (newer.length) throw new ApiError(409, 'conflict', 'a newer bundle exists for this scope');
      const cfg = await ctx.store.getSettings();
      const stages = ctx.body.stages;
      if (stages.at(-1)!.percent !== 100 || stages.some((s: { percent: number }, i: number) => i && s.percent < stages[i - 1].percent)) throw new ApiError(422, 'validation_failed', 'stages must not decrease and must end at 100 percent');
      if ((await ctx.q(`SELECT 1 FROM bundles WHERE scope_type = $1 AND scope_id = $2 AND status = 'rolling_out'`, [row.scope_type, row.scope_id])).length) throw new ApiError(409, 'conflict', 'another rollout is in progress for this scope');
      await startRollout(ctx.q, ctx.app.now(), row, stages, ctx.body.auto_rollback_multiplier ?? cfg.fleet.rollout.auto_rollback_multiplier, ctx.app.services.clickhouse?.(ctx.principal.tenant_id) ?? null);
      await ctx.audit({ action: 'bundle.rollout_started', category: 'policy', target: row.bundle_id, subject: `${row.scope_type}:${row.scope_id}`, after: { stages, auto_rollback_multiplier: ctx.body.auto_rollback_multiplier } });
      ctx.app.services.notifyBundles?.(ctx.principal.tenant_id);
      return bundleStatusDoc(ctx.q, (await ctx.q('SELECT * FROM bundles WHERE bundle_id = $1', [row.bundle_id]))[0]!);
    },
    async rollbackBundle(ctx) {
      const row = (await ctx.q('SELECT * FROM bundles WHERE bundle_id = $1', [ctx.params.id]))[0];
      if (!row) throw notFound('bundle not found');
      const out = await rollbackTo(ctx.q, d.tenancy, ctx.principal.tenant_id, row, ctx.principal.id, ctx.app.now());
      await ctx.audit({ action: 'bundle.rolled_back', category: 'policy', target: row.bundle_id, subject: `${row.scope_type}:${row.scope_id}`, reason: ctx.body.reason, after: { restored_as: out.bundle_id, sequence: out.sequence } });
      ctx.app.services.notifyBundles?.(ctx.principal.tenant_id);
      return bundleStatusDoc(ctx.q, out);
    },
    async getBundleStatus(ctx) {
      const row = (await ctx.q('SELECT * FROM bundles WHERE bundle_id = $1', [ctx.params.id]))[0];
      if (!row) throw notFound('bundle not found');
      return bundleStatusDoc(ctx.q, row);
    },

    // ---------- device channel ----------
    async getDeviceBundles(ctx) {
      const p = ctx.principal as Extract<Ctx['principal'], { kind: 'device' }>;
      await touchDevice(ctx.q, p.device_id, ctx.app.now());
      const out = await deviceBundleSet(ctx.q, p.device_id);
      if (!out) throw notFound('device not found');
      return { bundles: out, version: bundleSetVersion(out) };
    },
    async reportBundleState(ctx) {
      const p = ctx.principal as Extract<Ctx['principal'], { kind: 'device' }>;
      const now = ctx.app.now();
      for (const s of ctx.body.states) {
        await ctx.q(`INSERT INTO device_bundle_state (device_id, bundle_sha256, sequence, applied_at, error, reported_at) VALUES ($1,$2,$3,$4,$5,$6)
          ON CONFLICT (tenant_id, device_id, bundle_sha256) DO UPDATE SET applied_at = EXCLUDED.applied_at, error = EXCLUDED.error, reported_at = EXCLUDED.reported_at`, [p.device_id, s.bundle_sha256, s.sequence, s.applied_at, s.error, now]);
        if (s.applied_at != null && !s.error) {
          // a device never regresses to a lower sequence on the inventory
          await ctx.q('UPDATE devices SET bundle_sha256 = $2, updated_at = $3 WHERE device_id = $1', [p.device_id, s.bundle_sha256, now]);
        } else if (s.error) {
          await ctx.audit({ action: 'bundle.apply_failed', category: 'policy', target: s.bundle_sha256, subject: p.device_id, after: { error: s.error, sequence: s.sequence } });
        }
      }
      return null;
    },
  };
}
