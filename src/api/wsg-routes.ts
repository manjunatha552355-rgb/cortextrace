/**
 * WS-G routes (items 30, 37, 38, 39, 41, 43, 44, 46).
 *  - read router: GET views only (baselines, usage, budgets, canaries, snapshots, replay, sandbox, bundles)
 *  - ingest router: the browser extension's report (native messaging host), which only returns allow or block
 *  - control router (headless socket only): everything that changes state or touches files. Never over TCP.
 * Spec deviation (decision WSG-9): `POST /api/v2/sessions/{id}/rollback` lives at `/api/v2/control/sessions/{id}/rollback`,
 * because rollback is a control action and the owner's rule is that control never goes over local HTTP.
 */
import { z } from 'zod';
import { readFileSync, existsSync } from 'node:fs';
import { join } from 'node:path';
import { userInfo } from 'node:os';
import type { Route } from './server.ts';
import { HttpError } from '../core/engine.ts';
import { CANARY_KINDS } from '../detection/canary.ts';

const reason = z.string().min(1).max(2000);
const actor = (r: string | null) => {
  let user = 'local-user';
  try { user = userInfo().username; } catch { /* keep default */ }
  return { actor: { type: 'user' as const, id: user, role: 'admin', via: 'cli' }, reason: r };
};
const int = (q: URLSearchParams, k: string) => { const v = q.get(k); if (!v) return undefined; const n = Number(v); if (!Number.isSafeInteger(n) || n < 0) throw new HttpError(400, `${k} must be a non-negative integer`); return n; };
const parse = <T extends z.ZodType>(s: T, v: unknown): z.infer<T> => { const r = s.safeParse(v ?? {}); if (!r.success) throw new HttpError(422, r.error.issues.slice(0, 3).map((i) => `${i.path.join('.')}: ${i.message}`).join('; ')); return r.data; };
const sid = (p: string) => decodeURIComponent(p);

const budgetBody = z.strictObject({
  budget_id: z.string().max(64).optional(), scope_type: z.enum(['user', 'agent', 'team', 'project']), scope_id: z.string().min(1).max(500),
  period: z.enum(['daily', 'monthly']), limit_usd: z.number().positive().max(1e9), hard_stop: z.boolean().default(false), reason: reason.optional(),
});

export const WSG_ROUTES: Route[] = [
  // ---- read ----
  { method: 'GET', pattern: /^\/api\/v2\/baselines$/, router: 'read', handler: ({ engine, query }) => {
    const scope = query.get('scope');
    if (!scope) return { scopes: engine.adv.model.listScopes(query.get('prefix') ?? '') };
    const s = engine.adv.model.summary(scope);
    if (!s) throw new HttpError(404, 'no baseline for this scope yet', 'no_baseline');
    return s;
  } },
  { method: 'GET', pattern: /^\/api\/v2\/usage$/, router: 'read', handler: ({ engine, query }) => {
    const g = query.get('group_by') ?? 'agent';
    if (!['user', 'agent', 'model', 'session', 'day'].includes(g)) throw new HttpError(400, 'group_by must be user, agent, model, session or day');
    const to = int(query, 'to') ?? Date.now(), from = int(query, 'from') ?? to - 30 * 86400_000;
    return { group_by: g, from, to, items: engine.adv.usage.summary({ group_by: g as any, from, to }), daily: engine.adv.usage.daily(from, to) };
  } },
  { method: 'GET', pattern: /^\/api\/v2\/budgets$/, router: 'read', handler: ({ engine }) => engine.adv.usage.budgets().map((b) => ({ ...b, spent_usd: engine.adv.usage.spent(b) })) },
  { method: 'GET', pattern: /^\/api\/v2\/canaries$/, router: 'read', handler: ({ engine }) => engine.adv.canaryList() },
  { method: 'GET', pattern: /^\/api\/v2\/sessions\/([^/]{1,200})\/snapshots$/, router: 'read', handler: ({ engine, params }) => engine.adv.snapshots(sid(params[0]!)) },
  { method: 'GET', pattern: /^\/api\/v2\/sessions\/([^/]{1,200})\/replay$/, router: 'read', handler: ({ engine, params, query }) => engine.adv.replay(sid(params[0]!), { after_ts: int(query, 'after_ts'), limit: int(query, 'limit') }) },
  { method: 'GET', pattern: /^\/api\/v2\/sandbox\/status$/, router: 'read', handler: ({ engine }) => engine.adv.sandboxStatus() },
  { method: 'GET', pattern: /^\/api\/v2\/offline\/bundles$/, router: 'read', handler: ({ engine }) => ({ air_gapped: engine.cfg().mode.air_gapped, bundles: engine.adv.bundles() }) },

  // ---- ingest: the browser extension's native messaging host reports an action and learns whether it may proceed ----
  { method: 'POST', pattern: /^\/api\/v2\/browser\/actions$/, router: 'ingest', maxBody: 16 * 1024, handler: ({ engine, body }) => engine.adv.browserReport(parse(z.strictObject({
    url_host: z.string().min(1).max(255), action: z.enum(['navigate', 'submit_form', 'download', 'upload', 'oauth_consent', 'click', 'type']),
    field_types: z.array(z.string().max(32)).max(64).default([]), browser: z.enum(['chrome', 'edge', 'firefox']).default('chrome'), automated: z.boolean().default(true),
  }), body)) },

  // ---- control (headless socket only) ----
  { method: 'POST', pattern: /^\/api\/v2\/control\/sessions\/([^/]{1,200})\/rollback$/, router: 'control', maxBody: 256 * 1024, handler: async ({ engine, params, body }) => {
    const b = parse(z.strictObject({ scope: z.enum(['session', 'point', 'files']).default('session'), point: z.number().int().optional(), files: z.array(z.string().max(4096)).max(10_000).optional(), dry_run: z.boolean().default(false), reason: reason }), body);
    const id = sid(params[0]!);
    if (b.dry_run) return engine.adv.rollbackPlan(id, b.scope, { point: b.point, files: b.files });
    return engine.adv.rollback(id, b.scope, { point: b.point, files: b.files }, actor(b.reason));
  } },
  { method: 'POST', pattern: /^\/api\/v2\/control\/sessions\/([^/]{1,200})\/resume$/, router: 'control', maxBody: 16 * 1024, handler: ({ engine, params, body }) => ({ resumed: engine.adv.resumeSession(sid(params[0]!), actor(parse(z.strictObject({ reason }), body).reason)) }) },
  { method: 'POST', pattern: /^\/api\/v2\/control\/canaries\/deploy$/, router: 'control', maxBody: 16 * 1024, handler: ({ engine, body }) => {
    const b = parse(z.strictObject({ kinds: z.array(z.enum(CANARY_KINDS)).max(8).optional(), reason }), body);
    return engine.adv.deployCanaries(actor(b.reason), b.kinds);
  } },
  { method: 'POST', pattern: /^\/api\/v2\/control\/canaries\/retire$/, router: 'control', maxBody: 16 * 1024, handler: ({ engine, body }) => ({ retired: engine.adv.retireCanaries(actor(parse(z.strictObject({ reason }), body).reason)) }) },
  { method: 'POST', pattern: /^\/api\/v2\/control\/canaries\/callback$/, router: 'control', maxBody: 64 * 1024, handler: ({ engine, body }) => {
    // from a canary service relay; HMAC-SHA256 over `${ts}.${body}` with the secret in canary-callback.secret
    const b = parse(z.strictObject({ ts: z.string().max(20), body: z.string().max(32 * 1024), signature: z.string().max(200) }), body);
    const f = join(engine.dataDir, 'canary-callback.secret');
    if (!existsSync(f)) throw new HttpError(409, 'no callback secret is provisioned (canary-callback.secret)', 'no_secret');
    return engine.adv.canaryCallback(Buffer.from(readFileSync(f, 'utf8').trim()), b.ts, b.body, b.signature);
  } },
  { method: 'POST', pattern: /^\/api\/v2\/control\/budgets$/, router: 'control', maxBody: 16 * 1024, handler: ({ engine, body }) => { const { reason: r, ...b } = parse(budgetBody, body); return engine.adv.saveBudget(b, actor(r ?? null)); } },
  { method: 'POST', pattern: /^\/api\/v2\/control\/budgets\/([^/]{1,64})\/remove$/, router: 'control', maxBody: 16 * 1024, handler: ({ engine, params, body }) => ({ removed: engine.adv.removeBudget(params[0]!, actor(parse(z.strictObject({ reason }), body).reason)) }) },
  { method: 'POST', pattern: /^\/api\/v2\/control\/detections\/feedback$/, router: 'control', maxBody: 16 * 1024, handler: ({ engine, body }) => {
    const b = parse(z.strictObject({ scope: z.string().min(1).max(500), feature: z.string().min(1).max(64), value: z.string().min(1).max(500), reason }), body);
    return { marked: engine.adv.markExpected(b.scope, b.feature, b.value, actor(b.reason)) };
  } },
  { method: 'POST', pattern: /^\/api\/v2\/control\/offline\/import$/, router: 'control', maxBody: 17 * 1024 * 1024, handler: ({ engine, body }) => {
    const b = parse(z.strictObject({ bundle: z.string().min(2).max(16 * 1024 * 1024 + 1024), reason }), body);
    return engine.adv.importBundle(b.bundle, actor(b.reason));
  } },
  { method: 'POST', pattern: /^\/api\/v2\/control\/sandbox\/merge$/, router: 'control', maxBody: 256 * 1024, handler: ({ engine, body }) => {
    const b = parse(z.strictObject({ run_id: z.string().max(64), accept: z.array(z.string().max(4096)).max(100_000), reason }), body);
    return engine.adv.sandboxMerge(b.run_id, b.accept, actor(b.reason));
  } },
  { method: 'POST', pattern: /^\/api\/v2\/control\/sandbox\/record$/, router: 'control', maxBody: 16 * 1024, handler: ({ engine, body }) => {
    // `cortextrace sandbox run` runs in the user's terminal; it reports the run and the merge here so they are audited
    const b = parse(z.strictObject({ profile: z.enum(['relaxed', 'standard', 'strict']), project: z.string().max(1024), mechanism: z.string().max(32), exit_code: z.number().int(), changed: z.number().int().min(0), applied: z.number().int().min(0) }), body);
    engine.appendAudit({ actor: actor(null).actor, action: 'sandbox.cli_run', category: 'protection', target: b.project, reason: null, after: b });
    return { recorded: true };
  } },
  { method: 'GET', pattern: /^\/api\/v2\/control\/sandbox\/changes\/([^/]{1,64})$/, router: 'control', handler: ({ engine, params }) => engine.adv.sandboxChanges(params[0]!) },
];

