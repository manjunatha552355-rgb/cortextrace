import { createHash } from 'node:crypto';
import { z } from 'zod';
import { parseAllDocuments } from 'yaml';
import { ACTION_KINDS, type ActionRequest } from './action.ts';
import { globMatch } from '../detection/policy.ts';

/** Gate decisions, ordered from least to most restrictive. */
export const GATE_DECISIONS = ['allow', 'ask', 'deny'] as const;
export type Decision = (typeof GATE_DECISIONS)[number];
export const restrictiveness = (d: Decision) => GATE_DECISIONS.indexOf(d);
export const mostRestrictive = (a: Decision, b: Decision): Decision => (restrictiveness(a) >= restrictiveness(b) ? a : b);

export const OPS = ['eq', 'neq', 'in', 'not_in', 'glob', 'regex', 'gt', 'lt', 'contains', 'exists'] as const;
type Leaf = { field: string; op: (typeof OPS)[number]; value?: unknown };
export type Cond = Leaf | { any: Cond[] } | { all: Cond[] };

const leaf = z.object({ field: z.string().min(1).max(200).regex(/^[a-z_][a-z0-9_.]*$/i), op: z.enum(OPS), value: z.unknown().optional() }).strict();
const cond: z.ZodType<Cond> = z.lazy(() => z.union([leaf, z.object({ any: z.array(cond).min(1).max(50) }).strict(), z.object({ all: z.array(cond).min(1).max(50) }).strict()]));
const patterns = z.array(z.string().min(1).max(500)).max(200);

/** Policy file format (docs/V2_SPEC.md, item 2). */
export const gatePolicySchema = z.object({
  apiVersion: z.literal('cortextrace.io/v2'),
  kind: z.literal('Policy'),
  metadata: z.object({
    id: z.string().min(1).max(64).regex(/^[a-z0-9._-]+$/),
    name: z.string().min(1).max(200),
    owner: z.string().max(200).optional(),
    description: z.string().max(2000).optional(),
  }).strict(),
  spec: z.object({
    mode: z.enum(['enforce', 'dry_run', 'disabled']),
    priority: z.number().int().min(0).max(100_000).default(0),
    scope: z.object({ agents: patterns.optional(), users: patterns.optional(), devices: patterns.optional() }).strict().default({}),
    match: z.object({ action: z.array(z.enum(ACTION_KINDS)).min(1).optional(), target: patterns.optional() }).strict().default({}),
    conditions: z.array(cond).max(100).default([]),
    decision: z.enum(GATE_DECISIONS),
    approvers: z.array(z.string().max(200)).max(50).default([]),
    message: z.string().max(1000).optional(),
  }).strict(),
}).strict();
export type GatePolicy = z.infer<typeof gatePolicySchema>;

// ---------- regex safety (D4: RE2-compatible subset, no new dependency) ----------
/**
 * Accepts only patterns that a backtracking engine runs in linear time on our capped inputs: no backreferences, no
 * lookaround, and no quantified group that itself contains a quantifier (the (a+)+ family). Inputs are capped at 4 KB.
 */
export function regexProblem(src: string, flags = ''): string | null {
  if (src.length > 500) return 'regex longer than 500 characters';
  if (/\\[1-9]|\\k</.test(src)) return 'backreferences are not allowed (RE2 subset)';
  if (/\(\?<?[=!]/.test(src)) return 'lookahead and lookbehind are not allowed (RE2 subset)';
  try { new RegExp(src, flags); } catch (e) { return `invalid regex: ${(e as Error).message}`; }
  // Track, per open group, whether it contains a quantifier; a quantifier right after such a group is nested.
  const stack: boolean[] = [];
  let lastGroupHadQuant = false;
  for (let i = 0; i < src.length; i++) {
    const c = src[i]!;
    if (c === '\\') { i++; lastGroupHadQuant = false; continue; }
    if (c === '[') { const end = src.indexOf(']', i + 2); i = end < 0 ? src.length : end; lastGroupHadQuant = false; continue; }
    if (c === '(') { stack.push(false); lastGroupHadQuant = false; continue; }
    if (c === ')') { lastGroupHadQuant = stack.pop() ?? false; if (lastGroupHadQuant && stack.length) stack[stack.length - 1] = true; continue; }
    const quant = c === '*' || c === '+' || c === '?' || (c === '{' && /^\{\d+(,\d*)?\}/.test(src.slice(i)));
    if (quant) {
      if (lastGroupHadQuant && c !== '?') return 'nested quantifiers like (a+)+ are not allowed (catastrophic backtracking)';
      if (stack.length) stack[stack.length - 1] = true;
      if (c === '{') i = src.indexOf('}', i);
    }
    lastGroupHadQuant = false;
  }
  return null;
}

const MAX_INPUT = 4096;
const reCache = new Map<string, RegExp>();
const rx = (src: string) => {
  let r = reCache.get(src);
  if (!r) { r = new RegExp(src, 'i'); reCache.set(src, r); if (reCache.size > 2000) reCache.clear(); }
  return r;
};

// ---------- evaluation ----------
export function fieldOf(r: ActionRequest, path: string): unknown {
  let cur: unknown = r;
  for (const part of path.split('.')) {
    if (cur == null || typeof cur !== 'object' || part === '__proto__' || part === 'constructor' || part === 'prototype') return undefined;
    cur = (cur as Record<string, unknown>)[part];
  }
  return cur;
}

const list = (v: unknown) => (Array.isArray(v) ? v : [v]).map((x) => String(x ?? ''));

export function evalCond(r: ActionRequest, c: Cond): boolean {
  if ('any' in c) return c.any.some((x) => evalCond(r, x));
  if ('all' in c) return c.all.every((x) => evalCond(r, x));
  const v = fieldOf(r, c.field);
  const s = v == null ? null : (typeof v === 'string' ? v : JSON.stringify(v)).slice(0, MAX_INPUT);
  switch (c.op) {
    case 'exists': return v !== undefined && v !== null && v !== '';
    case 'eq': return s !== null && s === String(c.value);
    case 'neq': return s === null || s !== String(c.value);
    case 'in': return s !== null && list(c.value).includes(s);
    case 'not_in': return s === null || !list(c.value).includes(s);
    case 'glob': return s !== null && list(c.value).some((p) => globMatch(s, p));
    case 'regex': return s !== null && list(c.value).some((p) => !regexProblem(p) && rx(p).test(s));
    case 'contains': return s !== null && list(c.value).some((x) => s.toLowerCase().includes(x.toLowerCase()));
    case 'gt': return typeof v === 'number' && v > Number(c.value);
    case 'lt': return typeof v === 'number' && v < Number(c.value);
  }
}

/** Scope entries: `*`, globs on agent type, `user:<id>`, `device:<id>`. Groups and tags resolve with fleet identity (M4). */
/**
 * Resolves `group:<name>` and `account:<company|personal|unknown>` user-scope entries (item 51) from identity data the
 * engine owns. Unset (endpoints without identity data): such entries never match.
 */
export type ScopeResolver = (pattern: string, r: ActionRequest) => boolean;
let scopeResolver: ScopeResolver | null = null;
export function setScopeResolver(fn: ScopeResolver | null) { scopeResolver = fn; }
const scopeHit = (pats: string[] | undefined, value: string | null, prefix: string, r?: ActionRequest) =>
  !pats || pats.length === 0 || pats.some((p) => p === '*' || (prefix === 'user' && r && /^(group|account):/.test(p) ? !!scopeResolver?.(p, r) : value != null && (p.startsWith(`${prefix}:`) ? globMatch(value, p.slice(prefix.length + 1)) : prefix === 'agent' && globMatch(value, p))));

export function policyMatches(p: GatePolicy, r: ActionRequest): boolean {
  const { scope, match, conditions } = p.spec;
  if (!scopeHit(scope.agents, r.agent_type, 'agent')) return false;
  if (!scopeHit(scope.users, r.user_id, 'user', r)) return false;
  if (!scopeHit(scope.devices, r.device_id, 'device')) return false;
  if (match.action && !match.action.includes(r.kind)) return false;
  if (match.target && !match.target.some((t) => t.startsWith('regex:') ? !regexProblem(t.slice(6)) && rx(t.slice(6)).test(r.target.slice(0, MAX_INPUT)) : globMatch(r.target, t))) return false;
  return conditions.every((c) => evalCond(r, c));
}

export interface PolicyVerdict { decision: Decision; policy: GatePolicy }

/**
 * Deterministic: among matching policies (of the given modes), the highest priority wins; equal priority goes to the most
 * restrictive decision (deny over ask over allow).
 */
export function evaluate(policies: GatePolicy[], r: ActionRequest, modes: GatePolicy['spec']['mode'][] = ['enforce']): { winner: PolicyVerdict | null; matched: GatePolicy[] } {
  const matched = policies.filter((p) => modes.includes(p.spec.mode) && policyMatches(p, r));
  let winner: PolicyVerdict | null = null;
  for (const p of matched) {
    if (!winner || p.spec.priority > winner.policy.spec.priority
      || (p.spec.priority === winner.policy.spec.priority && restrictiveness(p.spec.decision) > restrictiveness(winner.decision))) {
      winner = { decision: p.spec.decision, policy: p };
    }
  }
  return { winner, matched };
}

// ---------- parsing and validation ----------
export interface LintResult { policies: GatePolicy[]; errors: string[]; warnings: string[] }

const collectRegex = (c: Cond, out: string[]) => {
  if ('any' in c) c.any.forEach((x) => collectRegex(x, out));
  else if ('all' in c) c.all.forEach((x) => collectRegex(x, out));
  else if (c.op === 'regex') out.push(...list(c.value));
};

/** Parses one or more `---`-separated policy documents and validates schema and regex safety. */
export function parsePolicies(yamlText: string): LintResult {
  const errors: string[] = [];
  const policies: GatePolicy[] = [];
  if (yamlText.length > 256 * 1024) return { policies, errors: ['policy text larger than 256 KB'], warnings: [] };
  const docs = parseAllDocuments(yamlText);
  for (const [i, d] of (Array.isArray(docs) ? docs : [docs]).entries()) {
    if (d.errors.length) { errors.push(...d.errors.map((e) => `document ${i + 1}: ${e.message}`)); continue; }
    let raw: unknown;
    try { raw = d.toJS({ maxAliasCount: 50 }); } catch (e) { errors.push(`document ${i + 1}: ${(e as Error).message}`); continue; } // alias expansion cap (billion-laughs guard)
    if (raw == null) continue;
    const parsed = gatePolicySchema.safeParse(raw);
    if (!parsed.success) { errors.push(...parsed.error.issues.slice(0, 10).map((x) => `document ${i + 1} (${(raw as any)?.metadata?.id ?? '?'}): ${x.path.join('.')}: ${x.message}`)); continue; }
    const regexes: string[] = [];
    parsed.data.spec.conditions.forEach((c) => collectRegex(c, regexes));
    for (const t of parsed.data.spec.match.target ?? []) if (t.startsWith('regex:')) regexes.push(t.slice(6));
    for (const r of regexes) { const pr = regexProblem(r); if (pr) errors.push(`${parsed.data.metadata.id}: regex "${r.slice(0, 60)}": ${pr}`); }
    policies.push(parsed.data);
  }
  const ids = policies.map((p) => p.metadata.id);
  for (const id of new Set(ids)) if (ids.filter((x) => x === id).length > 1) errors.push(`duplicate policy id ${id}`);
  return { policies, errors, warnings: [] };
}

const covers = (outer: string[] | undefined, inner: string[] | undefined) =>
  !outer || outer.length === 0 || outer.includes('*') || outer.includes('**') || (!!inner && inner.length > 0 && inner.every((x) => outer.includes(x)));

/**
 * Unreachable rules: B is shadowed when a higher-priority enforce policy A applies to at least everything B does
 * (scope, action and target cover B's) and A has no extra conditions.
 * ponytail: structural check on literal lists only; glob containment ("src/**" covers "src/a/**") is not reasoned about.
 */
export function shadowed(all: GatePolicy[]): string[] {
  const out: string[] = [];
  for (const b of all) {
    if (b.spec.mode === 'disabled') continue;
    for (const a of all) {
      if (a === b || a.spec.mode !== 'enforce' || a.spec.priority <= b.spec.priority || a.spec.conditions.length) continue;
      const s = a.spec.scope, t = b.spec.scope;
      if (covers(s.agents, t.agents) && covers(s.users, t.users) && covers(s.devices, t.devices)
        && covers(a.spec.match.action as string[] | undefined, b.spec.match.action as string[] | undefined) && covers(a.spec.match.target, b.spec.match.target)) {
        out.push(`${b.metadata.id} is shadowed by ${a.metadata.id} (priority ${a.spec.priority} > ${b.spec.priority}) and can never decide`);
        break;
      }
    }
  }
  return out;
}

export const yamlSha256 = (yamlText: string) => createHash('sha256').update(yamlText).digest('hex');
