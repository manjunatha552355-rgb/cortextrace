// Community rule packs (item 36): format, validation and sandboxed tests. Packs are data only: gate-policy YAML,
// Sigma-like detection rules and compliance mappings. Nothing in a pack is ever executed; YAML is parsed with an
// alias cap, regexes must pass the RE2-subset check, and every rule carries positive and negative examples that must
// behave as declared before the pack can be installed.
import { z } from 'zod';
import { parseAllDocuments } from 'yaml';
import { localEnvelopeSchema, publicKeySchema, verifyDocument, type PublicKeyRef } from '../core/signed-docs.ts';
import { parsePolicies, policyMatches, regexProblem, type GatePolicy } from '../gate/policy.ts';
import { actionRequestSchema } from '../gate/action.ts';
import { policySchema, type Policy } from '../core/config.ts';
import { policyApplies } from '../detection/policy.ts';
import { AGENT_EVENT_TYPES, SEVERITIES, type AgentEvent } from '../core/schema.ts';
import { validateMappingText } from '../compliance/frameworks.ts';
import { hostGlob, splitTarget, canonicalHost } from '../egress/egress.ts';

export const PACK_ITEM_TYPES = ['gate_policy', 'detection_rule', 'compliance_mapping', 'mcp_reputation', 'egress_template'] as const;
export type PackItemType = (typeof PACK_ITEM_TYPES)[number];
export const PACK_LICENSES = ['Apache-2.0', 'DRL-1.1'] as const;
export const MAX_PACK_BYTES = 1024 * 1024;

const semver = z.string().regex(/^\d{1,6}\.\d{1,6}\.\d{1,6}$/);
const example = z.record(z.string(), z.unknown());
const packItemSchema = z.strictObject({
  id: z.string().regex(/^[a-z0-9][a-z0-9._-]{0,31}$/),
  type: z.enum(PACK_ITEM_TYPES),
  name: z.string().min(1).max(200),
  description: z.string().max(2000).default(''),
  content: z.string().min(1).max(64 * 1024),
  /** rules: positive examples must match, negative must not (ActionRequests for gate policies, events for detection rules) */
  tests: z.strictObject({ positive: z.array(example).max(50), negative: z.array(example).max(50) }).default({ positive: [], negative: [] }),
});
export const rulePackSchema = z.strictObject({
  apiVersion: z.literal('cortextrace.io/v2'),
  kind: z.literal('RulePack'),
  pack_id: z.string().regex(/^[a-z0-9][a-z0-9-]{1,23}$/),
  version: semver,
  name: z.string().min(1).max(200),
  description: z.string().max(4000).default(''),
  publisher: z.string().min(1).max(200),
  license: z.enum(PACK_LICENSES),
  created_at: z.number().int().nonnegative(),
  items: z.array(packItemSchema).min(1).max(200),
});
export type RulePack = z.infer<typeof rulePackSchema>;

export const packIndexSchema = z.strictObject({
  apiVersion: z.literal('cortextrace.io/v2'),
  kind: z.literal('RulePackIndex'),
  generated_at: z.number().int().nonnegative(),
  packs: z.array(z.strictObject({
    pack_id: z.string().regex(/^[a-z0-9][a-z0-9-]{1,23}$/), version: semver, name: z.string().max(200), description: z.string().max(4000),
    publisher: z.string().max(200), license: z.enum(PACK_LICENSES), types: z.array(z.enum(PACK_ITEM_TYPES)).max(PACK_ITEM_TYPES.length),
    /** pack file location, relative to the index or absolute https */
    url: z.string().min(1).max(2048),
    /** envelope sha256 of the pack, so the index pins the exact pack */
    sha256: z.string().regex(/^[0-9a-f]{64}$/),
    /** display data asserted by the publisher or the mirror (no telemetry is collected by this app) */
    rating: z.number().min(0).max(5).optional(), downloads: z.number().int().nonnegative().optional(),
  })).max(5000),
  /** packs withdrawn upstream (harmful or broken); applies only to packs signed by the same key as this index */
  revoked: z.array(z.strictObject({ pack_id: z.string().max(64), versions: z.array(z.string().max(32)).min(1).max(100), reason: z.string().min(1).max(1000) })).max(5000).default([]),
});
export type PackIndex = z.infer<typeof packIndexSchema>;

/** File on disk for packs and indexes: the envelope plus the publisher key it claims (trusted only by pinning or allowlist). */
export const signedFileSchema = z.strictObject({
  format: z.enum(['cortextrace-rule-pack/1', 'cortextrace-rule-pack-index/1']),
  publisher_key: publicKeySchema,
  envelope: localEnvelopeSchema,
});
export type SignedFile = z.infer<typeof signedFileSchema>;

export const semverCmp = (a: string, b: string) => {
  const x = a.split('.').map(Number), y = b.split('.').map(Number);
  for (let i = 0; i < 3; i++) if (x[i] !== y[i]) return x[i]! - y[i]!;
  return 0;
};

/** Installed ids are namespaced so a pack can never overwrite the user's own policies. */
export const installedId = (packId: string, itemId: string) => `mp.${packId}.${itemId}`;

export function parseSignedFile(text: string): { ok: true; file: SignedFile } | { ok: false; reason: string } {
  if (text.length > MAX_PACK_BYTES * 2) return { ok: false, reason: 'file larger than 2 MB' };
  let raw: unknown;
  try { raw = JSON.parse(text); } catch { return { ok: false, reason: 'not JSON' }; }
  const f = signedFileSchema.safeParse(raw);
  return f.success ? { ok: true, file: f.data } : { ok: false, reason: `not a signed pack file: ${f.error.issues[0]?.path.join('.')} ${f.error.issues[0]?.message}` };
}

// ---------- Sigma-like detection rules ----------
const sigmaSchema = z.strictObject({
  title: z.string().min(1).max(200),
  id: z.string().max(64).optional(),
  status: z.enum(['experimental', 'test', 'stable']).default('experimental'),
  description: z.string().max(2000).default(''),
  level: z.enum(['informational', 'low', 'medium', 'high', 'critical']).default('medium'),
  logsource: z.strictObject({ product: z.literal('cortextrace'), category: z.enum(AGENT_EVENT_TYPES as unknown as [string, ...string[]]) }),
  agents: z.array(z.string().max(64)).max(50).default([]),
  detection: z.record(z.string().regex(/^[a-z_][a-z0-9_]*$/), z.union([z.string(), z.record(z.string(), z.unknown())])),
  recommended_action: z.string().max(500).optional(),
  references: z.array(z.string().max(500)).max(20).default([]),
  tags: z.array(z.string().max(100)).max(50).default([]),
});
const LEVEL: Record<string, (typeof SEVERITIES)[number]> = { informational: 'INFO', low: 'LOW', medium: 'MEDIUM', high: 'HIGH', critical: 'CRITICAL' };
const esc = (s: string) => s.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');

/**
 * Translates the supported Sigma subset to a v1 detection policy: `logsource.category` is the event type; a selection
 * maps `field|modifier` to values (list = any of); `condition` is one selection or `a and b and ...`.
 * Modifiers: none (equals / any of), contains, startswith, endswith, re.
 */
export function sigmaToPolicy(yamlText: string, id: string): { policy: Policy | null; errors: string[] } {
  const docs = parseAllDocuments(yamlText);
  if (docs.length !== 1) return { policy: null, errors: ['expected exactly one YAML document'] };
  const d = docs[0]!;
  if (d.errors.length) return { policy: null, errors: d.errors.map((e) => e.message) };
  let raw: unknown;
  try { raw = d.toJS({ maxAliasCount: 50 }); } catch (e) { return { policy: null, errors: [(e as Error).message] }; }
  const s = sigmaSchema.safeParse(raw);
  if (!s.success) return { policy: null, errors: s.error.issues.slice(0, 5).map((i) => `${i.path.join('.')}: ${i.message}`) };
  const { condition, ...selections } = s.data.detection;
  if (typeof condition !== 'string') return { policy: null, errors: ['detection.condition must be a string'] };
  const names = condition.trim().split(/\s+and\s+/i);
  const errors: string[] = [];
  const conditions: Policy['conditions'] = [];
  for (const n of names) {
    const sel = selections[n];
    if (!sel || typeof sel !== 'object') { errors.push(`condition names unknown selection "${n}" (only "a and b" of selections is supported)`); continue; }
    for (const [key, value] of Object.entries(sel)) {
      const [field = '', mod = '', ...more] = key.split('|');
      if (more.length || !/^[a-z_][a-z0-9_.]*$/i.test(field)) { errors.push(`unsupported field "${key}"`); continue; }
      const vals = (Array.isArray(value) ? value : [value]).map((v) => String(v));
      if (!vals.length || vals.length > 50 || vals.some((v) => v.length > 500)) { errors.push(`${key}: 1 to 50 values of at most 500 characters`); continue; }
      if (mod === '') conditions.push(vals.length === 1 ? { field, op: 'equals', value: vals[0] } : { field, op: 'in', value: vals });
      else if (mod === 'contains') conditions.push({ field, op: 'contains', value: vals });
      else if (mod === 'startswith') conditions.push({ field, op: 'matches', value: vals.map((v) => `^${esc(v)}`) });
      else if (mod === 'endswith') conditions.push({ field, op: 'matches', value: vals.map((v) => `${esc(v)}$`) });
      else if (mod === 're') {
        for (const v of vals) { const p = regexProblem(v); if (p) errors.push(`${key} "${v.slice(0, 60)}": ${p}`); }
        conditions.push({ field, op: 'matches', value: vals });
      } else errors.push(`unsupported modifier "${mod}"`);
    }
  }
  if (!conditions.length && !errors.length) errors.push('the rule has no conditions');
  if (errors.length) return { policy: null, errors };
  const p = policySchema.safeParse({
    id, name: s.data.title.slice(0, 200), description: s.data.description, enabled: true, mode: 'observe', event_types: [s.data.logsource.category],
    agent_types: s.data.agents, conditions, severity: LEVEL[s.data.level], dimension: 'policy',
    ...(s.data.recommended_action ? { recommended_action: s.data.recommended_action } : {}),
  });
  return p.success ? { policy: p.data, errors: [] } : { policy: null, errors: p.error.issues.map((i) => i.message) };
}

// ---------- MCP server reputation entries and egress allowlist templates (data only) ----------
const yamlOne = (text: string): { value: unknown; errors: string[] } => {
  const docs = parseAllDocuments(text);
  if (docs.length !== 1) return { value: null, errors: ['expected exactly one YAML document'] };
  if (docs[0]!.errors.length) return { value: null, errors: docs[0]!.errors.map((e) => e.message) };
  try { return { value: docs[0]!.toJS({ maxAliasCount: 50 }), errors: [] }; } catch (e) { return { value: null, errors: [(e as Error).message] }; }
};

const reputationSchema = z.strictObject({
  server: z.string().regex(/^[A-Za-z0-9@._:-]{1,200}$/),
  verdict: z.enum(['malicious', 'suspicious']),
  reason: z.string().min(1).max(500),
});
/**
 * A reputation entry can only add protection: `malicious` becomes a deny and `suspicious` an ask for `mcp_call` actions on
 * that server (a good-reputation verdict would be an allow, which community content may never carry). Compiled to a
 * gate policy, so dry-run, promotion, revocation and weakening checks are the existing ones.
 */
export function reputationToPolicy(text: string, id: string, name: string): { policy: GatePolicy | null; errors: string[] } {
  const y = yamlOne(text);
  if (y.errors.length) return { policy: null, errors: y.errors };
  const r = reputationSchema.safeParse(y.value);
  if (!r.success) return { policy: null, errors: r.error.issues.slice(0, 5).map((i) => `${i.path.join('.')}: ${i.message}`) };
  return {
    errors: [],
    policy: {
      apiVersion: 'cortextrace.io/v2', kind: 'Policy', metadata: { id, name: name.slice(0, 200) },
      spec: {
        mode: 'dry_run', priority: 0, scope: {}, match: { action: ['mcp_call'], target: [r.data.server, `${r.data.server}/*`] }, conditions: [],
        decision: r.data.verdict === 'malicious' ? 'deny' : 'ask', approvers: [], message: `MCP server ${r.data.server} has a ${r.data.verdict} reputation: ${r.data.reason}`.slice(0, 1000),
      },
    },
  };
}

const egressSchema = z.strictObject({
  agent: z.string().regex(/^(\*|[a-z0-9][a-z0-9._-]{0,63})$/).default('*'),
  hosts: z.array(z.string().min(1).max(260)).min(1).max(100),
});
export interface EgressTemplate { scope: string; rules: { host_pattern: string; port: number | null }[] }
/** Allowlist template: `host[:port]` entries, host a name or `*.domain` (never a bare `*`, an IP, or a top-level wildcard). */
export function parseEgressTemplate(text: string): { template: EgressTemplate | null; errors: string[] } {
  const y = yamlOne(text);
  if (y.errors.length) return { template: null, errors: y.errors };
  const r = egressSchema.safeParse(y.value);
  if (!r.success) return { template: null, errors: r.error.issues.slice(0, 5).map((i) => `${i.path.join('.')}: ${i.message}`) };
  const errors: string[] = [];
  const rules: EgressTemplate['rules'] = [];
  for (const h of r.data.hosts) {
    const { host, port } = splitTarget(h.trim());
    const ch = canonicalHost(host);
    if (!/^(\*\.)?[a-z0-9-]+(\.[a-z0-9-]+)+$/.test(ch) || /^\d+(\.\d+)*$/.test(ch.replace(/^\*\./, '')) || ch.length > 253) errors.push(`"${h}": must be a host name with a domain (or *.domain), no bare wildcard or IP`);
    else if (port != null && (port < 1 || port > 65535)) errors.push(`"${h}": bad port`);
    else rules.push({ host_pattern: ch, port });
  }
  return errors.length ? { template: null, errors } : { template: { scope: r.data.agent, rules }, errors: [] };
}
const templateAllows = (t: EgressTemplate, ex: Record<string, unknown>) => {
  const host = canonicalHost(String(ex.host ?? ''));
  const port = typeof ex.port === 'number' ? ex.port : 443;
  const agent = String(ex.agent_type ?? t.scope);
  return (t.scope === '*' || t.scope === agent) && t.rules.some((r) => (r.port == null || r.port === port) && hostGlob(r.host_pattern, host));
};

// ---------- validation (the same function runs in CI and on install) ----------
export interface CompiledItem {
  item: RulePack['items'][number];
  installed_id: string;
  gate?: GatePolicy;
  detection?: Policy;
  egress?: EgressTemplate;
}
export interface PackCheck { ok: boolean; errors: string[]; pack: RulePack | null; items: CompiledItem[] }

function exampleEvent(category: string, ex: Record<string, unknown>): AgentEvent {
  return { agent_type: 'example', ...ex, event_type: (ex.event_type as string) ?? category, payload: (ex.payload as object) ?? {} } as unknown as AgentEvent;
}

/** Schema, content and test checks of an (already signature-verified or locally authored) pack payload. */
export function validatePack(inner: unknown): PackCheck {
  const p = rulePackSchema.safeParse(inner);
  if (!p.success) return { ok: false, errors: p.error.issues.slice(0, 10).map((i) => `${i.path.join('.')}: ${i.message}`), pack: null, items: [] };
  const pack = p.data;
  const errors: string[] = [];
  const items: CompiledItem[] = [];
  const ids = new Set<string>();
  for (const item of pack.items) {
    const where = `item ${item.id}`;
    if (ids.has(item.id)) { errors.push(`${where}: duplicate id`); continue; }
    ids.add(item.id);
    const id = installedId(pack.pack_id, item.id);
    const needsTests = item.type !== 'compliance_mapping';
    if (needsTests && (!item.tests.positive.length || !item.tests.negative.length)) errors.push(`${where}: needs at least one positive and one negative example`);
    if (item.type === 'gate_policy') {
      const r = parsePolicies(item.content);
      if (r.errors.length || r.policies.length !== 1) { errors.push(...(r.errors.length ? r.errors : ['expected exactly one policy document']).map((e) => `${where}: ${e}`)); continue; }
      const gp = r.policies[0]!;
      if (gp.spec.decision === 'allow') { errors.push(`${where}: community gate policies may only ask or deny (an allow could override your own deny policies)`); continue; }
      const gate: GatePolicy = { ...gp, metadata: { ...gp.metadata, id }, spec: { ...gp.spec, mode: 'dry_run' } };
      for (const [kind, list] of [['positive', item.tests.positive], ['negative', item.tests.negative]] as const) {
        for (const [i, ex] of list.entries()) {
          const req = actionRequestSchema.safeParse(ex);
          if (!req.success) { errors.push(`${where}: ${kind} example ${i + 1} is not an ActionRequest`); continue; }
          if (policyMatches(gate, req.data) !== (kind === 'positive')) errors.push(`${where}: ${kind} example ${i + 1} ${kind === 'positive' ? 'does not match' : 'matches'}`);
        }
      }
      items.push({ item, installed_id: id, gate });
    } else if (item.type === 'detection_rule') {
      const r = sigmaToPolicy(item.content, id);
      if (!r.policy) { errors.push(...r.errors.map((e) => `${where}: ${e}`)); continue; }
      const live = { ...r.policy, mode: 'alert' as const };
      for (const [kind, list] of [['positive', item.tests.positive], ['negative', item.tests.negative]] as const) {
        for (const [i, ex] of list.entries()) {
          if (policyApplies(live, exampleEvent(r.policy.event_types[0]!, ex)) !== (kind === 'positive')) errors.push(`${where}: ${kind} example ${i + 1} ${kind === 'positive' ? 'does not match' : 'matches'}`);
        }
      }
      items.push({ item, installed_id: id, detection: r.policy });
    } else if (item.type === 'mcp_reputation') {
      const r = reputationToPolicy(item.content, id, item.name);
      if (!r.policy) { errors.push(...r.errors.map((e) => `${where}: ${e}`)); continue; }
      for (const [kind, list] of [['positive', item.tests.positive], ['negative', item.tests.negative]] as const) {
        for (const [i, ex] of list.entries()) {
          const req = actionRequestSchema.safeParse(ex);
          if (!req.success) { errors.push(`${where}: ${kind} example ${i + 1} is not an ActionRequest`); continue; }
          if (policyMatches(r.policy, req.data) !== (kind === 'positive')) errors.push(`${where}: ${kind} example ${i + 1} ${kind === 'positive' ? 'does not match' : 'matches'}`);
        }
      }
      items.push({ item, installed_id: id, gate: r.policy });
    } else if (item.type === 'egress_template') {
      const r = parseEgressTemplate(item.content);
      if (!r.template) { errors.push(...r.errors.map((e) => `${where}: ${e}`)); continue; }
      for (const [kind, list] of [['positive', item.tests.positive], ['negative', item.tests.negative]] as const) {
        for (const [i, ex] of list.entries()) if (templateAllows(r.template, ex) !== (kind === 'positive')) errors.push(`${where}: ${kind} example ${i + 1} ${kind === 'positive' ? 'is not allowed' : 'is allowed'} by the template`);
      }
      items.push({ item, installed_id: id, egress: r.template });
    } else {
      const m = validateMappingText(item.content);
      if (m.errors.length) { errors.push(...m.errors.map((e) => `${where}: ${e}`)); continue; }
      items.push({ item, installed_id: id });
    }
  }
  return { ok: errors.length === 0, errors, pack, items };
}

/** Signature check against a trusted key, then validatePack. */
export function verifyPackFile(file: SignedFile, trusted: PublicKeyRef): PackCheck & { sha256: string | null } {
  if (file.format !== 'cortextrace-rule-pack/1') return { ok: false, errors: ['not a rule pack file'], pack: null, items: [], sha256: null };
  const v = verifyDocument(file.envelope, 'rule_pack', trusted);
  if (!v.ok) return { ok: false, errors: [`signature: ${v.reason}`], pack: null, items: [], sha256: null };
  if (Buffer.byteLength(file.envelope.payload, 'base64') > MAX_PACK_BYTES) return { ok: false, errors: ['pack larger than 1 MB'], pack: null, items: [], sha256: null };
  return { ...validatePack(v.inner), sha256: v.envelope.sha256 };
}

export function verifyIndexFile(file: SignedFile, trusted: PublicKeyRef): { ok: true; index: PackIndex } | { ok: false; reason: string } {
  if (file.format !== 'cortextrace-rule-pack-index/1') return { ok: false, reason: 'not a rule pack index file' };
  const v = verifyDocument(file.envelope, 'rule_pack', trusted);
  if (!v.ok) return { ok: false, reason: `signature: ${v.reason}` };
  const i = packIndexSchema.safeParse(v.inner);
  return i.success ? { ok: true, index: i.data } : { ok: false, reason: `index: ${i.error.issues[0]?.path.join('.')} ${i.error.issues[0]?.message}` };
}
