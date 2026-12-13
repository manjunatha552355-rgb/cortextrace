// Visual no-code policy builder model (item 55): YAML v2 policy documents (src/gate/policy.ts) <-> an editable form,
// two-way. The builder edits the parsed document in place, so anything it cannot show (deeper condition nesting,
// unknown keys) is kept verbatim and shown read-only as "Edited in code" instead of being dropped.
// Pure TypeScript using only `yaml`, so it runs in the renderer and the console (src/gate/policy.ts pulls in
// node:crypto). The kind and operator lists mirror the frozen contract; tests/wsf-ui.test.ts fails on drift.
import { parseAllDocuments, stringify } from 'yaml';

export const ACTION_KINDS = ['command', 'file_write', 'file_read', 'file_delete', 'network', 'mcp_call', 'package_install', 'secret_request', 'git_push', 'browser_action'] as const;
export type ActionKind = (typeof ACTION_KINDS)[number];
export const OPS = ['eq', 'neq', 'in', 'not_in', 'glob', 'regex', 'gt', 'lt', 'contains', 'exists'] as const;
export type Op = (typeof OPS)[number];
export const DECISIONS = ['allow', 'ask', 'deny'] as const;
export const MODES = ['dry_run', 'enforce', 'disabled'] as const;

export const ACTION_LABEL: Record<ActionKind, string> = {
  command: 'run a command', file_write: 'write a file', file_read: 'read a file', file_delete: 'delete a file', network: 'connect to a host',
  mcp_call: 'call an MCP tool', package_install: 'install a package', secret_request: 'request a secret', git_push: 'push to git', browser_action: 'drive a browser',
};
export const OP_LABEL: Record<Op, string> = {
  eq: 'is', neq: 'is not', in: 'is one of', not_in: 'is not one of', glob: 'matches', regex: 'matches regex', gt: 'is more than', lt: 'is less than', contains: 'contains', exists: 'is set',
};
/** Fields of an ActionRequest the builder offers in its picker (any dotted path is still accepted in code). */
export const FIELDS = [
  { id: 'classification', label: 'Classification', values: ['public', 'internal', 'confidential', 'restricted'] },
  { id: 'target', label: 'Target' },
  { id: 'tool_name', label: 'Tool name' },
  { id: 'workspace', label: 'Workspace' },
  { id: 'agent_type', label: 'Agent' },
  { id: 'arguments.cwd', label: 'Working directory' },
] as const;

export interface Leaf { field: string; op: Op; value?: unknown }
/** One row of the builder: a single condition, an All/Any group of conditions, or a block it cannot represent. */
export type BuilderCond = { kind: 'leaf'; cond: Leaf } | { kind: 'group'; mode: 'all' | 'any'; conds: Leaf[] } | { kind: 'raw'; value: unknown };

export interface BuilderModel {
  id: string; name: string; mode: (typeof MODES)[number]; priority: number; decision: (typeof DECISIONS)[number];
  agents: string[]; users: string[]; devices: string[]; actions: ActionKind[]; targets: string[];
  conditions: BuilderCond[]; approvers: string[]; message: string;
  /** the full parsed document; everything not shown above is carried through untouched */
  doc: Record<string, any>;
}

const isLeaf = (c: any): c is Leaf => c && typeof c === 'object' && typeof c.field === 'string' && typeof c.op === 'string' && !('any' in c) && !('all' in c)
  && (c.value === undefined || ['string', 'number', 'boolean'].includes(typeof c.value) || (Array.isArray(c.value) && c.value.every((v: unknown) => typeof v === 'string' || typeof v === 'number')));
const arr = (v: unknown): string[] => (Array.isArray(v) ? v.map(String) : []);

export function toModel(doc: Record<string, any>): BuilderModel {
  const spec = doc?.spec ?? {};
  const conds: BuilderCond[] = (Array.isArray(spec.conditions) ? spec.conditions : []).map((c: any): BuilderCond => {
    if (isLeaf(c)) return { kind: 'leaf', cond: c };
    const mode = c && typeof c === 'object' ? ('all' in c ? 'all' : 'any' in c ? 'any' : null) : null;
    if (mode && Array.isArray(c[mode]) && Object.keys(c).length === 1 && c[mode].every(isLeaf)) return { kind: 'group', mode, conds: c[mode] };
    return { kind: 'raw', value: c };
  });
  return {
    id: String(doc?.metadata?.id ?? ''), name: String(doc?.metadata?.name ?? ''), mode: spec.mode ?? 'dry_run', priority: Number(spec.priority ?? 0), decision: spec.decision ?? 'ask',
    agents: arr(spec.scope?.agents), users: arr(spec.scope?.users), devices: arr(spec.scope?.devices),
    actions: arr(spec.match?.action) as ActionKind[], targets: arr(spec.match?.target), conditions: conds,
    approvers: arr(spec.approvers), message: typeof spec.message === 'string' ? spec.message : '', doc,
  };
}

/** Writes the model back into (a copy of) its document. Optional keys stay absent when empty, as a hand-written policy would. */
export function fromModel(m: BuilderModel): Record<string, any> {
  const doc = structuredClone(m.doc ?? {});
  doc.apiVersion ??= 'cortextrace.io/v2';
  doc.kind ??= 'Policy';
  doc.metadata = { ...(doc.metadata ?? {}), id: m.id, name: m.name };
  const spec: Record<string, any> = { ...(doc.spec ?? {}) };
  spec.mode = m.mode;
  if (m.priority || 'priority' in spec) spec.priority = m.priority;
  const scope: Record<string, string[]> = { ...(spec.scope ?? {}) };
  for (const k of ['agents', 'users', 'devices'] as const) { if (m[k].length) scope[k] = m[k]; else delete scope[k]; }
  if (Object.keys(scope).length || 'scope' in spec) spec.scope = scope;
  const match: Record<string, unknown> = { ...(spec.match ?? {}) };
  if (m.actions.length) match.action = m.actions; else delete match.action;
  if (m.targets.length) match.target = m.targets; else delete match.target;
  if (Object.keys(match).length || 'match' in spec) spec.match = match;
  const conditions = m.conditions.map((c) => (c.kind === 'leaf' ? c.cond : c.kind === 'group' ? { [c.mode]: c.conds } : c.value));
  if (conditions.length || 'conditions' in spec) spec.conditions = conditions;
  spec.decision = m.decision;
  if (m.approvers.length || 'approvers' in spec) spec.approvers = m.approvers;
  if (m.message) spec.message = m.message; else delete spec.message;
  doc.spec = spec;
  return doc;
}

export interface ParsedDocs { docs: Record<string, any>[]; error: string | null }

export function parseDocs(yamlText: string): ParsedDocs {
  try {
    const all = parseAllDocuments(yamlText);
    const list = Array.isArray(all) ? all : [all];
    const bad = list.find((d) => d.errors.length);
    if (bad) return { docs: [], error: bad.errors[0]!.message };
    return { docs: list.map((d) => d.toJS({ maxAliasCount: 50 })).filter((d) => d != null), error: null };
  } catch (e) {
    return { docs: [], error: (e as Error).message };
  }
}

export const docsToYaml = (docs: Record<string, any>[]) => docs.map((d) => stringify(d, { lineWidth: 0 })).join('---\n');

/** Replaces document `index` of the YAML text with the builder's model (the other documents are kept). */
export function applyModel(yamlText: string, index: number, m: BuilderModel): string {
  const { docs } = parseDocs(yamlText);
  const next = docs.length ? docs : [{}];
  next[Math.min(index, next.length - 1)] = fromModel(m);
  return docsToYaml(next);
}

/** Plain-words problems the builder flags inline (item 55 UI states). Schema and regex safety are checked by policy.lint. */
export function builderProblems(m: BuilderModel): { field: string; message: string; level: 'error' | 'warning' }[] {
  const out: { field: string; message: string; level: 'error' | 'warning' }[] = [];
  if (!/^[a-z0-9._-]{1,64}$/.test(m.id)) out.push({ field: 'id', level: 'error', message: 'The id may use lower-case letters, digits, dots, dashes and underscores only.' });
  if (!m.name.trim()) out.push({ field: 'name', level: 'error', message: 'Give the policy a name people will recognise.' });
  const fileLike = (t: string) => /^(~|\/|[a-z]:\\|\*\*\/)/i.test(t) || /\.[a-z0-9]{1,5}$/i.test(t);
  if (m.actions.includes('secret_request') && m.targets.some(fileLike)) out.push({ field: 'targets', level: 'error', message: 'Secret request actions have no file path; choose a vault path instead (for example vault:prod/*).' });
  if (m.actions.length && m.actions.every((a) => a === 'network') && m.targets.some((t) => t.includes('/') && !t.includes(':'))) out.push({ field: 'targets', level: 'warning', message: 'Network targets are host:port (for example *.example.com:443), not paths.' });
  if (!m.actions.length && !m.targets.length && !m.conditions.length) out.push({ field: 'actions', level: 'warning', message: 'This policy matches every action. Pick an action or a target.' });
  for (const [i, c] of m.conditions.entries()) {
    const leaves = c.kind === 'leaf' ? [c.cond] : c.kind === 'group' ? c.conds : [];
    for (const l of leaves) {
      if ((l.op === 'gt' || l.op === 'lt') && !Number.isFinite(Number(l.value))) out.push({ field: `conditions.${i}`, level: 'error', message: `"${OP_LABEL[l.op]}" needs a number.` });
      if (l.op !== 'exists' && (l.value === undefined || l.value === '' || (Array.isArray(l.value) && !l.value.length))) out.push({ field: `conditions.${i}`, level: 'error', message: `Condition on ${l.field} needs a value.` });
    }
  }
  if (m.decision === 'allow' && m.mode === 'enforce' && !m.actions.length && !m.targets.length) out.push({ field: 'decision', level: 'warning', message: 'An enforced allow with no action or target allows everything this scope does.' });
  if (m.decision === 'ask' && !m.approvers.length) out.push({ field: 'approvers', level: 'warning', message: 'Nobody is named to approve: the person at the desktop answers.' });
  return out;
}

/** The sentence shown above the pickers: "When any agent does read a file on **\/.env* ..., then Ask SecOps." */
export function sentence(m: BuilderModel): string {
  const who = m.agents.length ? m.agents.join(', ') : 'any agent';
  const what = m.actions.length ? m.actions.map((a) => ACTION_LABEL[a]).join(' or ') : 'anything';
  const on = m.targets.length ? ` on ${m.targets.join(', ')}` : '';
  const cond = m.conditions.length ? ` and ${m.conditions.length} more condition${m.conditions.length === 1 ? '' : 's'} hold` : '';
  const then = m.decision === 'ask' ? `Ask${m.approvers.length ? ` ${m.approvers.join(', ')}` : ''}` : m.decision === 'deny' ? 'Deny' : 'Allow';
  return `When ${who} does ${what}${on}${cond}, then ${then}.`;
}

export const emptyModel = (): BuilderModel => toModel({ apiVersion: 'cortextrace.io/v2', kind: 'Policy', metadata: { id: 'new-policy', name: 'New policy' }, spec: { mode: 'dry_run', decision: 'ask' } });

/** Templates gallery (item 55): starting points, saved as dry-run by default. */
export const TEMPLATES: { id: string; title: string; description: string; doc: Record<string, any> }[] = [
  { id: 'block-force-push', title: 'Block force-push', description: 'Deny git push --force from every agent.', doc: { apiVersion: 'cortextrace.io/v2', kind: 'Policy', metadata: { id: 'block-force-push', name: 'Block force-push' }, spec: { mode: 'dry_run', priority: 200, match: { action: ['git_push'] }, conditions: [{ field: 'target', op: 'regex', value: '(--force|-f)\\b' }], decision: 'deny', message: 'Force-pushing is blocked. Push to a branch and open a pull request.' } } },
  { id: 'ask-for-secrets', title: 'Ask for secrets', description: 'Reading .env files and credential stores needs approval.', doc: { apiVersion: 'cortextrace.io/v2', kind: 'Policy', metadata: { id: 'ask-for-secrets', name: 'Ask before reading secrets' }, spec: { mode: 'dry_run', priority: 150, match: { action: ['file_read'], target: ['**/.env*', '**/.aws/credentials', '**/.ssh/id_*'] }, decision: 'ask', approvers: ['secops'], message: 'Secrets need approval. Ask for a scoped token from the broker instead.' } } },
  { id: 'block-unknown-mcp', title: 'Block unknown MCP servers', description: 'Deny MCP calls to servers that are not on the allowlist.', doc: { apiVersion: 'cortextrace.io/v2', kind: 'Policy', metadata: { id: 'block-unknown-mcp', name: 'Block unknown MCP servers' }, spec: { mode: 'dry_run', priority: 120, match: { action: ['mcp_call'] }, conditions: [{ field: 'tool_name', op: 'not_in', value: ['github', 'filesystem'] }], decision: 'deny', message: 'This MCP server is not approved. Ask for it to be reviewed.' } } },
  { id: 'restricted-local-llm', title: 'Restricted repos: local LLM only', description: 'Network calls from restricted repositories are denied.', doc: { apiVersion: 'cortextrace.io/v2', kind: 'Policy', metadata: { id: 'restricted-local-llm', name: 'Restricted repos use a local LLM only' }, spec: { mode: 'dry_run', priority: 300, match: { action: ['network'] }, conditions: [{ field: 'classification', op: 'eq', value: 'restricted' }, { any: [{ field: 'target', op: 'glob', value: '*.openai.com:*' }, { field: 'target', op: 'glob', value: '*.anthropic.com:*' }] }], decision: 'deny', message: 'Code from restricted repositories may only go to the local model.' } } },
];
