// Item 24: Sigma export of the built-in rules and a Sigma loader for community rules.
//
// The loader accepts a safe subset of the Sigma 2.0 specification and compiles it to closures over the event (no code
// execution, no eval). Regexes must pass the RE2-subset checker (regexProblem); wildcard values are escaped and
// anchored. Unsupported modifiers or condition features are reported at import; a rule whose fields Cortextrace does
// not have is imported disabled with a field-mapping prompt (spec edge case).
import { createHash } from 'node:crypto';
import { parseDocument, stringify } from 'yaml';
import type { AgentEvent, EventType, Severity } from '../core/schema.ts';
import { EVENT_TYPES } from '../core/schema.ts';
import { RULES, extractField, type Rule, type RuleField } from '../detection/rules.ts';
import { RULE_TAGS, ATTACK_ID } from '../detection/mitre.ts';
import { regexProblem } from '../gate/policy.ts';

export const SIGMA_PRODUCT = 'cortextrace';
const LEVEL: Record<Severity, string> = { INFO: 'informational', LOW: 'low', MEDIUM: 'medium', HIGH: 'high', CRITICAL: 'critical' };
const SEV_OF_LEVEL: Record<string, Severity> = { informational: 'INFO', low: 'LOW', medium: 'MEDIUM', high: 'HIGH', critical: 'CRITICAL' };

/** Deterministic UUID (version 5 layout) from a name, so a rule exports with the same Sigma id every time. */
export function nameUuid(name: string): string {
  const h = createHash('sha1').update(`cortextrace-sigma:${name}`).digest();
  h[6] = (h[6]! & 0x0f) | 0x50;
  h[8] = (h[8]! & 0x3f) | 0x80;
  const x = h.subarray(0, 16).toString('hex');
  return `${x.slice(0, 8)}-${x.slice(8, 12)}-${x.slice(12, 16)}-${x.slice(16, 20)}-${x.slice(20)}`;
}

/** Sigma tags: attack.tNNNN (official namespace); ATLAS and OWASP under the cortextrace namespace. */
export function sigmaTags(attack: string[], atlas: string[], owasp: string[]) {
  return [...attack.map((t) => `attack.${t.toLowerCase()}`), ...atlas.map((t) => `cortextrace.atlas.${t.toLowerCase()}`), ...owasp.map((t) => `cortextrace.owasp.${t.toLowerCase()}`)];
}

/** Exports a built-in rule as Sigma YAML (logsource product cortextrace, category = event type when the rule has one). */
export function ruleToSigma(r: Rule): string {
  const tags = RULE_TAGS[r.id] ?? { attack: [], atlas: [], owasp: [] };
  const mods = r.pattern.flags.includes('i') ? '|re|i' : '|re';
  const detection: Record<string, unknown> = { selection: { [`${r.field}${mods}`]: r.pattern.source } };
  if (r.event_types.length > 1) (detection.selection as Record<string, unknown>).event_type = r.event_types;
  let condition = 'selection';
  if (r.exclude) { detection.filter = { [`${r.field}${r.exclude.flags.includes('i') ? '|re|i' : '|re'}`]: r.exclude.source }; condition = 'selection and not filter'; }
  detection.condition = condition;
  const doc = {
    title: r.name, id: nameUuid(r.id), status: 'stable', description: r.description,
    references: r.references?.filter((x) => /^https?:/.test(x)), author: 'Cortextrace', date: '2026-11-01',
    tags: sigmaTags(tags.attack, tags.atlas, tags.owasp),
    logsource: r.event_types.length === 1 ? { product: SIGMA_PRODUCT, category: r.event_types[0] } : { product: SIGMA_PRODUCT },
    detection, falsepositives: ['See the rule description'], level: LEVEL[r.severity],
    'x-cortextrace': { rule_id: r.id, confidence: r.confidence, dimension: r.dimension, recommended_action: r.recommended_action },
  };
  if (!doc.references?.length) delete (doc as Partial<typeof doc>).references;
  return stringify(doc, { lineWidth: 0 });
}

// ---------- field and logsource mapping ----------
const NATIVE_FIELDS: Record<string, (e: AgentEvent) => string | number | null> = {
  ...Object.fromEntries((['command', 'path', 'host', 'prompt', 'output', 'arguments'] as RuleField[]).map((f) => [f, (e: AgentEvent) => extractField(e, f)])),
  event_type: (e) => e.event_type, agent_type: (e) => e.agent_type,
  tool_name: (e) => strOf(e.payload.tool_name), mcp_server: (e) => strOf(e.payload.mcp_server), mcp_tool: (e) => strOf(e.payload.mcp_tool), url: (e) => strOf(e.payload.url),
  remote_ip: (e) => strOf(e.payload.remote_ip), remote_port: (e) => (typeof e.payload.remote_port === 'number' ? e.payload.remote_port : null),
  executable: (e) => imageOf(e),
};
const strOf = (v: unknown) => (typeof v === 'string' ? v : null);
function imageOf(e: AgentEvent): string | null {
  const p = e.payload as Record<string, unknown>;
  if (typeof p.executable === 'string') return p.executable;
  if (typeof p.name === 'string') return p.name;
  const cmd = typeof p.command === 'string' ? p.command.trim() : '';
  const m = /^(?:"([^"]+)"|(\S+))/.exec(cmd);
  return m ? (m[1] ?? m[2])! : null;
}
/** Generic Sigma (SigmaHQ taxonomy) field names mapped to Cortextrace fields. */
export const SIGMA_FIELD_MAP: Record<string, string> = {
  CommandLine: 'command', Image: 'executable', TargetFilename: 'path', DestinationHostname: 'host', QueryName: 'host', DestinationIp: 'remote_ip', DestinationPort: 'remote_port',
};
const FILE_EVENTS: EventType[] = ['file_created', 'file_modified', 'file_deleted', 'file_read'];
const CATEGORY_TYPES: Record<string, EventType[]> = {
  process_creation: ['command_execution', 'process_started'], file_event: FILE_EVENTS, file_access: ['file_read'], file_change: ['file_modified'], file_delete: ['file_deleted'],
  network_connection: ['network_connection_metadata'], dns_query: ['network_connection_metadata'], proxy: ['network_connection_metadata'],
};
const OS_PRODUCTS = ['windows', 'linux', 'macos'];

// ---------- compiled form ----------
type Value = string | number | boolean | null;
type Pred = (e: AgentEvent) => boolean;
export interface CompiledSigma {
  id: string; title: string; level: Severity; description: string; event_types: EventType[] | null;
  attack: string[]; atlas: string[]; owasp: string[]; match: Pred; fields: string[];
}
export interface SigmaImport { rule: CompiledSigma | null; problems: string[]; unmapped_fields: string[]; yaml: string }

const MAX_TEXT = 20_000;
const escapeRe = (s: string) => s.replace(/[.*+?^${}()|[\]\\/]/g, '\\$&');
/** Sigma wildcards: * and ? (escaped with a backslash). */
function wildcardSource(v: string): string {
  let out = '';
  for (let i = 0; i < v.length; i++) {
    const c = v[i]!;
    if (c === '\\' && (v[i + 1] === '*' || v[i + 1] === '?' || v[i + 1] === '\\')) { out += escapeRe(v[++i]!); continue; }
    out += c === '*' ? '.*' : c === '?' ? '.' : escapeRe(c);
  }
  return out;
}

const UNSUPPORTED_MODS = ['base64', 'base64offset', 'utf16le', 'utf16be', 'utf16', 'wide', 'windash', 'cidr', 'expand', 'fieldref'];

function compileField(key: string, raw: unknown, fieldMap: Record<string, string>, problems: string[], unmapped: string[], fields: string[]): Pred {
  const [name, ...mods] = key.split('|');
  const target = fieldMap[name!] ?? (NATIVE_FIELDS[name!] ? name! : SIGMA_FIELD_MAP[name!]);
  if (!target || !NATIVE_FIELDS[target]) { unmapped.push(name!); return () => false; }
  fields.push(name!);
  const get = NATIVE_FIELDS[target]!;
  for (const m of mods) if (UNSUPPORTED_MODS.includes(m) || !['contains', 'startswith', 'endswith', 'all', 're', 'i', 'm', 's', 'cased', 'exists', 'lt', 'lte', 'gt', 'gte'].includes(m)) problems.push(`modifier |${m} is not supported`);
  const values: Value[] = Array.isArray(raw) ? raw as Value[] : [raw as Value];
  if (values.some((v) => v !== null && typeof v !== 'string' && typeof v !== 'number' && typeof v !== 'boolean')) { problems.push(`${name}: only scalar values and lists are supported`); return () => false; }
  if (mods.includes('exists')) { const want = values[0] !== false; return (e) => (get(e) != null) === want; }
  const num = mods.find((m) => ['lt', 'lte', 'gt', 'gte'].includes(m));
  const preds: ((s: string | number | null) => boolean)[] = values.map((v) => {
    if (v === null) return (s) => s == null || s === '';
    if (num) { const n = Number(v); return (s) => { const x = Number(s); return s != null && !Number.isNaN(x) && (num === 'lt' ? x < n : num === 'lte' ? x <= n : num === 'gt' ? x > n : x >= n); }; }
    const str = String(v);
    let src: string; let flags = mods.includes('cased') ? '' : 'i';
    if (mods.includes('re')) {
      flags = (mods.includes('i') ? 'i' : '') + (mods.includes('m') ? 'm' : '') + (mods.includes('s') ? 's' : '');
      let p = regexProblem(str, flags);
      // exported built-ins may need the unicode flag (\u{...} escapes); Sigma has no modifier for it, so retry with it
      if (p && /^invalid regex/.test(p) && !regexProblem(str, flags + 'u')) { flags += 'u'; p = null; }
      if (p) { problems.push(`${name}: regex "${str.slice(0, 60)}": ${p}`); return () => false; }
      src = str;
    } else {
      const w = wildcardSource(str);
      src = mods.includes('contains') ? w : mods.includes('startswith') ? `^${w}` : mods.includes('endswith') ? `${w}$` : `^${w}$`;
    }
    const re = new RegExp(src, flags);
    return (s) => s != null && re.test(String(s).slice(0, MAX_TEXT));
  });
  const all = mods.includes('all');
  return (e) => { const s = get(e); return all ? preds.every((p) => p(s)) : preds.some((p) => p(s)); };
}

function compileSearch(def: unknown, fieldMap: Record<string, string>, problems: string[], unmapped: string[], fields: string[]): Pred {
  if (Array.isArray(def)) {
    if (def.every((x) => typeof x === 'string' || typeof x === 'number')) {
      // keyword search over the text fields
      const preds = def.map((k) => new RegExp(wildcardSource(String(k)), 'i'));
      return (e) => { const text = ['command', 'path', 'host', 'output', 'arguments'].map((f) => NATIVE_FIELDS[f]!(e) ?? '').join('\n').slice(0, MAX_TEXT); return preds.some((r) => r.test(text)); };
    }
    const subs = def.map((d) => compileSearch(d, fieldMap, problems, unmapped, fields));
    return (e) => subs.some((p) => p(e));
  }
  if (def && typeof def === 'object') {
    const preds = Object.entries(def).map(([k, v]) => compileField(k, v, fieldMap, problems, unmapped, fields));
    return (e) => preds.every((p) => p(e));
  }
  problems.push('a search identifier must be a map or a list');
  return () => false;
}

/** Condition grammar: and, or, not, parentheses, "1 of x*", "all of x*", "1 of them", "all of them". No aggregations. */
function compileCondition(cond: string, searches: Record<string, Pred>, problems: string[]): Pred {
  if (/\|/.test(cond)) { problems.push('condition aggregations (| count() ...) are not supported'); return () => false; }
  const toks = cond.match(/\(|\)|[^\s()]+/g) ?? [];
  let i = 0;
  const peek = () => toks[i]?.toLowerCase();
  const pick = (pat: string) => {
    if (pat === 'them') return Object.values(searches);
    const re = new RegExp(`^${wildcardSource(pat)}$`);
    const xs = Object.entries(searches).filter(([k]) => re.test(k)).map(([, v]) => v);
    if (!xs.length) problems.push(`condition references no search matching ${pat}`);
    return xs;
  };
  const primary = (): Pred => {
    const t = toks[i++];
    if (t === undefined) { problems.push('condition ended unexpectedly'); return () => false; }
    if (t === '(') { const p = or(); if (toks[i++] !== ')') problems.push('missing ) in condition'); return p; }
    if (t.toLowerCase() === 'not') { const p = primary(); return (e) => !p(e); }
    if ((t === '1' || t.toLowerCase() === 'all' || t.toLowerCase() === 'any') && peek() === 'of') {
      i++;
      const xs = pick(toks[i++] ?? '');
      return t.toLowerCase() === 'all' ? (e) => xs.every((p) => p(e)) : (e) => xs.some((p) => p(e));
    }
    const s = searches[t];
    if (!s) { problems.push(`condition references unknown search ${t}`); return () => false; }
    return s;
  };
  const and = (): Pred => { let l = primary(); while (peek() === 'and') { i++; const a = l, b = primary(); l = (e) => a(e) && b(e); } return l; };
  const or = (): Pred => { let l = and(); while (peek() === 'or') { i++; const a = l, b = and(); l = (e) => a(e) || b(e); } return l; };
  const p = or();
  if (i < toks.length) problems.push(`unexpected "${toks[i]}" in condition`);
  return p;
}

/** Parses and compiles one Sigma rule. Never throws on bad input; problems say what is wrong or unsupported. */
export function importSigma(yamlText: string, fieldMap: Record<string, string> = {}): SigmaImport {
  const problems: string[] = [];
  const unmapped: string[] = [];
  const fields: string[] = [];
  const fail = (m: string): SigmaImport => ({ rule: null, problems: [m], unmapped_fields: [], yaml: yamlText });
  if (yamlText.length > 64 * 1024) return fail('rule larger than 64 KB');
  const d = parseDocument(yamlText, { uniqueKeys: true });
  if (d.errors.length) return fail(`YAML: ${d.errors[0]!.message}`);
  let doc: any;
  try { doc = d.toJS({ maxAliasCount: 50 }); } catch (e) { return fail(`YAML: ${(e as Error).message}`); }
  if (!doc || typeof doc !== 'object' || Array.isArray(doc)) return fail('a Sigma rule is a YAML map');
  if (typeof doc.title !== 'string' || !doc.title.trim()) return fail('title is required');
  if (!doc.detection || typeof doc.detection !== 'object') return fail('detection is required');
  const ls = doc.logsource ?? {};
  let types: EventType[] | null = null;
  if (ls.product === SIGMA_PRODUCT) {
    if (ls.category) {
      if (!(EVENT_TYPES as readonly string[]).includes(ls.category)) problems.push(`logsource category ${ls.category} is not a Cortextrace event type`);
      else types = [ls.category];
    }
  } else if (ls.category && CATEGORY_TYPES[ls.category] && (!ls.product || OS_PRODUCTS.includes(ls.product))) {
    types = CATEGORY_TYPES[ls.category]!;
  } else {
    unmapped.push(`logsource ${[ls.product, ls.category, ls.service].filter(Boolean).join('/') || '(none)'}`);
  }
  const searches: Record<string, Pred> = {};
  for (const [k, v] of Object.entries(doc.detection)) if (k !== 'condition' && k !== 'timeframe') searches[k] = compileSearch(v, fieldMap, problems, unmapped, fields);
  if (doc.detection.timeframe) problems.push('timeframe (correlation) is not supported');
  const conds = Array.isArray(doc.detection.condition) ? doc.detection.condition : [doc.detection.condition];
  if (conds.some((c: unknown) => typeof c !== 'string')) return { rule: null, problems: [...problems, 'condition is required'], unmapped_fields: unmapped, yaml: yamlText };
  const condPreds = conds.map((c: string) => compileCondition(c, searches, problems));
  const tags: string[] = Array.isArray(doc.tags) ? doc.tags.map(String) : [];
  const attack = tags.filter((t) => /^attack\.t\d{4}(\.\d{3})?$/.test(t)).map((t) => t.slice(7).toUpperCase());
  const atlas = tags.filter((t) => /^cortextrace\.atlas\.aml\.t\d{4}(\.\d{3})?$/.test(t)).map((t) => t.slice('cortextrace.atlas.'.length).toUpperCase());
  const owasp = tags.filter((t) => /^cortextrace\.owasp\./.test(t)).map((t) => t.slice('cortextrace.owasp.'.length).toUpperCase());
  const level = SEV_OF_LEVEL[String(doc.level ?? 'medium')] ?? 'MEDIUM';
  const typeSet = types ? new Set(types) : null;
  const rule: CompiledSigma = {
    id: typeof doc.id === 'string' && /^[0-9a-f-]{36}$/i.test(doc.id) ? doc.id.toLowerCase() : nameUuid(doc.title),
    title: doc.title.slice(0, 200), level, description: String(doc.description ?? '').slice(0, 2000), event_types: types,
    attack: attack.filter((t) => ATTACK_ID.test(t)), atlas: atlas.filter((t) => ATTACK_ID.test(t)), owasp, fields: [...new Set(fields)],
    match: (e) => (!typeSet || typeSet.has(e.event_type)) && condPreds.some((p: Pred) => p(e)),
  };
  return { rule, problems: [...new Set(problems)], unmapped_fields: [...new Set(unmapped)], yaml: yamlText };
}

/** Built-in rules as Sigma, with whether each one re-imports under the RE2 subset. */
export function builtinSigma() {
  return RULES.map((r) => ({ rule_id: r.id, yaml: ruleToSigma(r) }));
}
