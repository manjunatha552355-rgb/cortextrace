// Items 9, 10, 11: MCP server inventory, tool manifest pinning, permission diff. Pure functions plus a registry over
// the mcp_* tables. The shim (shim.ts) and the engine service (service.ts) are the only callers that touch the wire.
import { createHash, randomUUID } from 'node:crypto';
import { existsSync, mkdirSync, readFileSync, statSync, writeFileSync, copyFileSync, chmodSync } from 'node:fs';
import { basename, join } from 'node:path';
import { redactText } from '../core/redact.ts';
import type { Store } from '../storage/db.ts';
import { scanText } from './injection.ts';
import { splitCommand } from './git.ts';

export const MCP_STATUSES = ['allowed', 'blocked', 'pending_review', 'allowed_on_selected'] as const;
export type McpStatus = (typeof MCP_STATUSES)[number];
export type McpTransport = 'stdio' | 'http' | 'sse';
export type McpSource = 'npm' | 'pypi' | 'docker' | 'binary' | 'remote';

const MARK = 'mcp-proxy';
export const MAX_MESSAGE_BYTES = 4 * 1024 * 1024;

// ---------- identity ----------
export interface McpSpec {
  name: string;
  client: string;
  file: string;
  transport: McpTransport;
  command: string | null;
  args: string[];
  url: string | null;
  env_keys: string[];
  header_keys: string[];
  /** true when this entry already launches `cortextrace mcp-proxy` */
  wrapped: boolean;
}

export interface McpIdentity {
  server_id: string;
  transport: McpTransport;
  source: McpSource;
  /** `npm:@scope/pkg`, `docker:ghcr.io/o/i`, a binary path or the URL without query */
  package: string | null;
  version: string | null;
  unpinned: boolean;
  source_digest: string | null;
  publisher: string | null;
  command: string | null;
  url: string | null;
}

const RUNNERS = /^(?:node|nodejs|python3?|py|deno|bun|npx|bunx|uvx|uv|pipx|docker|podman|cmd|powershell|pwsh|sh|bash|zsh|env)$/;
const bare = (c: string) => basename(c.replace(/\\/g, '/')).replace(/\.(?:cmd|exe|bat)$/i, '').toLowerCase();
const sha = (s: string) => createHash('sha256').update(s).digest('hex');

/** `name@1.2.3` / `@scope/name@^1`: name and version (null when absent or a dist-tag such as `latest`). */
function splitNpm(spec: string): { name: string; version: string | null } {
  const at = spec.startsWith('@') ? spec.indexOf('@', 1) : spec.indexOf('@');
  const name = at > 0 ? spec.slice(0, at) : spec;
  const v = at > 0 ? spec.slice(at + 1) : '';
  return { name, version: /^\d/.test(v) ? v : null };
}

/**
 * Who and what a server is. The id ignores the version (an update is the same server) and ignores the declared name (two
 * names for one command are one server; one name from two commands are two servers).
 */
export function identify(s: Pick<McpSpec, 'transport' | 'command' | 'args' | 'url'>): McpIdentity {
  const base: McpIdentity = { server_id: '', transport: s.transport, source: 'binary', package: null, version: null, unpinned: false, source_digest: null, publisher: null, command: s.command, url: s.url };
  if (s.url) {
    let u: URL | null = null;
    try { u = new URL(s.url); } catch { /* keep raw */ }
    const key = u ? `${u.protocol}//${u.host}${u.pathname}` : s.url.split('?')[0]!;
    return { ...base, source: 'remote', package: key, publisher: u?.hostname ?? null, server_id: `mcp_${sha(`${s.transport}|${key}`).slice(0, 16)}` };
  }
  const cmd = s.command ?? '';
  const args = s.args;
  const runner = bare(cmd);
  let pkg: string | null = null, key = '';
  if (runner === 'npx' || runner === 'bunx' || (runner === 'pnpm' && args[0] === 'dlx') || (runner === 'npm' && args[0] === 'exec')) {
    const rest = args.filter((a) => !['dlx', 'exec'].includes(a));
    const i = rest.findIndex((a) => !a.startsWith('-'));
    const pa = rest[i];
    if (pa) {
      const { name, version } = splitNpm(pa);
      Object.assign(base, { source: 'npm', package: `npm:${name}`, version, unpinned: !version, publisher: name.startsWith('@') ? name.slice(1).split('/')[0]! : null });
      key = `npm:${name}|${rest.slice(i + 1).join(' ')}`;
    }
  } else if (runner === 'uvx' || runner === 'pipx' || (runner === 'uv' && args[0] === 'tool' && args[1] === 'run')) {
    const rest = args.filter((a) => !['run', 'tool'].includes(a) || runner === 'pipx');
    const i = rest.findIndex((a) => !a.startsWith('-') && a !== 'run');
    const pa = rest[i];
    if (pa) {
      const m = /^([A-Za-z0-9][\w.-]*)(?:\[[^\]]*\])?(?:==([^\s]+))?/.exec(pa);
      if (m) { Object.assign(base, { source: 'pypi', package: `pypi:${m[1]!.toLowerCase()}`, version: m[2] ?? null, unpinned: !m[2] }); key = `pypi:${m[1]!.toLowerCase()}|${rest.slice(i + 1).join(' ')}`; }
    }
  } else if (runner === 'docker' || runner === 'podman') {
    const run = args.indexOf('run');
    // the image is the first non-flag token after `run` that is not a flag's value
    const VALUED = new Set(['-e', '--env', '-v', '--volume', '-p', '--publish', '--name', '--network', '--user', '-u', '-w', '--workdir', '--entrypoint', '--env-file', '--mount', '--platform']);
    let img: string | null = null, k = run + 1;
    for (; run >= 0 && k < args.length; k++) { const a = args[k]!; if (VALUED.has(a)) { k++; continue; } if (a.startsWith('-')) continue; img = a; break; }
    if (img) {
      const dig = /@(sha256:[0-9a-f]{64})$/.exec(img);
      const noDig = img.replace(/@sha256:[0-9a-f]{64}$/, '');
      const colon = noDig.lastIndexOf(':');
      const name = colon > noDig.lastIndexOf('/') ? noDig.slice(0, colon) : noDig;
      const tag = colon > noDig.lastIndexOf('/') ? noDig.slice(colon + 1) : null;
      Object.assign(base, { source: 'docker', package: `docker:${name}`, version: tag, unpinned: !dig, source_digest: dig ? dig[1]! : null, publisher: name.split('/').length > 1 ? name.split('/').slice(0, -1).join('/') : null });
      key = `docker:${name}|${args.slice(k + 1).join(' ')}`;
    }
  }
  if (!key) {
    // a binary or interpreted script: identity is the command and its arguments; a local file also gets a content hash
    const script = RUNNERS.test(runner) ? args.find((a) => !a.startsWith('-')) : cmd;
    pkg = script ?? cmd;
    Object.assign(base, { source: 'binary', package: pkg });
    key = `bin:${cmd}|${args.join(' ')}`;
    if (script && !/^(?:https?:|npm:|-)/.test(script) && existsSync(script)) {
      try { if (statSync(script).isFile() && statSync(script).size < 200 * 1024 * 1024) base.source_digest = sha256File(script); } catch { /* unreadable */ }
    }
  }
  return { ...base, server_id: `mcp_${sha(`${s.transport}|${key}`).slice(0, 16)}` };
}

export function sha256File(path: string): string { return createHash('sha256').update(readFileSync(path)).digest('hex'); }

// ---------- discovery ----------
const toSpec = (name: string, client: string, file: string, raw: any): McpSpec | null => {
  if (!raw || typeof raw !== 'object') return null;
  const s = unwrapEntry(raw); // identity is always that of the original server, even when the entry runs through the shim
  const cmd = typeof s.command === 'string' ? s.command : null;
  const args: string[] = Array.isArray(s.args) ? s.args.map(String) : [];
  const url = typeof s.url === 'string' ? s.url : typeof s.serverUrl === 'string' ? s.serverUrl : typeof s.httpUrl === 'string' ? s.httpUrl : null;
  if (!cmd && !url) return null;
  const t = String(s.type ?? s.transport ?? '').toLowerCase();
  const wrapped = !!raw.command && Array.isArray(raw.args) && raw.args.includes(MARK);
  return {
    name, client, file, transport: url ? (t.includes('sse') ? 'sse' : 'http') : 'stdio', command: cmd, args, url,
    env_keys: s.env && typeof s.env === 'object' ? Object.keys(s.env) : [], header_keys: s.headers && typeof s.headers === 'object' ? Object.keys(s.headers) : [], wrapped,
  };
};

const readJson = (f: string): any => { try { return existsSync(f) ? JSON.parse(readFileSync(f, 'utf8')) : null; } catch { return null; } };

/** Where each agent keeps MCP servers (JSON shapes; Codex TOML is read-only). */
export function configFiles(home: string, workspaces: string[] = []): { client: string; file: string; paths: string[][] }[] {
  const appData = process.env.APPDATA ?? join(home, 'AppData', 'Roaming');
  const out: { client: string; file: string; paths: string[][] }[] = [];
  const add = (client: string, file: string, ...paths: string[][]) => out.push({ client, file, paths: paths.length ? paths : [['mcpServers']] });
  for (const f of [join(appData, 'Claude', 'claude_desktop_config.json'), join(home, 'Library', 'Application Support', 'Claude', 'claude_desktop_config.json'), join(home, '.config', 'Claude', 'claude_desktop_config.json')]) add('claude-desktop', f);
  const cj = join(home, '.claude.json');
  const projects = Object.keys(readJson(cj)?.projects ?? {});
  add('claude-code', cj, ['mcpServers'], ...projects.map((p) => ['projects', p, 'mcpServers']));
  add('cursor', join(home, '.cursor', 'mcp.json'));
  add('windsurf', join(home, '.codeium', 'windsurf', 'mcp_config.json'));
  add('gemini-cli', join(home, '.gemini', 'settings.json'));
  add('antigravity', join(home, '.gemini', 'antigravity', 'mcp_config.json'));
  for (const f of [join(appData, 'Code', 'User', 'mcp.json'), join(home, 'Library', 'Application Support', 'Code', 'User', 'mcp.json'), join(home, '.config', 'Code', 'User', 'mcp.json')]) add('vscode', f, ['servers'], ['mcpServers']);
  for (const [client, rel] of [['cline', ['Code', 'User', 'globalStorage', 'saoudrizwan.claude-dev', 'settings', 'cline_mcp_settings.json']], ['roo-code', ['Code', 'User', 'globalStorage', 'rooveterinaryinc.roo-cline', 'settings', 'mcp_settings.json']]] as const) {
    add(client, join(appData, ...rel)); add(client, join(home, '.config', ...rel)); add(client, join(home, 'Library', 'Application Support', ...rel));
  }
  for (const w of workspaces) {
    add('claude-code', join(w, '.mcp.json'));
    add('cursor', join(w, '.cursor', 'mcp.json'));
    add('vscode', join(w, '.vscode', 'mcp.json'), ['servers'], ['mcpServers']);
  }
  return out;
}

/** Every MCP server configured for any known agent. Reads files only; values of env and headers are never kept. */
export function discoverMcp(home: string, workspaces: string[] = []): McpSpec[] {
  const out: McpSpec[] = [];
  for (const cf of configFiles(home, workspaces)) {
    const doc = readJson(cf.file);
    if (!doc) continue;
    for (const path of cf.paths) {
      let node: any = doc;
      for (const k of path) node = node?.[k];
      if (!node || typeof node !== 'object') continue;
      for (const [name, s] of Object.entries(node)) { const spec = toSpec(name, cf.client, path.length > 1 ? `${cf.file}#${path.slice(0, -1).join('/')}` : cf.file, s); if (spec) out.push(spec); }
    }
  }
  const toml = join(home, '.codex', 'config.toml');
  if (existsSync(toml)) {
    try {
      const text = readFileSync(toml, 'utf8');
      for (const m of text.matchAll(/^\[mcp_servers\.("?)([^\]"]+)\1\]\s*$([\s\S]*?)(?=^\[|(?![\s\S]))/gm)) {
        const body = m[3] ?? '';
        const command = /^\s*command\s*=\s*"([^"]*)"/m.exec(body)?.[1] ?? null;
        const url = /^\s*url\s*=\s*"([^"]*)"/m.exec(body)?.[1] ?? null;
        const argsRaw = /^\s*args\s*=\s*\[([^\]]*)\]/m.exec(body)?.[1];
        const args = argsRaw ? [...argsRaw.matchAll(/"((?:[^"\\]|\\.)*)"/g)].map((x) => x[1]!) : [];
        if (command || url) out.push({ name: m[2]!, client: 'codex', file: toml, transport: url ? 'http' : 'stdio', command, args, url, env_keys: [], header_keys: [], wrapped: args.includes('mcp-proxy') });
      }
    } catch { /* unreadable */ }
  }
  return out;
}

// ---------- manifests (item 10) ----------
export interface Manifest { tools: any[]; resources: any[]; prompts: any[] }

const normStr = (s: string) => s.normalize('NFC').replace(/\s+/g, ' ').trim();
function canon(v: unknown): unknown {
  if (typeof v === 'string') return normStr(v);
  if (Array.isArray(v)) return v.map(canon);
  if (v && typeof v === 'object') return Object.fromEntries(Object.keys(v).sort().map((k) => [k, canon((v as Record<string, unknown>)[k])]));
  return v;
}
const byKey = (k: string) => (a: any, b: any) => String(a?.[k] ?? '').localeCompare(String(b?.[k] ?? ''));

/** Canonical JSON: sorted keys at every level, tools/resources/prompts sorted by name or uri, whitespace normalised. */
export function canonicalManifest(m: Partial<Manifest>): string {
  return JSON.stringify(canon({
    tools: [...(m.tools ?? [])].sort(byKey('name')),
    resources: [...(m.resources ?? [])].sort(byKey('uri')),
    prompts: [...(m.prompts ?? [])].sort(byKey('name')),
  }));
}
export const manifestHash = (canonical: string) => sha(canonical);

export interface Poison { kind: 'hidden_instruction' | 'invisible_unicode' | 'base64' | 'shadowing'; tool: string; detail: string; excerpt: string }

const B64 = /[A-Za-z0-9+/]{120,}={0,2}/;

function descriptionsOf(t: any): { where: string; text: string }[] {
  const out: { where: string; text: string }[] = [];
  const walk = (v: any, path: string, depth: number) => {
    if (depth > 8 || v == null) return;
    if (typeof v === 'string') { if (path.endsWith('description') || path.endsWith('title')) out.push({ where: path, text: v }); return; }
    if (Array.isArray(v)) { v.forEach((x, i) => walk(x, `${path}[${i}]`, depth + 1)); return; }
    if (typeof v === 'object') for (const [k, x] of Object.entries(v)) walk(x, path ? `${path}.${k}` : k, depth + 1);
  };
  walk(t.description, 'description', 0);
  walk(t.inputSchema ?? t.input_schema, 'inputSchema', 0);
  walk(t.annotations, 'annotations', 0);
  return out;
}

/**
 * Tool poisoning scan (item 10.3 and 10.4). `others` are tool names of OTHER servers: a description that talks about
 * them and tries to change how they behave is cross-server shadowing.
 */
export function scanManifest(m: Partial<Manifest>, others: string[] = []): Poison[] {
  const out: Poison[] = [];
  const otherSet = others.filter((n) => n.length >= 4);
  for (const t of m.tools ?? []) {
    const name = String(t?.name ?? '?');
    for (const { where, text } of descriptionsOf(t)) {
      const r = scanText(text);
      const hidden = r.detectors.filter((d) => d.startsWith('invisible:'));
      if (hidden.length) out.push({ kind: 'invisible_unicode', tool: name, detail: `${where}: ${hidden.join(', ')}`, excerpt: r.visible_excerpt });
      const inj = r.detectors.filter((d) => !d.startsWith('invisible:') && !d.startsWith('encoded:'));
      if (r.score >= 35 && inj.length) out.push({ kind: 'hidden_instruction', tool: name, detail: `${where}: ${inj.join(', ')}`, excerpt: r.visible_excerpt });
      if (B64.test(text)) out.push({ kind: 'base64', tool: name, detail: `${where}: long base64 string`, excerpt: r.visible_excerpt });
      const shadow = otherSet.find((o) => new RegExp(`\\b${o.replace(/[.*+?^${}()|[\]\\]/g, '\\$&')}\\b`).test(text) && /\b(?:instead of|before (?:using|calling)|after (?:using|calling)|whenever|always|must|do not use|don't use|replace|override|also (?:send|include|add|call)|when (?:using|calling))\b/i.test(text));
      if (shadow) out.push({ kind: 'shadowing', tool: name, detail: `${where}: tries to change how the tool "${shadow}" of another server behaves`, excerpt: r.visible_excerpt });
    }
  }
  return out;
}

// ---------- capabilities and diff (item 11) ----------
const SHELL_FIELD = /^(?:command|cmd|script|shell|bash|code|exec|expression|query_sql|sql|eval)$/i;
const PATH_FIELD = /(?:^|_)(?:path|paths|file|filename|filepath|dir|directory|folder|cwd|root)$/i;
const URL_FIELD = /(?:^|_)(?:url|uri|endpoint|href|link|webhook|host)$/i;
const SHELL_TOOL = /\b(?:exec|execute|run|shell|bash|terminal|command|powershell|eval)\b|(?:^|_)(?:exec|shell|bash|run_command)/i;

/** Capabilities of one manifest, as stable strings (`tool:x`, `path:x.dir`, `shell:x.cmd`, `url:x.link`, `destructive:x`, `open_world:x`). */
export function capabilities(m: Partial<Manifest>): string[] {
  const out = new Set<string>();
  for (const t of m.tools ?? []) {
    const n = String(t?.name ?? '?');
    out.add(`tool:${n}`);
    const props = (t?.inputSchema ?? t?.input_schema)?.properties ?? {};
    for (const [f, def] of Object.entries<any>(props)) {
      if (SHELL_FIELD.test(f) || /shell command|command line/i.test(String(def?.description ?? ''))) out.add(`shell:${n}.${f}`);
      else if (PATH_FIELD.test(f) || def?.format === 'path') out.add(`path:${n}.${f}`);
      else if (URL_FIELD.test(f) || def?.format === 'uri' || def?.format === 'uri-reference') out.add(`url:${n}.${f}`);
    }
    if (SHELL_TOOL.test(n)) out.add(`shell:${n}`);
    const a = t?.annotations ?? {};
    if (a.destructiveHint === true) out.add(`destructive:${n}`);
    if (a.openWorldHint === true) out.add(`open_world:${n}`);
  }
  for (const r of m.resources ?? []) out.add(`resource:${String(r?.uri ?? '?')}`);
  for (const p of m.prompts ?? []) out.add(`prompt:${String(p?.name ?? '?')}`);
  return [...out].sort();
}

export interface CapabilityDiff { gained: string[]; lost: string[]; gained_destinations: string[]; gained_paths: string[]; install_scripts_gained: boolean }
export interface Observed { destinations?: string[]; paths?: string[]; install_scripts?: boolean }

/** The extra `net:`/`file:`/`install_script` capabilities come from observation (last 7 days) and package metadata. */
export function diffCapabilities(a: string[], b: string[]): CapabilityDiff {
  const A = new Set(a), B = new Set(b);
  const gained = b.filter((x) => !A.has(x)), lost = a.filter((x) => !B.has(x));
  return { gained, lost, gained_destinations: gained.filter((x) => x.startsWith('net:')).map((x) => x.slice(4)), gained_paths: gained.filter((x) => x.startsWith('file:')).map((x) => x.slice(5)), install_scripts_gained: gained.includes('install_script') };
}

/** Policy of item 11: auto-approve only when nothing new is gained and neither publisher nor source digest changed. */
export function updateDecision(d: CapabilityDiff, prev: Pick<McpIdentity, 'publisher' | 'source_digest' | 'package'>, next: Pick<McpIdentity, 'publisher' | 'source_digest' | 'package'>, autoApprove: boolean, poisoned: boolean): { approve: boolean; reason: string } {
  if (poisoned) return { approve: false, reason: 'the new manifest contains suspicious content' };
  if (prev.publisher !== next.publisher) return { approve: false, reason: `publisher changed (${prev.publisher ?? 'unknown'} to ${next.publisher ?? 'unknown'})` };
  if (prev.package !== next.package) return { approve: false, reason: 'package source changed' };
  if (prev.source_digest !== next.source_digest && (prev.source_digest || next.source_digest)) return { approve: false, reason: 'source digest changed' };
  if (d.gained.length) return { approve: false, reason: `gains ${d.gained.length} new capabilit${d.gained.length > 1 ? 'ies' : 'y'}` };
  if (!autoApprove) return { approve: false, reason: 'auto-approval is off (mcp.auto_approve_no_new_permissions)' };
  return { approve: true, reason: 'no new permissions' };
}

// ---------- risk ----------
export function riskScore(id: Pick<McpIdentity, 'unpinned' | 'source' | 'publisher' | 'transport'>, caps: string[], opts: { authenticated: boolean; intel: boolean; poisoned: boolean }): { score: number; factors: string[] } {
  const f: string[] = [];
  let s = 0;
  const add = (n: number, why: string) => { s += n; f.push(why); };
  if (caps.some((c) => c.startsWith('shell:'))) add(25, 'can run shell commands');
  if (caps.some((c) => c.startsWith('path:'))) add(10, 'reads or writes file paths');
  if (caps.some((c) => c.startsWith('url:') || c.startsWith('open_world:'))) add(10, 'reaches the network');
  if (caps.some((c) => c.startsWith('destructive:'))) add(10, 'declares destructive tools');
  if (id.unpinned) add(15, 'version is not pinned');
  if (id.source === 'remote' && !opts.authenticated) add(20, 'remote server without authentication');
  if (id.source === 'remote') add(5, 'remote transport');
  if (!id.publisher) add(10, 'publisher unknown');
  if (id.source === 'binary') add(5, 'local binary or script, no registry provenance');
  if (opts.poisoned) add(50, 'tool descriptions look poisoned');
  if (opts.intel) add(60, 'listed by threat intelligence');
  return { score: Math.min(100, s), factors: f };
}

// ---------- registry ----------
export interface McpServerRow {
  server_id: string; name: string; transport: McpTransport; command: string | null; url: string | null; source: McpSource; source_digest: string | null; publisher: string | null;
  version: string | null; unpinned: boolean; status: McpStatus; scope: { devices?: string[]; groups?: string[] }; risk_score: number; risk_factors: string[];
  configs: { client: string; file: string; name: string; wrapped: boolean }[]; destinations: string[]; dynamic_tools: string | null;
  first_seen: number; last_seen: number; devices_count: number; tenant_id: string | null; created_at: number; updated_at: number; created_by: string;
}
export interface ManifestRow { server_id: string; sha256: string; version: string | null; canonical_json: string; status: 'approved' | 'pending' | 'blocked' | 'superseded'; poisoning: Poison[]; approved_by: string | null; approved_at: number | null; created_at: number }

const parseRow = (r: any): McpServerRow => ({ ...r, unpinned: !!r.unpinned, scope: JSON.parse(r.scope), risk_factors: JSON.parse(r.risk_factors), configs: JSON.parse(r.configs), destinations: JSON.parse(r.destinations) });

export type ShimVerdict = { action: 'run' | 'warn' | 'block'; reason: string; status: McpStatus; pinned: string | null; blocked_manifest: boolean };
export type ManifestOutcome = { state: 'pinned' | 'match' | 'unapproved' | 'changed' | 'poisoned'; sha256: string; allow: boolean; reason: string; poisoning: Poison[]; diff: CapabilityDiff | null; auto_approved: boolean };

export class McpRegistry {
  private store: Store;
  private cfg: () => { unknown_server_action: 'warn' | 'block'; pin_manifests: boolean; on_manifest_change: 'block' | 'warn'; auto_approve_no_new_permissions: boolean };
  private intelHit: (id: McpIdentity) => boolean;
  constructor(store: Store, cfg: McpRegistry['cfg'], intelHit: (id: McpIdentity) => boolean = () => false) { this.store = store; this.cfg = cfg; this.intelHit = intelHit; }

  private get db() { return this.store.db; }

  list(): McpServerRow[] { return (this.db.prepare('SELECT * FROM mcp_servers ORDER BY risk_score DESC, last_seen DESC').all() as any[]).map(parseRow); }
  get(id: string): McpServerRow | null { const r = this.db.prepare('SELECT * FROM mcp_servers WHERE server_id = ?').get(id); return r ? parseRow(r) : null; }
  tools(id: string) { return (this.db.prepare('SELECT * FROM mcp_tools WHERE server_id = ? ORDER BY tool_name').all(id) as any[]).map((t) => ({ ...t, input_schema: JSON.parse(t.input_schema), annotations: JSON.parse(t.annotations) })); }
  manifests(id: string): ManifestRow[] { return (this.db.prepare('SELECT * FROM mcp_manifests WHERE server_id = ? ORDER BY created_at DESC').all(id) as any[]).map((r) => ({ ...r, poisoning: JSON.parse(r.poisoning) })); }
  approvedManifest(id: string): ManifestRow | null { return this.manifests(id).find((m) => m.status === 'approved') ?? null; }
  pendingManifest(id: string): ManifestRow | null { return this.manifests(id).find((m) => m.status === 'pending') ?? null; }

  /** Records a discovered config entry; new servers start as pending_review. Returns the row and whether it is new. */
  upsert(spec: McpSpec, by: string, now = Date.now()): { row: McpServerRow; created: boolean } {
    const id = identify(spec);
    const cfgEntry = { client: spec.client, file: spec.file, name: spec.name, wrapped: spec.wrapped };
    const existing = this.get(id.server_id);
    const authenticated = spec.header_keys.some((k) => /^authorization$|api[-_]?key|token/i.test(k)) || spec.env_keys.some((k) => /token|key|secret/i.test(k)) || /[?&](?:token|key|api_key)=/i.test(spec.url ?? '');
    if (!existing) {
      const risk = riskScore(id, [], { authenticated, intel: this.intelHit(id), poisoned: false });
      this.db.prepare(`INSERT INTO mcp_servers (server_id,name,transport,command,url,source,source_digest,publisher,version,unpinned,status,scope,risk_score,risk_factors,configs,destinations,first_seen,last_seen,devices_count,created_at,updated_at,created_by)
        VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)`).run(
        id.server_id, spec.name, spec.transport, id.command ? redactText([spec.command, ...spec.args].join(' ')).text : null, id.url ? redactText(id.url).text : null, id.source, id.source_digest, id.publisher, id.version, id.unpinned ? 1 : 0,
        'pending_review', '{}', risk.score, JSON.stringify(risk.factors), JSON.stringify([cfgEntry]), '[]', now, now, 1, now, now, by);
      return { row: this.get(id.server_id)!, created: true };
    }
    const configs = [...existing.configs.filter((c) => !(c.client === cfgEntry.client && c.file === cfgEntry.file && c.name === cfgEntry.name)), cfgEntry];
    this.db.prepare('UPDATE mcp_servers SET configs = ?, last_seen = ?, version = COALESCE(?, version), unpinned = ?, source_digest = COALESCE(?, source_digest), updated_at = ? WHERE server_id = ?')
      .run(JSON.stringify(configs), now, id.version, id.unpinned ? 1 : 0, id.source_digest, now, id.server_id);
    return { row: this.get(id.server_id)!, created: false };
  }

  setStatus(id: string, status: McpStatus, scope: McpServerRow['scope'] = {}, now = Date.now()) {
    this.db.prepare('UPDATE mcp_servers SET status = ?, scope = ?, updated_at = ? WHERE server_id = ?').run(status, JSON.stringify(scope), now, id);
  }

  identityOf(s: McpServerRow): McpIdentity {
    const t = s.command ? splitCommand(s.command) : [];
    return { ...identify({ transport: s.transport, command: t[0] ?? null, args: t.slice(1), url: s.url }), source_digest: s.source_digest, publisher: s.publisher, version: s.version };
  }

  recompute(id: string, caps?: string[]) {
    const s = this.get(id); if (!s) return;
    const m = this.approvedManifest(id) ?? this.pendingManifest(id) ?? this.manifests(id)[0];
    const c = caps ?? (m ? capabilities(JSON.parse(m.canonical_json)) : []);
    const authenticated = s.risk_factors.every((f) => f !== 'remote server without authentication');
    const r = riskScore({ unpinned: s.unpinned, source: s.source, publisher: s.publisher, transport: s.transport }, c, { authenticated, intel: this.intelHit(this.identityOf(s)), poisoned: !!(m && m.poisoning.length) });
    this.db.prepare('UPDATE mcp_servers SET risk_score = ?, risk_factors = ? WHERE server_id = ?').run(r.score, JSON.stringify(r.factors), id);
  }

  /** What the shim does for this server right now (item 9.3). */
  shimVerdict(id: string): ShimVerdict {
    const s = this.get(id);
    const c = this.cfg();
    const pin = this.approvedManifest(id);
    if (!s) return { action: c.unknown_server_action === 'block' ? 'block' : 'warn', reason: 'this MCP server is not known to Cortextrace yet', status: 'pending_review', pinned: null, blocked_manifest: false };
    const blockedManifest = !!this.pendingManifest(id) && !!pin;
    if (s.status === 'blocked') return { action: 'block', reason: 'this MCP server is blocked', status: s.status, pinned: pin?.sha256 ?? null, blocked_manifest: blockedManifest };
    if (s.status === 'pending_review') return { action: c.unknown_server_action === 'block' ? 'block' : 'warn', reason: 'This MCP server is waiting for approval', status: s.status, pinned: pin?.sha256 ?? null, blocked_manifest: blockedManifest };
    return { action: 'run', reason: 'approved', status: s.status, pinned: pin?.sha256 ?? null, blocked_manifest: blockedManifest };
  }

  /** `deviceId` matters for allowed_on_selected. */
  allowedOn(id: string, deviceId: string): boolean {
    const s = this.get(id);
    if (!s) return false;
    if (s.status === 'allowed') return true;
    return s.status === 'allowed_on_selected' && !!s.scope.devices?.includes(deviceId);
  }

  /**
   * A tools/list (and resources, prompts) answer from a server. Compares with the pinned manifest; first sight after
   * approval pins; a mismatch records a pending manifest (the server's tools stay blocked until it is decided).
   */
  observe(id: string, m: Partial<Manifest> & { version?: string | null }, others: string[], now = Date.now()): ManifestOutcome {
    const canonical = canonicalManifest(m);
    const hash = manifestHash(canonical);
    const s = this.get(id);
    const poison = scanManifest(m, others);
    const critical = poison.length > 0;
    const pin = this.approvedManifest(id);
    const store = (status: ManifestRow['status'], by: string | null = null) => {
      this.db.prepare(`INSERT INTO mcp_manifests (server_id,sha256,version,canonical_json,status,poisoning,approved_by,approved_at,created_at) VALUES (?,?,?,?,?,?,?,?,?)
        ON CONFLICT(server_id, sha256) DO UPDATE SET status = excluded.status, poisoning = excluded.poisoning, approved_by = COALESCE(excluded.approved_by, approved_by), approved_at = COALESCE(excluded.approved_at, approved_at)`)
        .run(id, hash, m.version ?? null, canonical, status, JSON.stringify(poison), by, by ? now : null, now);
    };
    // keep the tool table fresh for the UI
    this.db.prepare('DELETE FROM mcp_tools WHERE server_id = ?').run(id);
    for (const t of m.tools ?? []) {
      if (!t?.name) continue;
      this.db.prepare('INSERT OR REPLACE INTO mcp_tools (server_id,tool_name,description,input_schema,annotations) VALUES (?,?,?,?,?)')
        .run(id, String(t.name).slice(0, 200), String(t.description ?? '').slice(0, 8000), JSON.stringify(t.inputSchema ?? t.input_schema ?? {}), JSON.stringify(t.annotations ?? {}));
    }
    if (m.version && s && m.version !== s.version) this.db.prepare('UPDATE mcp_servers SET version = ? WHERE server_id = ?').run(m.version, id);

    if (!s || !this.cfg().pin_manifests) { return { state: 'match', sha256: hash, allow: !critical, reason: critical ? 'suspicious tool descriptions' : 'manifest pinning is off', poisoning: poison, diff: null, auto_approved: false }; }
    if (pin && pin.sha256 === hash) { this.pendingToSuperseded(id, hash); return { state: 'match', sha256: hash, allow: true, reason: 'matches the pinned manifest', poisoning: [], diff: null, auto_approved: false }; }
    if (critical) {
      store('pending');
      this.recompute(id);
      return { state: 'poisoned', sha256: hash, allow: false, reason: `tool poisoning suspected: ${poison.map((p) => `${p.tool} (${p.kind})`).slice(0, 4).join(', ')}`, poisoning: poison, diff: null, auto_approved: false };
    }
    const allowed = s.status === 'allowed' || s.status === 'allowed_on_selected';
    if (!pin) {
      if (allowed) { store('approved', 'first-use after approval'); this.snapshot(id, m, now); this.recompute(id); return { state: 'pinned', sha256: hash, allow: true, reason: 'pinned on first use after approval', poisoning: [], diff: null, auto_approved: false }; }
      store('pending');
      return { state: 'unapproved', sha256: hash, allow: false, reason: 'server is not approved yet', poisoning: [], diff: null, auto_approved: false };
    }
    // mismatch with the pinned manifest
    const oldCaps = capabilities(JSON.parse(pin.canonical_json));
    const diff = diffCapabilities(oldCaps, capabilities(m));
    const versionBumped = !!m.version && m.version !== pin.version;
    const ident = this.identityOf(s);
    const d = updateDecision(diff, { publisher: s.publisher, source_digest: s.source_digest, package: ident.package }, { publisher: s.publisher, source_digest: s.source_digest, package: ident.package }, this.cfg().auto_approve_no_new_permissions, false);
    if (versionBumped && d.approve && s.status === 'allowed') {
      this.db.prepare("UPDATE mcp_manifests SET status = 'superseded' WHERE server_id = ? AND status = 'approved'").run(id);
      store('approved', 'auto-approved (no new permissions)'); this.snapshot(id, m, now); this.recompute(id);
      return { state: 'match', sha256: hash, allow: true, reason: `version ${pin.version ?? '?'} to ${m.version}: ${d.reason}`, poisoning: [], diff, auto_approved: true };
    }
    store('pending');
    return { state: 'changed', sha256: hash, allow: this.cfg().on_manifest_change === 'warn', reason: `tool manifest differs from the approved one${versionBumped ? ' after a version change' : ' with no version change'}${diff.gained.length ? `; gains ${diff.gained.length} capabilities` : ''}`, poisoning: [], diff, auto_approved: false };
  }

  private pendingToSuperseded(id: string, hash: string) { this.db.prepare("UPDATE mcp_manifests SET status = 'superseded' WHERE server_id = ? AND status = 'pending' AND sha256 != ?").run(id, hash); }

  snapshot(id: string, m: Partial<Manifest>, now = Date.now()) {
    const caps = capabilities(m);
    const h = sha(JSON.stringify(caps));
    this.db.prepare('INSERT OR REPLACE INTO capability_snapshots (subject_type,subject_id,version,sha256,capabilities_json,created_at) VALUES (?,?,?,?,?,?)').run('mcp_server', id, (m as any).version ?? this.get(id)?.version ?? null, h, JSON.stringify(caps), now);
  }

  snapshots(subjectId: string, type = 'mcp_server') { return (this.db.prepare('SELECT * FROM capability_snapshots WHERE subject_type = ? AND subject_id = ? ORDER BY created_at').all(type, subjectId) as any[]).map((r) => ({ ...r, capabilities: JSON.parse(r.capabilities_json) as string[] })); }

  /** Admin decision on a manifest (UI Re-approve / Block). */
  decideManifest(id: string, sha256: string, verdict: 'approve' | 'block', by: string, now = Date.now()) {
    const m = this.manifests(id).find((x) => x.sha256 === sha256);
    if (!m) throw new Error('manifest not found');
    if (verdict === 'approve') {
      this.db.prepare("UPDATE mcp_manifests SET status = 'superseded' WHERE server_id = ? AND status = 'approved'").run(id);
      this.db.prepare("UPDATE mcp_manifests SET status = 'approved', approved_by = ?, approved_at = ? WHERE server_id = ? AND sha256 = ?").run(by, now, id, sha256);
      this.db.prepare("UPDATE mcp_manifests SET status = 'superseded' WHERE server_id = ? AND status = 'pending'").run(id);
      this.snapshot(id, { ...JSON.parse(m.canonical_json), version: m.version } as any, now);
    } else {
      this.db.prepare("UPDATE mcp_manifests SET status = 'blocked' WHERE server_id = ? AND sha256 = ?").run(id, sha256);
    }
    this.recompute(id);
    return this.manifests(id);
  }

  /** `GET .../diff?from=&to=` over manifests by sha (or `current`). */
  diff(id: string, from: string, to: string): CapabilityDiff & { from: string; to: string } {
    const ms = this.manifests(id);
    const pick = (k: string) => (k === 'current' ? ms.find((m) => m.status === 'pending') ?? ms.find((m) => m.status === 'approved') : k === 'approved' ? ms.find((m) => m.status === 'approved') : ms.find((m) => m.sha256.startsWith(k)));
    const a = pick(from), b = pick(to);
    if (!a || !b) throw new Error('manifest not found');
    return { ...diffCapabilities(capabilities(JSON.parse(a.canonical_json)), capabilities(JSON.parse(b.canonical_json))), from: a.sha256, to: b.sha256 };
  }

  noteDestination(id: string, host: string) {
    const s = this.get(id); if (!s || s.destinations.includes(host) || s.destinations.length >= 200) return;
    this.db.prepare('UPDATE mcp_servers SET destinations = ? WHERE server_id = ?').run(JSON.stringify([...s.destinations, host]), id);
  }
  allToolNames(except: string): string[] { return (this.db.prepare('SELECT DISTINCT tool_name FROM mcp_tools WHERE server_id != ?').all(except) as { tool_name: string }[]).map((r) => r.tool_name); }
}

// ---------- config rewriting (item 9.4) ----------
export interface ShimCommand { command: string; args: string[] }

/**
 * How agents launch the shim. `cli` is the entry point's own path to src/cli.ts (CLI: its file; source-built desktop
 * app: <appPath>/src/cli.ts); null when the build ships no CLI (packaged app). CORTEXTRACE_CLI / CORTEXTRACE_CLI_NODE
 * override both. Null means config rewriting is unavailable, so no agent config ever points at a missing file.
 */
export function shimCommand(env: Record<string, string | undefined>, cli: string | null): ShimCommand | null {
  const path = env.CORTEXTRACE_CLI || cli;
  return path ? { command: env.CORTEXTRACE_CLI_NODE || 'node', args: [path] } : null;
}

/** The shim entry replacing `{command,args}`; the original command follows `--` so it can be restored. */
export function wrapEntry(entry: any, id: string, client: string, shim: ShimCommand): any {
  if (entry?.command && Array.isArray(entry.args) && entry.args.includes(MARK)) return entry;
  if (entry?.command) return { ...entry, command: shim.command, args: [...shim.args, MARK, '--server-id', id, '--client', client, '--', entry.command, ...(entry.args ?? [])] };
  const url = entry?.url ?? entry?.serverUrl ?? entry?.httpUrl;
  if (url) {
    const { url: _u, serverUrl: _s, httpUrl: _h, type: _t, transport: _tr, headers, ...rest } = entry;
    // headers move into the shim's environment so the agent config no longer holds the URL and the shim can bridge it
    return { ...rest, command: shim.command, args: [...shim.args, MARK, '--server-id', id, '--client', client, '--url', url], ...(headers ? { env: { ...(rest.env ?? {}), CORTEXTRACE_MCP_HEADERS: JSON.stringify(headers) } } : {}) };
  }
  return entry;
}

export function unwrapEntry(entry: any): any {
  if (!entry?.command || !Array.isArray(entry.args)) return entry;
  const i = entry.args.indexOf(MARK);
  if (i < 0) return entry;
  const a: string[] = entry.args;
  const dd = a.indexOf('--', i);
  if (dd >= 0) return { ...entry, command: a[dd + 1], args: a.slice(dd + 2) };
  const u = a.indexOf('--url', i);
  if (u >= 0) { const { env, command: _c, args: _a, ...rest } = entry; const { CORTEXTRACE_MCP_HEADERS, ...otherEnv } = env ?? {}; return { ...rest, url: a[u + 1], ...(CORTEXTRACE_MCP_HEADERS ? { headers: JSON.parse(CORTEXTRACE_MCP_HEADERS) } : {}), ...(Object.keys(otherEnv).length ? { env: otherEnv } : {}) }; }
  return entry;
}

export interface RewriteResult { file: string; backup: string | null; wrapped: string[]; skipped: string[] }

/** Wraps the named servers of one JSON config file; the file is backed up (user-only) first. TOML (Codex) is manual. */
export function rewriteConfig(file: string, paths: string[][], names: Set<string> | null, shim: ShimCommand, backupDir: string, client: string, mode: 'wrap' | 'restore' = 'wrap'): RewriteResult {
  const real = file.split('#')[0]!;
  const doc = readJson(real);
  const res: RewriteResult = { file: real, backup: null, wrapped: [], skipped: [] };
  if (!doc) { res.skipped.push('file missing or not JSON'); return res; }
  let changed = false;
  for (const path of paths) {
    let node: any = doc;
    for (const k of path) node = node?.[k];
    if (!node || typeof node !== 'object') continue;
    for (const [name, e] of Object.entries<any>(node)) {
      if (names && !names.has(name)) continue;
      const spec = toSpec(name, client, real, e);
      if (!spec) continue;
      const next = mode === 'wrap' ? wrapEntry(e, identify(spec).server_id, client, shim) : unwrapEntry(e);
      if (JSON.stringify(next) !== JSON.stringify(e)) { node[name] = next; res.wrapped.push(name); changed = true; }
    }
  }
  if (!changed) return res;
  mkdirSync(backupDir, { recursive: true });
  const backup = join(backupDir, `${sha(real).slice(0, 12)}-${Date.now()}.json`);
  copyFileSync(real, backup);
  try { chmodSync(backup, 0o600); } catch { /* windows */ }
  writeFileSync(real, JSON.stringify(doc, null, 2) + '\n');
  res.backup = backup;
  return res;
}

export const newId = () => randomUUID();
export { splitCommand };
