// Item 50: AI app and plugin inventory per device. Metadata only (names, versions, vendors, sizes): installed applications,
// IDE extensions, browser extensions with AI capabilities, CLI tools on PATH, MCP servers, local model runtimes and models,
// and AI packages in active Python and Node environments. Everything the scanner reads goes through a small `Probe` so every
// OS is tested with fixture devices. Approvals are decisions; blocking needs privileged enforcement (item 65) or MDM.
import { execFile } from 'node:child_process';
import { existsSync, readdirSync, readFileSync, statSync } from 'node:fs';
import { homedir } from 'node:os';
import { join } from 'node:path';
import type { DatabaseSync } from 'node:sqlite';
import { checkChange, type ChangeContext } from '../core/config.ts';
import type { AuditInput } from '../core/schema/audit.ts';

export const KINDS = ['app', 'ide_extension', 'browser_extension', 'cli', 'mcp_server', 'model_runtime', 'model', 'package', 'portable'] as const;
export type InventoryKind = (typeof KINDS)[number];
export type Category = 'chat' | 'coding' | 'meeting_notes' | 'writing' | 'image' | 'local_model' | 'other';
export interface Found { kind: InventoryKind; name: string; version?: string | null; path?: string | null; size?: number | null }
export interface Item { device_id: string; kind: InventoryKind; name: string; vendor: string | null; version: string | null; category: Category; ai: 'known' | 'possible'; approval: 'unreviewed' | 'approved' | 'blocked'; path: string | null; first_seen: number; last_seen: number; risk_note: string | null }

/** Known AI tools: vendor, category and a risk note. Matching is on the lower-cased name or bundle id. */
export const CATALOGUE: { re: RegExp; vendor: string; category: Category; risk?: string }[] = [
  { re: /chatgpt|openai/i, vendor: 'OpenAI', category: 'chat', risk: 'Prompts and files leave the device for OpenAI servers.' },
  { re: /claude/i, vendor: 'Anthropic', category: 'coding' },
  { re: /copilot/i, vendor: 'Microsoft / GitHub', category: 'coding', risk: 'Code context is sent to the vendor.' },
  { re: /cursor/i, vendor: 'Anysphere', category: 'coding' }, { re: /windsurf|codeium/i, vendor: 'Codeium', category: 'coding' },
  { re: /tabnine/i, vendor: 'Tabnine', category: 'coding' }, { re: /continue\.continue|continue-dev/i, vendor: 'Continue', category: 'coding' },
  { re: /aider|opencode|cline|gemini-cli|codex/i, vendor: 'Open source / vendor CLI', category: 'coding' },
  { re: /perplexity/i, vendor: 'Perplexity', category: 'chat' }, { re: /gemini|bard/i, vendor: 'Google', category: 'chat' },
  { re: /otter|fireflies|fathom|granola|tl;?dv|krisp/i, vendor: 'Meeting assistant', category: 'meeting_notes', risk: 'Records and transcribes meetings in third-party cloud.' },
  { re: /grammarly|notion ai|jasper|writesonic|quillbot/i, vendor: 'Writing assistant', category: 'writing', risk: 'Document text is sent to the vendor.' },
  { re: /midjourney|stable.?diffusion|comfyui|automatic1111|draw ?things|dall-?e/i, vendor: 'Image generation', category: 'image' },
  { re: /ollama|lm.?studio|llama\.cpp|llamafile|gpt4all|jan\.ai|koboldcpp|text-generation-webui|vllm/i, vendor: 'Local model runtime', category: 'local_model', risk: 'Models run locally; check the licence and where models were downloaded from.' },
];
const POSSIBLE = /\b(ai|gpt|llm|copilot|assistant|chatbot|genai|llama|diffusion|openai|anthropic|mistral)\b/i;
export const AI_PACKAGES = new Set(['openai', 'anthropic', 'langchain', 'langchain-core', 'langchain-openai', 'llama-index', 'llama-cpp-python', 'transformers', 'torch', 'tensorflow', 'ollama', 'litellm', 'crewai', 'autogen', 'mcp', 'google-generativeai', 'huggingface-hub', 'sentence-transformers', 'vllm', '@anthropic-ai/sdk', '@anthropic-ai/claude-code', 'ai', '@ai-sdk/openai', '@langchain/core', '@modelcontextprotocol/sdk', 'ollama-js', '@google/generative-ai', 'openai-agents']);
const AI_CLI = ['claude', 'codex', 'gemini', 'aider', 'ollama', 'llm', 'opencode', 'goose', 'cursor-agent', 'copilot', 'sgpt', 'lms', 'llamafile', 'continue'];
const AI_EXT = /copilot|codeium|tabnine|cursor|claude|gpt|openai|chatgpt|ai[- ]|[- ]ai\b|assistant|gemini|cody|continue|supermaven|blackbox|amazonq|q-developer|kite/i;

export function classify(name: string, kind: InventoryKind): { vendor: string | null; category: Category; ai: 'known' | 'possible'; risk: string | null } | null {
  const c = CATALOGUE.find((x) => x.re.test(name));
  if (c) return { vendor: c.vendor, category: c.category, ai: 'known', risk: c.risk ?? null };
  if (kind === 'model_runtime' || kind === 'model') return { vendor: null, category: 'local_model', ai: 'known', risk: null };
  if (kind === 'mcp_server') return { vendor: null, category: 'other', ai: 'known', risk: null };
  if (kind === 'package' || kind === 'cli') return { vendor: null, category: kind === 'cli' ? 'coding' : 'other', ai: 'known', risk: null };
  if ((kind === 'ide_extension' || kind === 'browser_extension') && AI_EXT.test(name)) return { vendor: null, category: 'coding', ai: 'possible', risk: null };
  if (POSSIBLE.test(name)) return { vendor: null, category: 'other', ai: 'possible', risk: null };
  return null;
}

/** Everything the scanner reads from the machine. Tests provide fixtures; production uses `hostProbe`. */
export interface Probe {
  os: 'windows' | 'macos' | 'linux'; home: string; env: Record<string, string | undefined>;
  readDir(p: string): string[]; readText(p: string, max?: number): string | null; exists(p: string): boolean; dirSize(p: string): number;
  exec(cmd: string, args: string[]): Promise<string>;
}
export const hostProbe = (os: Probe['os'] = process.platform === 'win32' ? 'windows' : process.platform === 'darwin' ? 'macos' : 'linux', home = homedir(), signal?: AbortSignal): Probe => ({
  os, home, env: process.env,
  readDir: (p) => { try { return readdirSync(p); } catch { return []; } },
  readText: (p, max = 262144) => { try { return readFileSync(p, 'utf8').slice(0, max); } catch { return null; } },
  exists: (p) => existsSync(p),
  dirSize: (p) => { let n = 0; const walk = (d: string, depth: number) => { if (depth > 6) return; for (const f of readdirSync(d, { withFileTypes: true })) { const q = join(d, f.name); try { if (f.isDirectory()) walk(q, depth + 1); else n += statSync(q).size; } catch { /* skip */ } } }; try { walk(p, 0); } catch { /* skip */ } return n; },
  exec: (cmd, args) => new Promise((res) => { execFile(cmd, args, { timeout: 15_000, maxBuffer: 8 * 1024 * 1024, windowsHide: true, signal }, (e, out) => res(e ? '' : String(out))); }),
});
const j = (...p: string[]) => p.join('/');
const jsonOf = (t: string | null) => { try { return t ? JSON.parse(t) : null; } catch { return null; } };

async function apps(p: Probe): Promise<Found[]> {
  const out: Found[] = [];
  if (p.os === 'windows') {
    for (const hive of ['HKLM\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Uninstall', 'HKLM\\SOFTWARE\\WOW6432Node\\Microsoft\\Windows\\CurrentVersion\\Uninstall', 'HKCU\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Uninstall']) {
      const txt = await p.exec('reg', ['query', hive, '/s']);
      for (const block of txt.split(/\r?\n\r?\n/)) { const n = /DisplayName\s+REG_SZ\s+(.+)/.exec(block)?.[1]?.trim(); if (n) out.push({ kind: 'app', name: n, version: /DisplayVersion\s+REG_SZ\s+(.+)/.exec(block)?.[1]?.trim() ?? null }); }
    }
    const msix = await p.exec('powershell', ['-NoProfile', '-Command', 'Get-AppxPackage | ForEach-Object { $_.Name + "|" + $_.Version }']);
    for (const l of msix.split(/\r?\n/)) { const [n, v] = l.split('|'); if (n) out.push({ kind: 'app', name: n.trim(), version: v?.trim() ?? null }); }
  } else if (p.os === 'macos') {
    for (const dir of ['/Applications', j(p.home, 'Applications')]) {
      for (const f of p.readDir(dir).filter((x) => x.endsWith('.app'))) {
        const plist = p.readText(j(dir, f, 'Contents', 'Info.plist')) ?? '';
        const id = /<key>CFBundleIdentifier<\/key>\s*<string>([^<]+)</.exec(plist)?.[1];
        out.push({ kind: 'app', name: id ? `${f.replace(/\.app$/, '')} (${id})` : f.replace(/\.app$/, ''), version: /<key>CFBundleShortVersionString<\/key>\s*<string>([^<]+)</.exec(plist)?.[1] ?? null, path: j(dir, f) });
      }
    }
  } else {
    for (const l of (await p.exec('dpkg-query', ['-W', '-f=${Package}|${Version}\\n'])).split('\n')) { const [n, v] = l.split('|'); if (n) out.push({ kind: 'app', name: n, version: v ?? null }); }
    for (const l of (await p.exec('rpm', ['-qa', '--qf', '%{NAME}|%{VERSION}\\n'])).split('\n')) { const [n, v] = l.split('|'); if (n) out.push({ kind: 'app', name: n, version: v ?? null }); }
    for (const l of (await p.exec('flatpak', ['list', '--columns=application,version'])).split('\n')) { const [n, v] = l.split('\t'); if (n) out.push({ kind: 'app', name: n.trim(), version: v?.trim() ?? null }); }
    for (const l of (await p.exec('snap', ['list'])).split('\n').slice(1)) { const [n, v] = l.trim().split(/\s+/); if (n) out.push({ kind: 'app', name: n, version: v ?? null }); }
  }
  return out;
}

function ideExtensions(p: Probe): Found[] {
  const out: Found[] = [];
  for (const root of ['.vscode/extensions', '.vscode-insiders/extensions', '.cursor/extensions', '.windsurf/extensions']) for (const d of p.readDir(j(p.home, root))) {
    const m = /^(.+?)-(\d[\w.+-]*)$/.exec(d);
    if (m && !d.startsWith('.')) out.push({ kind: 'ide_extension', name: m[1]!, version: m[2] });
  }
  const jb = p.os === 'windows' ? j(p.env.APPDATA ?? j(p.home, 'AppData/Roaming'), 'JetBrains') : p.os === 'macos' ? j(p.home, 'Library/Application Support/JetBrains') : j(p.home, '.local/share/JetBrains');
  for (const prod of p.readDir(jb)) for (const plug of p.readDir(j(jb, prod, 'plugins'))) out.push({ kind: 'ide_extension', name: `${plug} (${prod})`, version: null });
  return out;
}

function browserExtensions(p: Probe): Found[] {
  const out: Found[] = [];
  const roots = p.os === 'windows' ? [j(p.env.LOCALAPPDATA ?? j(p.home, 'AppData/Local'), 'Google/Chrome/User Data/Default/Extensions'), j(p.env.LOCALAPPDATA ?? '', 'Microsoft/Edge/User Data/Default/Extensions')]
    : p.os === 'macos' ? [j(p.home, 'Library/Application Support/Google/Chrome/Default/Extensions'), j(p.home, 'Library/Application Support/Microsoft Edge/Default/Extensions')]
    : [j(p.home, '.config/google-chrome/Default/Extensions'), j(p.home, '.config/microsoft-edge/Default/Extensions'), j(p.home, '.config/chromium/Default/Extensions')];
  for (const root of roots) for (const id of p.readDir(root)) for (const ver of p.readDir(j(root, id))) {
    const m = jsonOf(p.readText(j(root, id, ver, 'manifest.json'), 65536));
    const name = typeof m?.name === 'string' && !m.name.startsWith('__MSG_') ? m.name : id;
    out.push({ kind: 'browser_extension', name, version: m?.version ?? ver });
  }
  return out;
}

function clis(p: Probe): Found[] {
  const sep = p.os === 'windows' ? ';' : ':';
  const exts = p.os === 'windows' ? ['', '.exe', '.cmd', '.bat', '.ps1'] : [''];
  const out: Found[] = [];
  for (const dir of (p.env.PATH ?? p.env.Path ?? '').split(sep).filter(Boolean)) for (const n of AI_CLI) for (const x of exts) if (p.exists(j(dir.replace(/\\/g, '/'), n + x))) out.push({ kind: 'cli', name: n, path: j(dir, n + x) });
  return out;
}

function models(p: Probe): Found[] {
  const out: Found[] = [];
  const oll = j(p.home, '.ollama/models/manifests/registry.ollama.ai/library');
  for (const m of p.readDir(oll)) for (const tag of p.readDir(j(oll, m))) out.push({ kind: 'model', name: `ollama:${m}:${tag}`, size: null });
  if (p.exists(j(p.home, '.ollama'))) out.push({ kind: 'model_runtime', name: 'Ollama', path: j(p.home, '.ollama') });
  const lm = p.exists(j(p.home, '.cache/lm-studio/models')) ? j(p.home, '.cache/lm-studio/models') : j(p.home, '.lmstudio/models');
  for (const pub of p.readDir(lm)) for (const m of p.readDir(j(lm, pub))) out.push({ kind: 'model', name: `lm-studio:${pub}/${m}`, size: p.dirSize(j(lm, pub, m)) });
  if (p.exists(lm)) out.push({ kind: 'model_runtime', name: 'LM Studio', path: lm });
  const hf = j(p.env.HF_HOME ?? j(p.home, '.cache/huggingface'), 'hub');
  for (const d of p.readDir(hf).filter((x) => x.startsWith('models--'))) out.push({ kind: 'model', name: `huggingface:${d.slice(8).replace(/--/g, '/')}`, size: p.dirSize(j(hf, d)) });
  return out;
}

function packages(p: Probe): Found[] {
  const out: Found[] = [];
  const sp: string[] = [];
  if (p.env.VIRTUAL_ENV) for (const lib of p.readDir(j(p.env.VIRTUAL_ENV, p.os === 'windows' ? 'Lib' : 'lib'))) sp.push(j(p.env.VIRTUAL_ENV, p.os === 'windows' ? 'Lib' : 'lib', lib, 'site-packages'));
  if (p.env.VIRTUAL_ENV && p.os === 'windows') sp.push(j(p.env.VIRTUAL_ENV, 'Lib/site-packages'));
  for (const lib of p.readDir(j(p.home, '.local/lib'))) sp.push(j(p.home, '.local/lib', lib, 'site-packages'));
  for (const dir of sp) for (const d of p.readDir(dir)) { const m = /^(.+?)-(\d[\w.]*)\.dist-info$/.exec(d); if (m && AI_PACKAGES.has(m[1]!.toLowerCase().replace(/_/g, '-'))) out.push({ kind: 'package', name: `py:${m[1]!.replace(/_/g, '-')}`, version: m[2] }); }
  const npm = p.env.npm_config_prefix ? j(p.env.npm_config_prefix, p.os === 'windows' ? 'node_modules' : 'lib/node_modules') : j(p.home, p.os === 'windows' ? 'AppData/Roaming/npm/node_modules' : '.npm-global/lib/node_modules');
  for (const d of p.readDir(npm)) {
    const names = d.startsWith('@') ? p.readDir(j(npm, d)).map((x) => `${d}/${x}`) : [d];
    for (const n of names) if (AI_PACKAGES.has(n)) out.push({ kind: 'package', name: `npm:${n}`, version: jsonOf(p.readText(j(npm, n, 'package.json'), 65536))?.version ?? null });
  }
  return out;
}

/** Runs every source. A source that fails is skipped (reported in `errors`), never fatal. */
export async function scan(p: Probe, extra: Found[] = []): Promise<{ found: Found[]; errors: string[] }> {
  const errors: string[] = [];
  const found: Found[] = [...extra];
  const run = async (name: string, fn: () => Promise<Found[]> | Found[]) => { try { found.push(...(await fn())); } catch (e) { errors.push(`${name}: ${(e as Error).message}`); } };
  await run('apps', () => apps(p)); await run('ide', () => ideExtensions(p)); await run('browser', () => browserExtensions(p));
  await run('cli', () => clis(p)); await run('models', () => models(p)); await run('packages', () => packages(p));
  return { found, errors };
}

export interface InventoryHost { db: () => DatabaseSync; deviceId: string; now: () => number; probe: () => Probe; extra: () => Found[]; audit: (a: AuditInput) => unknown; stopped?: () => boolean }
export class InventoryService {
  private h: InventoryHost;
  constructor(h: InventoryHost) { this.h = h; }

  /** Scans this device and upserts AI-relevant items; items that disappeared keep their last_seen. */
  async scanDevice(): Promise<{ items: number; errors: string[] }> {
    const { found, errors } = await scan(this.h.probe(), this.h.extra());
    // a scan cut short by shutdown (its commands were killed) records nothing: the store is about to close
    if (this.h.stopped?.()) return { items: 0, errors: [...errors, 'stopped'] };
    const now = this.h.now(); const db = this.h.db(); let n = 0;
    const up = db.prepare(`INSERT INTO wse_inventory_items (device_id,kind,name,vendor,version,category,ai,approval,path,first_seen,last_seen) VALUES (?,?,?,?,?,?,?,'unreviewed',?,?,?)
      ON CONFLICT(device_id,kind,name) DO UPDATE SET version=excluded.version, vendor=COALESCE(excluded.vendor, wse_inventory_items.vendor), category=excluded.category, ai=excluded.ai, path=COALESCE(excluded.path, wse_inventory_items.path), last_seen=excluded.last_seen`);
    for (const f of found) {
      const c = classify(f.name, f.kind);
      if (!c) continue;
      up.run(this.h.deviceId, f.kind, f.name.slice(0, 300), c.vendor, f.version ?? null, c.category, c.ai, f.path ?? null, now, now); n++;
    }
    return { items: n, errors };
  }

  list(q: { kind?: string; approved?: string; device_id?: string } = {}): Item[] {
    const w: string[] = []; const a: string[] = [];
    if (q.kind) { w.push('kind = ?'); a.push(q.kind); }
    if (q.approved) { w.push('approval = ?'); a.push(q.approved === 'true' ? 'approved' : q.approved === 'false' ? 'unreviewed' : q.approved); }
    if (q.device_id) { w.push('device_id = ?'); a.push(q.device_id); }
    return (this.h.db().prepare(`SELECT * FROM wse_inventory_items ${w.length ? `WHERE ${w.join(' AND ')}` : ''} ORDER BY ai, kind, name LIMIT 5000`).all(...a) as any[]).map((r) => ({ ...r, risk_note: CATALOGUE.find((c) => c.re.test(r.name))?.risk ?? null }));
  }

  /** Shadow AI: unapproved items grouped by device. Users resolve from the device owner on the fleet server. */
  shadow() {
    const by = new Map<string, Item[]>();
    for (const i of this.list().filter((x) => x.approval !== 'approved' && x.ai === 'known' && x.kind !== 'package')) by.set(i.device_id, [...(by.get(i.device_id) ?? []), i]);
    return [...by].map(([device_id, items]) => ({ device_id, count: items.length, items }));
  }

  setApproval(deviceId: string, kind: InventoryKind, name: string, approval: 'approved' | 'blocked' | 'unreviewed', ctx: ChangeContext) {
    const cur = this.h.db().prepare('SELECT approval FROM wse_inventory_items WHERE device_id = ? AND kind = ? AND name = ?').get(deviceId, kind, name) as { approval: string } | undefined;
    if (!cur) throw new Error('inventory item not found');
    // moving from blocked to approved, or clearing a block, loosens a control
    checkChange(ctx, cur.approval === 'blocked' && approval !== 'blocked' ? [`unblock ${name}`] : []);
    this.h.audit({ actor: ctx.actor, action: `inventory.${approval}`, category: 'policy', target: `${kind}:${name}`, subject: deviceId, before: { approval: cur.approval }, after: { approval }, reason: ctx.reason ?? null });
    this.h.db().prepare('UPDATE wse_inventory_items SET approval = ? WHERE device_id = ? AND kind = ? AND name = ?').run(approval, deviceId, kind, name);
    return { approval, enforced: false, note: approval === 'blocked' ? 'Recorded. Enforcing a block needs privileged enforcement (item 65) or MDM.' : null };
  }
}
