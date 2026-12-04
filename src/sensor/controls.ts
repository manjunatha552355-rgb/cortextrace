// Endpoint control decisions (items 65, 66, 68, 74): application allowlisting, removable media, DLP, work-profile scope.
// Pure functions. The sensor applies the same rules natively from the signed bundle (sensor/core/src/rules.rs); this is
// the reference the engine uses for audit-mode reporting, previews and tests. No rule here ever reads file content.
import type { DataClass } from '../core/schema.ts';

const norm = (s: string) => s.replace(/\\/g, '/').toLowerCase();
/** `*` matches within one path segment, `**` across segments. */
export function globMatch(pattern: string, path: string): boolean {
  const re = norm(pattern).replace(/[.+^${}()|[\]]/g, '\\$&').replace(/\*\*/g, '\u0000').replace(/\*/g, '[^/]*').replace(/\u0000/g, '.*').replace(/\?/g, '[^/]');
  return new RegExp(`^${re}$`).test(norm(path));
}

// ---------- 65. application allowlisting ----------
export type AppMode = 'audit' | 'block' | 'allow_only';
export interface AppRule { rule_id: string; match_type: 'hash' | 'signer' | 'path' | 'bundle_id' | 'package' | 'category'; value: string; action: 'allow' | 'block' | 'audit'; expires_at: number | null }
export interface Launch { sha256: string | null; signer: string | null; path: string; bundle_id?: string | null; package?: string | null; category?: string | null; os_component?: boolean }
export interface LaunchDecision { action: 'allowed' | 'audited' | 'blocked'; rule_id: string | null; would_block: boolean; effective_mode: AppMode; reason: string }
/** allow-only mode needs this much audit history first (spec item 65) */
export const ALLOW_ONLY_MIN_AUDIT_MS = 7 * 86_400_000;

const appMatches = (r: AppRule, l: Launch) => {
  const v = r.value.toLowerCase();
  switch (r.match_type) {
    case 'hash': return l.sha256?.toLowerCase() === v;
    case 'signer': return l.signer?.toLowerCase() === v;
    case 'path': return globMatch(r.value, l.path);
    case 'bundle_id': return l.bundle_id?.toLowerCase() === v;
    case 'package': return l.package?.toLowerCase() === v;
    case 'category': return l.category?.toLowerCase() === v;
  }
};

/**
 * Decides one launch. Signed OS components always run. A matching block rule beats an allow rule. Audit mode never
 * blocks (it reports would_block). Allow-only falls back to audit until `auditSince` is at least 7 days old.
 */
export function decideLaunch(l: Launch, rules: readonly AppRule[], mode: AppMode, now: number, auditSince: number | null): LaunchDecision {
  const live = rules.filter((r) => r.expires_at === null || r.expires_at > now);
  const effective: AppMode = mode === 'allow_only' && (auditSince === null || now - auditSince < ALLOW_ONLY_MIN_AUDIT_MS) ? 'audit' : mode;
  if (l.os_component) return { action: 'allowed', rule_id: null, would_block: false, effective_mode: effective, reason: 'operating system component' };
  const block = live.find((r) => r.action === 'block' && appMatches(r, l));
  const allow = live.find((r) => r.action === 'allow' && appMatches(r, l));
  const wouldBlock = !!block || (mode === 'allow_only' && !allow);
  const rule_id = block?.rule_id ?? allow?.rule_id ?? null;
  if (!wouldBlock) return { action: 'allowed', rule_id, would_block: false, effective_mode: effective, reason: allow ? 'allowed by rule' : 'no rule matched' };
  if (effective === 'audit') return { action: 'audited', rule_id, would_block: true, effective_mode: effective, reason: mode === 'allow_only' ? 'allow-only audit period has not finished' : 'audit mode: would have been blocked' };
  return { action: 'blocked', rule_id, would_block: true, effective_mode: effective, reason: block ? `blocked by rule ${block.rule_id}` : 'not on the allow list' };
}

// ---------- 66. removable media ----------
export type DeviceClass = 'mass_storage' | 'mtp' | 'bluetooth' | 'thunderbolt' | 'hid' | 'other';
export type UsbMode = 'allow' | 'read_only' | 'block' | 'encrypted_only';
export interface DeviceRule { rule_id: string; device_class: DeviceClass; mode: UsbMode; vendor_id?: string | null; product_id?: string | null; serial?: string | null; expires_at?: number | null }
export interface DeviceInfo { device_class: DeviceClass; vendor_id: string | null; product_id: string | null; serial: string | null; encrypted: boolean }
export interface DeviceDecision { mode: 'allow' | 'read_only' | 'block'; rule_id: string | null; reason: string }

/**
 * Most specific live rule wins (serial, then vendor+product, then class). HID devices are never touched by a
 * mass-storage or other class rule: only an explicit hid rule applies (HID-injection opt-in). Without a rule the
 * class default applies (`defaults`, for example mass_storage: read_only on managed groups that enable it).
 */
export function decideDevice(d: DeviceInfo, rules: readonly DeviceRule[], now: number, defaults: Partial<Record<DeviceClass, UsbMode>> = {}): DeviceDecision {
  const live = rules.filter((r) => r.device_class === d.device_class && (r.expires_at == null || r.expires_at > now));
  const spec = (r: DeviceRule) => (r.serial ? (r.serial === d.serial ? 3 : -1) : r.vendor_id ? (r.vendor_id === d.vendor_id && (!r.product_id || r.product_id === d.product_id) ? 2 : -1) : 1);
  const best = live.filter((r) => spec(r) > 0).sort((a, b) => spec(b) - spec(a))[0];
  const mode: UsbMode = best?.mode ?? defaults[d.device_class] ?? 'allow';
  const rule_id = best?.rule_id ?? null;
  if (mode === 'encrypted_only') return d.encrypted ? { mode: 'allow', rule_id, reason: 'encrypted media allowed' } : { mode: 'block', rule_id, reason: 'only encrypted media is allowed' };
  return { mode, rule_id, reason: best ? `rule ${best.rule_id}` : defaults[d.device_class] ? 'class default' : 'no rule' };
}

// ---------- 68. data loss prevention ----------
export const DLP_CHANNELS = ['removable_media', 'cloud_sync', 'browser_upload', 'clipboard', 'print', 'screen_capture', 'email_attachment', 'agent_egress'] as const;
export type DlpChannel = (typeof DLP_CHANNELS)[number];
export type DlpAction = 'allow' | 'warn' | 'block' | 'log';
export interface DlpRule { rule_id: string; channels: DlpChannel[]; classifications: DataClass[]; destinations?: string[]; action: DlpAction; /** needs file content: ignored unless content inspection is on */ needs_content?: boolean }
export interface DlpInput { channel: DlpChannel; classification: DataClass | null; destination: string | null; size: number; encrypted_archive?: boolean; content_hit?: boolean }
export interface DlpDecision { action: DlpAction; rule_id: string | null; inspected_bytes: number; partial: boolean; notice: string | null; justification_required: boolean }
export const DLP_INSPECT_LIMIT = 20 * 1024 * 1024;
/** public AI chat sites: pasting or uploading confidential content here is the AI-specific rule of item 68 */
export const PUBLIC_AI_CHAT_HOSTS = ['chat.openai.com', 'chatgpt.com', 'claude.ai', 'gemini.google.com', 'copilot.microsoft.com', 'perplexity.ai', 'grok.com', 'chat.deepseek.com', 'poe.com'];
const RANK: Record<DlpAction, number> = { allow: 0, log: 1, warn: 2, block: 3 };
const isClassed = (c: DataClass | null) => c === 'confidential' || c === 'restricted';
const hostOf = (d: string | null) => (d ?? '').toLowerCase().replace(/^https?:\/\//, '').split(/[/:?#]/)[0] ?? '';

export interface DlpOptions { contentInspection: boolean; approvedAi?: string | null; aiAction?: DlpAction }

/** Strictest matching rule wins. Content-needing rules never fire while content inspection is off; labels and metadata still do. */
export function decideDlp(i: DlpInput, rules: readonly DlpRule[], o: DlpOptions): DlpDecision {
  const inspected = o.contentInspection ? Math.min(i.size, DLP_INSPECT_LIMIT) : 0;
  let best: { action: DlpAction; rule_id: string | null } = { action: 'allow', rule_id: null };
  const consider = (action: DlpAction, rule_id: string) => { if (RANK[action] > RANK[best.action]) best = { action, rule_id }; };
  for (const r of rules) {
    if (!r.channels.includes(i.channel) || (r.needs_content && (!o.contentInspection || !i.content_hit))) continue;
    if (i.classification && !r.classifications.includes(i.classification)) continue;
    if (!i.classification && !r.needs_content) continue;
    if (r.destinations?.length && !r.destinations.some((p) => globMatch(p, hostOf(i.destination)))) continue;
    consider(r.action, r.rule_id);
  }
  const host = hostOf(i.destination);
  const ai = (i.channel === 'clipboard' || i.channel === 'browser_upload') && PUBLIC_AI_CHAT_HOSTS.some((h) => host === h || host.endsWith(`.${h}`));
  if (ai && isClassed(i.classification)) consider(o.aiAction ?? 'block', 'dlp.public-ai-chat');
  if (i.encrypted_archive && RANK[best.action] < RANK.warn) consider('warn', 'dlp.encrypted-archive'); // cannot inspect: policy decides, warn by default
  const notice = best.action === 'block' || best.action === 'warn'
    ? `This ${i.classification ?? 'file'} content ${best.action === 'block' ? 'is blocked from' : 'needs a reason before it goes to'} ${host || 'this destination'}.${ai && o.approvedAi ? ` Use ${o.approvedAi} instead.` : ''}`
    : null;
  return { action: best.action, rule_id: best.rule_id, inspected_bytes: inspected, partial: o.contentInspection && i.size > DLP_INSPECT_LIMIT, notice, justification_required: best.action === 'warn' };
}

// ---------- 74. work-profile scope ----------
export interface WorkScope { folders: string[]; repos: string[]; browser_profile: string | null; apps: string[] }
export interface ScopeContext { repo_remote?: string | null; browser_profile?: string | null; exe?: string | null }
/**
 * Work-profile mode (item 74): decides on the device, before anything is recorded, whether an event is in scope.
 * Only company folders, company repos (by remote), the company browser profile and listed apps are visible;
 * everything else (personal folders, other profiles, unrelated processes, inventory) is dropped.
 */
export function inWorkScope(body: Record<string, unknown>, scope: WorkScope, ctx: ScopeContext = {}): boolean {
  if (ctx.repo_remote && scope.repos.some((r) => norm(r) === norm(ctx.repo_remote!))) return true;
  if (ctx.browser_profile && scope.browser_profile && ctx.browser_profile === scope.browser_profile) return true;
  const path = [body.path, body.new_path, body.cwd].find((p) => typeof p === 'string') as string | undefined;
  if (path && scope.folders.some((f) => norm(path) === norm(f) || norm(path).startsWith(`${norm(f).replace(/\/$/, '')}/`))) return true;
  const exe = String(ctx.exe ?? body.exe ?? '');
  if (exe && scope.apps.some((a) => norm(a) === norm(exe))) return true;
  return false; // personal folders, other profiles, unrelated processes and inventory are never collected
}
