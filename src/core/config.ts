import { readFileSync, writeFileSync, renameSync, mkdirSync, existsSync, chmodSync } from 'node:fs';
import { join, dirname } from 'node:path';
import { z } from 'zod';
import { SEVERITIES, EVENT_TYPES, RISK_DIMENSIONS } from './schema.ts';

const conditionSchema = z.object({
  field: z.string().min(1).max(200),
  op: z.enum(['equals', 'contains', 'matches', 'glob', 'in', 'not_in', 'gt', 'lt', 'exists']),
  value: z.unknown().optional(),
});

export const policySchema = z.object({
  id: z.string().min(1).max(64).regex(/^[a-z0-9._-]+$/),
  name: z.string().min(1).max(200),
  description: z.string().max(2000).default(''),
  enabled: z.boolean().default(true),
  mode: z.enum(['observe', 'alert', 'require_approval']).default('alert'),
  event_types: z.array(z.enum(EVENT_TYPES)).min(1),
  agent_types: z.array(z.string()).default([]),
  conditions: z.array(conditionSchema).min(1),
  severity: z.enum(SEVERITIES).default('MEDIUM'),
  dimension: z.enum(RISK_DIMENSIONS).default('policy'),
  recommended_action: z.string().max(500).default('Review the event and confirm the agent was expected to do this.'),
});
export type Policy = z.infer<typeof policySchema>;
export type Condition = z.infer<typeof conditionSchema>;

export const customAgentSchema = z.object({
  id: z.string().min(1).max(64).regex(/^[a-z0-9._-]+$/),
  name: z.string().min(1).max(120),
  process_names: z.array(z.string().max(200)).default([]),
  command_line_regex: z.string().max(500).optional(),
  config_paths: z.array(z.string().max(1024)).default([]),
  telemetry: z.array(z.enum(['process', 'hook', 'otlp', 'api'])).default(['process']),
  event_mappings: z.record(z.string(), z.enum(EVENT_TYPES)).default({}),
  capabilities: z.array(z.string().max(64)).default([]),
  policies: z.array(policySchema).default([]),
});
export type CustomAgentDef = z.infer<typeof customAgentSchema>;

export const configSchema = z.object({
  version: z.literal(1).default(1),
  monitoring: z.object({
    paused: z.boolean().default(false),
    process: z.object({ enabled: z.boolean().default(true), interval_ms: z.number().int().min(1000).max(600000).default(5000) }).prefault({}),
    network: z.object({ enabled: z.boolean().default(true), interval_ms: z.number().int().min(2000).max(600000).default(10000) }).prefault({}),
    filesystem: z.object({
      enabled: z.boolean().default(true),
      max_workspaces: z.number().int().min(0).max(128).default(16),
      ignore: z.array(z.string()).default(['node_modules', '.git', 'dist', 'build', '.next', 'target', '__pycache__', '.venv']),
    }).prefault({}),
    otlp: z.object({ enabled: z.boolean().default(true), port: z.number().int().min(1024).max(65535).default(4318) }).prefault({}),
    discovery_interval_ms: z.number().int().min(10000).default(60000),
  }).prefault({}),
  api: z.object({
    port: z.number().int().min(1024).max(65535).default(47631),
    rate_limit_per_sec: z.number().int().min(1).max(10000).default(500),
    /** loopback TCP listener; turn off to accept hooks and SDKs on the user-only socket / named pipe only */
    tcp_enabled: z.boolean().default(true),
    socket_enabled: z.boolean().default(true),
    /** GET routes for headless and CLI users; locked-down setups turn them off */
    read_enabled: z.boolean().default(true),
  }).prefault({}),
  audit: z.object({
    anchor_interval_s: z.number().int().min(10).max(3600).default(300),
    retention_years: z.number().int().min(1).max(100).default(7),
    /** off-device anchor receiver (anchor-receiver/); null keeps anchors local only */
    remote_anchor_url: z.string().url().nullable().default(null),
    remote_anchor_token_file: z.string().max(1024).nullable().default(null),
    /**
     * SHA-256 fingerprint (hex, DER SubjectPublicKeyInfo) of the receiver's signing key, printed at provisioning.
     * Mandatory whenever remote_anchor_url is set; the key is never fetched and trusted at verify time, and a new key is
     * accepted only through a rotation record signed by an already-trusted key.
     */
    remote_anchor_key_sha256: z.string().regex(/^[0-9a-f]{64}$/).nullable().default(null),
  }).prefault({}),
  privacy: z.object({
    prompts: z.enum(['metadata', 'redacted', 'full']).default('metadata'),
    tool_output: z.enum(['metadata', 'redacted']).default('metadata'),
    command_lines: z.enum(['redacted', 'metadata']).default('redacted'),
    custom_patterns: z.array(z.object({ label: z.string(), regex: z.string() })).default([]),
  }).prefault({}),
  retention: z.object({
    days: z.number().int().min(1).max(3650).default(30),
    max_events: z.number().int().min(10000).default(5_000_000),
  }).prefault({}),
  risk: z.object({
    thresholds: z.object({
      low: z.number().min(0).max(100).default(15),
      medium: z.number().min(0).max(100).default(40),
      high: z.number().min(0).max(100).default(65),
      critical: z.number().min(0).max(100).default(85),
    }).prefault({}),
  }).prefault({}),
  alerts: z.object({
    min_severity: z.enum(SEVERITIES).default('MEDIUM'),
    desktop_notifications: z.boolean().default(true),
    notify_min_severity: z.enum(SEVERITIES).default('HIGH'),
    dedup_window_sec: z.number().int().min(0).default(600),
    webhook_url: z.string().url().nullable().default(null),
    suppressions: z.array(z.object({ rule_id: z.string(), agent_type: z.string().optional(), until: z.number().optional() })).default([]),
  }).prefault({}),
  detection: z.object({
    mass_file_threshold: z.number().int().min(5).default(60),
    mass_file_window_sec: z.number().int().min(5).default(60),
    anomaly_z: z.number().min(1).default(4),
    network_allowlist: z.array(z.string()).default([
      '*.anthropic.com', '*.openai.com', '*.githubcopilot.com', '*.github.com', 'github.com', '*.githubusercontent.com',
      '*.cursor.sh', '*.cursor.com', '*.googleapis.com', '*.npmjs.org', 'registry.npmjs.org', 'pypi.org', '*.pythonhosted.org',
      '127.0.0.1', '::1', 'localhost',
    ]),
    known_mcp_servers: z.array(z.string()).default([]),
    disabled_rules: z.array(z.string()).default([]),
  }).prefault({}),
  export: z.object({
    otlp_endpoint: z.string().url().nullable().default(null),
    otlp_headers: z.record(z.string(), z.string()).default({}),
  }).prefault({}),
  policies: z.array(policySchema).default([]),
  custom_agents: z.array(customAgentSchema).default([]),
  ui: z.object({
    theme: z.enum(['system', 'light', 'dark']).default('system'),
    start_on_login: z.boolean().default(false),
    onboarded: z.boolean().default(false),
    minimize_to_tray: z.boolean().default(true),
  }).prefault({}),
});
export type Config = z.infer<typeof configSchema>;

export const defaultConfig = (): Config => configSchema.parse({});

const same = (a: unknown, b: unknown) => JSON.stringify(a) === JSON.stringify(b);
const addsTo = (a: unknown[], b: unknown[]) => b.some((v) => !a.some((u) => same(u, v)));
const PROMPT_LEVELS = ['metadata', 'redacted', 'full'];

/**
 * Changes that weaken protection or privacy (principle 5). Each needs the admin role and a reason, and is audited
 * under category `protection`. Returns human-readable descriptions; empty when the change is not weakening.
 */
export function weakenings(a: Config, b: Config): string[] {
  const w: string[] = [];
  if (!a.monitoring.paused && b.monitoring.paused) w.push('pause monitoring');
  for (const k of ['process', 'network', 'filesystem', 'otlp'] as const) if (a.monitoring[k].enabled && !b.monitoring[k].enabled) w.push(`turn off ${k} monitoring`);
  if (PROMPT_LEVELS.indexOf(b.privacy.prompts) > PROMPT_LEVELS.indexOf(a.privacy.prompts)) w.push('store more prompt text');
  if (a.privacy.tool_output === 'metadata' && b.privacy.tool_output === 'redacted') w.push('store tool output');
  if (addsTo(b.privacy.custom_patterns, a.privacy.custom_patterns)) w.push('remove redaction patterns');
  if (addsTo(a.detection.disabled_rules, b.detection.disabled_rules)) w.push('disable detection rules');
  if (addsTo(a.detection.network_allowlist, b.detection.network_allowlist)) w.push('widen the network allowlist');
  if (addsTo(a.detection.known_mcp_servers, b.detection.known_mcp_servers)) w.push('trust more MCP servers');
  if (addsTo(a.alerts.suppressions, b.alerts.suppressions)) w.push('suppress alerts');
  if (SEVERITIES.indexOf(b.alerts.min_severity) > SEVERITIES.indexOf(a.alerts.min_severity)) w.push('raise the alert threshold');
  if (b.retention.days < a.retention.days || b.retention.max_events < a.retention.max_events) w.push('delete evidence sooner');
  const enabled = (c: Config) => c.policies.filter((p) => p.enabled).map((p) => p.id);
  if (enabled(a).some((id) => !enabled(b).includes(id))) w.push('disable or remove policies');
  if (!a.api.tcp_enabled && b.api.tcp_enabled) w.push('open the TCP API');
  if (!a.api.read_enabled && b.api.read_enabled) w.push('enable the read API');
  if (b.audit.anchor_interval_s > a.audit.anchor_interval_s) w.push('anchor the audit log less often');
  if (a.audit.remote_anchor_url && !same(
    [a.audit.remote_anchor_url, a.audit.remote_anchor_token_file, a.audit.remote_anchor_key_sha256],
    [b.audit.remote_anchor_url, b.audit.remote_anchor_token_file, b.audit.remote_anchor_key_sha256],
  )) w.push('change or remove the remote audit anchor');
  if (b.alerts.webhook_url && b.alerts.webhook_url !== a.alerts.webhook_url) w.push('send alerts to a new destination');
  if (b.export.otlp_endpoint && b.export.otlp_endpoint !== a.export.otlp_endpoint) w.push('export events to a new destination');
  return w;
}

export interface ChangeActor { type: 'user' | 'device' | 'system'; id: string; role: string | null; via: string }
export interface ChangeContext { actor: ChangeActor; reason?: string | null }
export const SYSTEM_CHANGE: ChangeContext = { actor: { type: 'system', id: 'cortextrace', role: null, via: 'engine' } };

/** Thrown when a weakening change lacks the role or reason it needs. `code` crosses IPC as the message prefix. */
export class ChangeRefused extends Error {
  readonly code: 'reason_required' | 'admin_required';
  readonly weakenings: string[];
  constructor(code: 'reason_required' | 'admin_required', weakenings: string[]) {
    super(`${code}: ${code === 'admin_required' ? 'only an admin can' : 'a reason is required to'} ${weakenings.join(', ')}`);
    this.code = code;
    this.weakenings = weakenings;
  }
}

/** Human actions must justify weakening changes; in-process system changes are trusted code and are still audited. */
export function checkChange(ctx: ChangeContext, w: string[]) {
  if (!w.length || ctx.actor.type === 'system') return;
  if (ctx.actor.role !== 'admin') throw new ChangeRefused('admin_required', w);
  if (!ctx.reason?.trim()) throw new ChangeRefused('reason_required', w);
}

/** Cross-field rules that the per-field schema cannot express. Enforced on every update; a hand-edited file is reported by the engine. */
export function configProblems(c: Config): string[] {
  const p: string[] = [];
  if (c.audit.remote_anchor_url && (!c.audit.remote_anchor_token_file || !c.audit.remote_anchor_key_sha256)) {
    p.push('audit.remote_anchor_url requires audit.remote_anchor_token_file and audit.remote_anchor_key_sha256 (the key fingerprint printed at provisioning); set those first');
  }
  return p;
}
function checkInvariants(c: Config) {
  const p = configProblems(c);
  if (p.length) throw new Error(p.join('; '));
}

export class ConfigStore {
  readonly path: string;
  current: Config;
  lastError: string | null = null;
  private listeners = new Set<(c: Config) => void>();
  /** set by the engine: writes the audit entry for every applied change */
  onAudit: ((before: Config, after: Config, ctx: ChangeContext, weakenings: string[]) => void) | null = null;

  constructor(dataDir: string) {
    this.path = join(dataDir, 'config.json');
    this.current = this.load();
  }

  private load(): Config {
    if (!existsSync(this.path)) return defaultConfig();
    try {
      return configSchema.parse(JSON.parse(readFileSync(this.path, 'utf8')));
    } catch (e) {
      // Keep running with defaults; never silently overwrite the user's broken file.
      this.lastError = `config.json invalid, using defaults: ${(e as Error).message}`;
      return defaultConfig();
    }
  }

  update(patch: unknown, ctx: ChangeContext = SYSTEM_CHANGE): Config {
    const merged = deepMerge(this.current, patch);
    const next = configSchema.parse(merged);
    const before = this.current;
    const w = weakenings(before, next);
    checkChange(ctx, w);
    checkInvariants(next);
    // Evidence first: if the audit write fails, the change is not applied.
    if (!same(before, next)) this.onAudit?.(before, next, ctx, w);
    mkdirSync(dirname(this.path), { recursive: true });
    const tmp = `${this.path}.tmp`;
    writeFileSync(tmp, JSON.stringify(next, null, 2), { mode: 0o600 });
    renameSync(tmp, this.path);
    try { chmodSync(this.path, 0o600); } catch { /* not supported on all filesystems */ }
    this.current = next;
    this.lastError = null;
    for (const l of this.listeners) l(next);
    return next;
  }

  onChange(fn: (c: Config) => void) {
    this.listeners.add(fn);
    return () => this.listeners.delete(fn);
  }
}

export function deepMerge(base: unknown, patch: unknown): unknown {
  if (patch === undefined) return base;
  if (Array.isArray(patch) || patch === null || typeof patch !== 'object') return patch;
  if (!base || typeof base !== 'object' || Array.isArray(base)) return patch;
  const out: Record<string, unknown> = { ...(base as Record<string, unknown>) };
  for (const [k, v] of Object.entries(patch)) {
    if (k === '__proto__' || k === 'constructor' || k === 'prototype') continue;
    out[k] = deepMerge(out[k], v);
  }
  return out;
}
