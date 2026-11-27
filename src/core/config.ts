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

export const GATE_MODES = ['observe', 'ask_on_risky', 'enforce'] as const;
const GATE_RANK = { observe: 0, ask_on_risky: 1, enforce: 2 } as const;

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
  /** Milestone feature flags: M2a ships enabled, but every new behaviour still starts in its least intrusive mode. */
  features: z.object({
    gate: z.boolean().default(true),
    egress: z.boolean().default(true),
  }).prefault({}),
  gate: z.object({
    /**
     * observe: decisions are computed and recorded, nothing is held or blocked (v0.1 behaviour; v1 require_approval
     * policies still ask through the agent's own prompt). ask_on_risky: risky actions with HIGH or CRITICAL findings are
     * held for a human. enforce: CRITICAL findings are denied, HIGH and MEDIUM risky findings are held.
     * Enforce-mode gate policies apply in every mode.
     */
    mode: z.enum(GATE_MODES).default('observe'),
    agent_modes: z.record(z.string().max(64), z.enum(GATE_MODES)).default({}),
    timeout_s: z.number().int().min(5).max(600).default(120),
    default_on_timeout: z.enum(['deny', 'allow']).default('deny'),
    fail_mode: z.enum(['closed_for_risky', 'open']).default('closed_for_risky'),
    cache_hours: z.number().min(0).max(24).default(8),
    fatigue_max_asks: z.number().int().min(1).max(100).default(5),
    fatigue_window_s: z.number().int().min(10).max(3600).default(60),
  }).prefault({}),
  approvals: z.object({
    /** personal mode: the device owner is the only approver ("all"). CRITICAL still needs a reason and a second confirmation. */
    self_approval: z.enum(['all', 'low_only', 'none']).default('all'),
    require_reason: z.boolean().default(true),
  }).prefault({}),
  kill: z.object({
    grace_s: z.number().int().min(0).max(60).default(5),
    respawn_block_min: z.number().int().min(0).max(1440).default(15),
  }).prefault({}),
  policy: z.object({
    /** where policy files are authored and linted; they are never loaded live from here (D5) */
    dir: z.string().max(1024).nullable().default(null),
    require_signature: z.boolean().default(false),
  }).prefault({}),
  egress: z.object({
    port: z.number().int().min(1024).max(65535).default(47633),
    mode: z.enum(['learn', 'enforce']).default('learn'),
    learn_days: z.number().int().min(1).max(90).default(7),
    learn_started_at: z.number().int().nullable().default(null),
    block_doh: z.boolean().default(true),
  }).prefault({}),
  // ---------- WS-G: advanced detection (items 30, 37, 38, 39, 41, 43, 44, 46) ----------
  anomaly: z.object({
    enabled: z.boolean().default(true),
    min_days: z.number().int().min(1).max(90).default(7),
    min_sessions: z.number().int().min(1).max(10_000).default(50),
    sensitivity: z.enum(['low', 'medium', 'high']).default('medium'),
    max_new_values_per_day: z.number().int().min(1).max(1000).default(25),
  }).prefault({}),
  canaries: z.object({
    /** personal default off; fleet bundles turn it on for managed devices */
    enabled: z.boolean().default(false),
    auto_kill: z.boolean().default(true),
    /** where decoys are placed; ~ is the user's home */
    locations: z.array(z.string().max(1024)).max(32).default(['~/Documents']),
    url_domain: z.string().max(200).regex(/^[a-z0-9.-]+$/).default('canary.invalid'),
    /** processes whose reads of a decoy are indexing or backup, not an attack */
    indexer_allowlist: z.array(z.string().max(100)).default(['mds', 'mds_stores', 'mdworker', 'mdworker_shared', 'searchindexer', 'searchprotocolhost', 'searchfilterhost', 'backupd', 'tracker-miner-fs-3', 'baloo_file', 'onedrive', 'dropbox']),
  }).prefault({}),
  sandbox: z.object({
    default_profile: z.enum(['relaxed', 'standard', 'strict']).default('standard'),
    force_for: z.array(z.enum(['unsigned', 'new', 'threat_intel'])).default(['unsigned', 'threat_intel']),
  }).prefault({}),
  cost: z.object({
    /** USD per million tokens */
    price_table: z.record(z.string().max(100), z.object({ input: z.number().nonnegative(), output: z.number().nonnegative(), cached_input: z.number().nonnegative().optional() })).default({}),
    loop_repeat_threshold: z.number().int().min(2).max(1000).default(20),
    loop_window_s: z.number().int().min(10).max(3600).default(300),
    retry_threshold: z.number().int().min(2).max(1000).default(10),
    token_rate_factor: z.number().min(1.5).max(100).default(5),
    max_unattended_min: z.number().int().min(5).max(7 * 24 * 60).default(240),
    pause_on_runaway: z.boolean().default(true),
  }).prefault({}),
  browser: z.object({
    sensitive_domains: z.array(z.string().max(253)).max(2000).default([]),
    block_automation_on_sensitive: z.boolean().default(true),
  }).prefault({}),
  rollback: z.object({
    /** content snapshots are opt-in: per workspace, or every watched workspace when enabled by policy */
    enabled: z.boolean().default(false),
    workspaces: z.array(z.string().max(1024)).max(256).default([]),
    max_bytes_per_session: z.number().int().min(1024 * 1024).default(2 * 1024 ** 3),
    max_file_bytes: z.number().int().min(1024).default(50 * 1024 ** 2),
    retention_days: z.number().int().min(1).max(90).default(7),
    auto_on_kill: z.enum(['ask', 'always', 'never']).default('ask'),
    auto_on_critical: z.boolean().default(false),
  }).prefault({}),
  replay: z.object({
    content_level: z.enum(['metadata', 'redacted_content', 'full_content']).default('metadata'),
    content_retention_days: z.number().int().min(1).max(365).default(30),
  }).prefault({}),
  mode: z.object({
    air_gapped: z.boolean().default(false),
    /** hosts the engine may reach in air-gapped mode (internal fleet server, NTP, TSA, WORM) */
    internal_hosts: z.array(z.string().max(253)).max(200).default([]),
  }).prefault({}),
  offline: z.object({
    /** Ed25519 keys pinned at install that sign offline bundles: base64 DER SubjectPublicKeyInfo */
    trusted_keys: z.array(z.object({ key_id: z.string().min(1).max(128).regex(/^[A-Za-z0-9._:-]+$/), public_key: z.string().max(200) })).max(16).default([]),
  }).prefault({}),
  ui: z.object({
    theme: z.enum(['system', 'light', 'dark']).default('system'),
    start_on_login: z.boolean().default(false),
    onboarded: z.boolean().default(false),
    minimize_to_tray: z.boolean().default(true),
  }).prefault({}),
});
export type Config = z.infer<typeof configSchema>;
export type GateMode = (typeof GATE_MODES)[number];
/** Effective gate mode for an agent type (per-agent override, else the default). */
export const gateModeFor = (c: Config, agentType: string): GateMode => c.gate.agent_modes[agentType] ?? c.gate.mode;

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
  const V1_RANK = { observe: 0, alert: 1, require_approval: 2 } as const;
  for (const p of a.policies) { const q = b.policies.find((x) => x.id === p.id); if (p.enabled && q?.enabled && V1_RANK[q.mode] < V1_RANK[p.mode]) w.push(`relax policy ${p.id} from ${p.mode} to ${q.mode}`); }
  if (!a.api.tcp_enabled && b.api.tcp_enabled) w.push('open the TCP API');
  if (!a.api.read_enabled && b.api.read_enabled) w.push('enable the read API');
  if (b.audit.anchor_interval_s > a.audit.anchor_interval_s) w.push('anchor the audit log less often');
  if (a.audit.remote_anchor_url && !same(
    [a.audit.remote_anchor_url, a.audit.remote_anchor_token_file, a.audit.remote_anchor_key_sha256],
    [b.audit.remote_anchor_url, b.audit.remote_anchor_token_file, b.audit.remote_anchor_key_sha256],
  )) w.push('change or remove the remote audit anchor');
  if (b.alerts.webhook_url && b.alerts.webhook_url !== a.alerts.webhook_url) w.push('send alerts to a new destination');
  if (b.export.otlp_endpoint && b.export.otlp_endpoint !== a.export.otlp_endpoint) w.push('export events to a new destination');
  // gate and egress (M2a)
  if (a.features.gate && !b.features.gate) w.push('turn off the policy gate');
  if (a.features.egress && !b.features.egress) w.push('turn off the egress proxy');
  if (GATE_RANK[b.gate.mode] < GATE_RANK[a.gate.mode]) w.push('relax the default gate mode');
  // every agent in either map: a brand-new override below the default is as weakening as lowering an existing one
  for (const agent of new Set([...Object.keys(a.gate.agent_modes), ...Object.keys(b.gate.agent_modes)])) {
    const was = a.gate.agent_modes[agent] ?? a.gate.mode, next = b.gate.agent_modes[agent] ?? b.gate.mode;
    if (GATE_RANK[next] < GATE_RANK[was]) w.push(`relax the gate mode for ${agent}`);
  }
  if (a.gate.default_on_timeout === 'deny' && b.gate.default_on_timeout === 'allow') w.push('allow held actions when nobody answers');
  if (a.gate.fail_mode === 'closed_for_risky' && b.gate.fail_mode === 'open') w.push('let risky actions run when the gate is unavailable');
  if (b.gate.cache_hours > a.gate.cache_hours) w.push('remember "allow always" for longer');
  if (b.gate.fatigue_max_asks > a.gate.fatigue_max_asks || b.gate.fatigue_window_s < a.gate.fatigue_window_s) w.push('loosen approval-fatigue protection');
  const SELF = { none: 0, low_only: 1, all: 2 } as const;
  if (SELF[b.approvals.self_approval] > SELF[a.approvals.self_approval]) w.push('widen self-approval');
  if (a.approvals.require_reason && !b.approvals.require_reason) w.push('stop requiring reasons for approvals');
  if (b.kill.respawn_block_min < a.kill.respawn_block_min) w.push('shorten the block after a kill');
  if (a.policy.require_signature && !b.policy.require_signature) w.push('accept unsigned policies');
  if (a.egress.mode === 'enforce' && b.egress.mode === 'learn') w.push('stop enforcing egress allowlists');
  if (a.egress.block_doh && !b.egress.block_doh) w.push('allow DNS over HTTPS');
  // WS-G
  const SENS = { low: 0, medium: 1, high: 2 } as const;
  if (a.anomaly.enabled && !b.anomaly.enabled) w.push('turn off anomaly detection');
  if (SENS[b.anomaly.sensitivity] < SENS[a.anomaly.sensitivity]) w.push('lower anomaly sensitivity');
  if (b.anomaly.min_days > a.anomaly.min_days || b.anomaly.min_sessions > a.anomaly.min_sessions || b.anomaly.max_new_values_per_day > a.anomaly.max_new_values_per_day) w.push('slow down anomaly alerting or let baselines shift faster');
  if (a.canaries.enabled && !b.canaries.enabled) w.push('turn off canaries');
  if (a.canaries.auto_kill && !b.canaries.auto_kill) w.push('stop killing sessions that touch a canary');
  if (addsTo(a.canaries.indexer_allowlist, b.canaries.indexer_allowlist)) w.push('ignore canary reads by more processes');
  const PROF = { relaxed: 0, standard: 1, strict: 2 } as const;
  if (PROF[b.sandbox.default_profile] < PROF[a.sandbox.default_profile]) w.push('relax the default sandbox profile');
  if (a.sandbox.force_for.some((x) => !b.sandbox.force_for.includes(x))) w.push('stop forcing the sandbox for some agents');
  if (b.cost.loop_repeat_threshold > a.cost.loop_repeat_threshold || b.cost.retry_threshold > a.cost.retry_threshold || b.cost.token_rate_factor > a.cost.token_rate_factor || b.cost.loop_window_s < a.cost.loop_window_s) w.push('loosen runaway-loop detection');
  if (a.cost.pause_on_runaway && !b.cost.pause_on_runaway) w.push('stop pausing runaway sessions');
  if (a.browser.sensitive_domains.some((d) => !b.browser.sensitive_domains.includes(d))) w.push('remove sensitive browser domains');
  if (a.browser.block_automation_on_sensitive && !b.browser.block_automation_on_sensitive) w.push('allow browser automation on sensitive sites');
  // privacy: file contents and session content are not collected by default (principle 6)
  if ((!a.rollback.enabled && b.rollback.enabled) || addsTo(a.rollback.workspaces, b.rollback.workspaces)) w.push('store file contents for rollback');
  if (b.rollback.retention_days > a.rollback.retention_days) w.push('keep rollback snapshots longer');
  const LEVEL = { metadata: 0, redacted_content: 1, full_content: 2 } as const;
  if (LEVEL[b.replay.content_level] > LEVEL[a.replay.content_level]) w.push('capture session content for replay');
  if (b.replay.content_retention_days > a.replay.content_retention_days) w.push('keep replay content longer');
  if (a.mode.air_gapped && !b.mode.air_gapped) w.push('leave air-gapped mode');
  if (addsTo(a.mode.internal_hosts, b.mode.internal_hosts)) w.push('allow more internal hosts in air-gapped mode');
  if (addsTo(a.offline.trusted_keys, b.offline.trusted_keys)) w.push('trust a new offline bundle signing key');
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
  if (c.mode.air_gapped) {
    // item 46: no feature calls home; every outbound destination must be an internal host
    for (const [key, url] of [['alerts.webhook_url', c.alerts.webhook_url], ['export.otlp_endpoint', c.export.otlp_endpoint], ['audit.remote_anchor_url', c.audit.remote_anchor_url]] as const) {
      if (url && !internalHostAllowed(new URL(url).hostname, c.mode.internal_hosts)) p.push(`${key} points outside the network; in air-gapped mode it must be one of mode.internal_hosts`);
    }
  }
  return p;
}
/** Air-gapped allowlist: loopback always, else an exact host or a `*.suffix` pattern from mode.internal_hosts. */
export function internalHostAllowed(host: string, internal: string[]) {
  const h = host.toLowerCase().replace(/^\[|\]$/g, '');
  if (h === 'localhost' || h === '::1' || /^127\./.test(h)) return true;
  return internal.some((p) => { const q = p.toLowerCase(); return q === h || (q.startsWith('*.') && h.endsWith(q.slice(1))); });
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
