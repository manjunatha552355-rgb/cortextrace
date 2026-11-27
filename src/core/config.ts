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
    /** item 23: SIEM export batch size and the lag (seconds) that raises an alert */
    batch_size: z.number().int().min(1).max(5000).default(500),
    max_lag_alert_s: z.number().int().min(10).max(86400).default(300),
  }).prefault({}),
  // ---------- WS-E (items 22 to 27, 47 to 51) ----------
  /** item 24: signed rule packs from the project (item 36) */
  rules: z.object({ auto_update: z.boolean().default(true) }).prefault({}),
  /** item 25: IdP sync; connectors are read-only unless a connector enables write_scopes */
  identity: z.object({
    sync_interval_h: z.number().min(1).max(168).default(24),
    /** a suspicious sign-in followed within this window by cloud-token use in an agent session is one incident */
    signal_window_s: z.number().int().min(60).max(86400).default(3600),
  }).prefault({}),
  /** item 26: notification routing */
  notify: z.object({
    console_url: z.url({ protocol: /^https$/ }).nullable().default(null),
    quiet_hours: z.object({ start: z.number().int().min(0).max(23).nullable().default(null), end: z.number().int().min(0).max(23).nullable().default(null) }).prefault({}),
    digest_interval_min: z.number().int().min(5).max(1440).default(60),
    /** external ids (Slack user ids, Teams AAD object ids) allowed to press chat buttons; empty = nobody (fail closed) */
    chat_approvers: z.array(z.string().max(200)).max(200).default([]),
  }).prefault({}),
  /** item 27: per-factor weight overrides, clamped to documented bounds (src/integrations/posture.ts) */
  posture: z.object({ weights: z.record(z.string().max(64), z.number().min(0).max(100)).default({}) }).prefault({}),
  /** item 47 */
  email: z.object({
    correlation_window_s: z.number().int().min(30).max(86400).default(600),
    external_domains_policy: z.enum(['allow', 'ask', 'deny']).default('ask'),
    /** destinations (host globs) that may receive mail-derived data: the tenant's own apps */
    allowed_destinations: z.array(z.string().max(253)).max(500).default([]),
  }).prefault({}),
  /** item 48 */
  labels: z.object({
    sources: z.object({ purview: z.boolean().default(true), sidecar: z.boolean().default(true) }).prefault({}),
    /** approved internal LLM endpoints (host globs) that may receive labelled data */
    internal_llm_hosts: z.array(z.string().max(253)).max(200).default([]),
    /** classifications that may only go to internal_llm_hosts */
    block_public_llm_for: z.array(z.enum(['public', 'internal', 'confidential', 'restricted'])).default(['restricted']),
  }).prefault({}),
  /** item 50 */
  inventory: z.object({ scan_interval_h: z.number().min(1).max(168).default(6) }).prefault({}),
  /** item 51 */
  accounts: z.object({
    company_domains: z.array(z.string().max(253).regex(/^[a-z0-9.-]+$/)).max(100).default([]),
    /** repository remotes owned by the company, as host/org globs (github.com/acme/*) */
    company_repo_patterns: z.array(z.string().max(300)).max(100).default([]),
    personal_account_action: z.enum(['flag', 'block']).default('flag'),
  }).prefault({}),
  /** item 22 */
  ci: z.object({ fail_on_deny: z.boolean().default(true), flush_timeout_s: z.number().int().min(1).max(60).default(10) }).prefault({}),
  // ---------- end WS-E ----------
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
  // WS-E
  if (b.export.max_lag_alert_s > a.export.max_lag_alert_s) w.push('alert later on SIEM export lag');
  if (addsTo(a.notify.chat_approvers, b.notify.chat_approvers)) w.push('allow more people to approve from chat');
  if (b.identity.signal_window_s < a.identity.signal_window_s) w.push('shorten the identity correlation window');
  for (const [k, v] of Object.entries(a.posture.weights)) if ((b.posture.weights[k] ?? Infinity) < v) w.push(`lower the posture weight of ${k}`);
  if (b.email.correlation_window_s < a.email.correlation_window_s) w.push('shorten the email correlation window');
  const POL = { deny: 2, ask: 1, allow: 0 } as const;
  if (POL[b.email.external_domains_policy] < POL[a.email.external_domains_policy]) w.push('relax the external mail destination policy');
  if (addsTo(a.email.allowed_destinations, b.email.allowed_destinations)) w.push('allow more destinations for mail-derived data');
  for (const k of ['purview', 'sidecar'] as const) if (a.labels.sources[k] && !b.labels.sources[k]) w.push(`stop reading ${k} labels`);
  if (addsTo(a.labels.internal_llm_hosts, b.labels.internal_llm_hosts)) w.push('approve more internal LLM endpoints for labelled data');
  if (addsTo(b.labels.block_public_llm_for, a.labels.block_public_llm_for)) w.push('let labelled data reach public LLMs');
  if (addsTo(a.accounts.company_domains, b.accounts.company_domains)) w.push('treat more account domains as company accounts');
  if (a.accounts.personal_account_action === 'block' && b.accounts.personal_account_action === 'flag') w.push('stop blocking personal agent accounts');
  if (a.ci.fail_on_deny && !b.ci.fail_on_deny) w.push('let CI jobs pass after a gate deny');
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

  /** item 49: settings pushed by device management (MSI properties, managed preferences, /etc/cortextrace/managed.json). They win over the local file and cannot be changed locally. */
  readonly managed: Record<string, unknown>;

  constructor(dataDir: string, managedPath: string | null = managedConfigPath()) {
    this.path = join(dataDir, 'config.json');
    this.managed = readManaged(managedPath);
    this.current = this.load();
  }

  /** Dotted paths of the settings that are locked by device management. */
  managedKeys(): string[] { return leafPaths(this.managed); }

  private load(): Config {
    if (!existsSync(this.path)) return configSchema.parse(deepMerge(defaultConfig(), this.managed));
    try {
      return configSchema.parse(deepMerge(JSON.parse(readFileSync(this.path, 'utf8')), this.managed));
    } catch (e) {
      // Keep running with defaults; never silently overwrite the user's broken file.
      this.lastError = `config.json invalid, using defaults: ${(e as Error).message}`;
      return defaultConfig();
    }
  }

  update(patch: unknown, ctx: ChangeContext = SYSTEM_CHANGE): Config {
    const locked = leafPaths(patch).filter((p) => this.managedKeys().includes(p) && JSON.stringify(getPath(patch, p)) !== JSON.stringify(getPath(this.managed, p)));
    if (locked.length) throw new Error(`managed_setting_locked: ${locked.join(', ')} ${locked.length > 1 ? 'are' : 'is'} set by device management and cannot be changed here`);
    const merged = deepMerge(deepMerge(this.current, patch), this.managed);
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

/** Where device management drops the managed settings file (written by the MSI, PKG or package post-install from the managed properties). */
export function managedConfigPath(): string | null {
  if (process.env.CORTEXTRACE_MANAGED_CONFIG !== undefined) return process.env.CORTEXTRACE_MANAGED_CONFIG || null;
  if (process.platform === 'win32') return join(process.env.ProgramData ?? 'C:\ProgramData', 'Cortextrace', 'managed.json');
  if (process.platform === 'darwin') return '/Library/Application Support/Cortextrace/managed.json';
  return '/etc/cortextrace/managed.json';
}
function readManaged(p: string | null): Record<string, unknown> {
  if (!p || !existsSync(p)) return {};
  try {
    const j = JSON.parse(readFileSync(p, 'utf8'));
    return j && typeof j === 'object' && !Array.isArray(j) ? (j as Record<string, unknown>) : {};
  } catch { return {}; }
}
function leafPaths(o: unknown, prefix = ''): string[] {
  if (!o || typeof o !== 'object' || Array.isArray(o)) return prefix ? [prefix] : [];
  return Object.entries(o).flatMap(([k, v]) => (k === '__proto__' ? [] : leafPaths(v, prefix ? `${prefix}.${k}` : k)));
}
function getPath(o: unknown, p: string): unknown { return p.split('.').reduce<unknown>((a, k) => (a && typeof a === 'object' ? (a as Record<string, unknown>)[k] : undefined), o); }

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
