import { DEFAULT_PINS, PIN_FORMAT } from '../supply/pinning.ts';
import { readFileSync, writeFileSync, renameSync, mkdirSync, existsSync, chmodSync } from 'node:fs';
import { join, dirname, isAbsolute } from 'node:path';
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

export const REPORT_FORMATS = ['html', 'pptx', 'md', 'csv'] as const;
export const reportScheduleSchema = z.object({
  id: z.string().min(1).max(64).regex(/^[a-z0-9._-]+$/),
  type: z.enum(['weekly', 'monthly', 'quarterly', 'compliance', 'postmortem']),
  /** daily at `hour`, weekly on Monday, monthly on day 1 (local time of this device) */
  cadence: z.enum(['daily', 'weekly', 'monthly']),
  hour: z.number().int().min(0).max(23).default(7),
  formats: z.array(z.enum(REPORT_FORMATS)).min(1).max(4),
  /** delivery folder: reports are written here, user-only; an absolute path (a shared drive mount works) */
  folder: z.string().min(1).max(1024).refine((f) => isAbsolute(f), 'folder must be an absolute path'),
  enabled: z.boolean().default(true),
});
export type ReportSchedule = z.infer<typeof reportScheduleSchema>;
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
    /** item 13 (WS-B): refuse agents whose binary is unsigned; WS-E keys below are IdP correlation (items 25, 51) */
    block_unsigned: z.boolean().default(false),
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
    broker: z.boolean().default(true),
    redaction: z.boolean().default(true),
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
    /**
     * item 3: seconds without a decision before the approval moves to the next approver tier, repeating once per tier.
     * CRITICAL uses the HIGH value; LOW never escalates; 0 disables. An escalating approval stays open for one more
     * interval after the last tier, then expires to the policy default (deny unless configured otherwise). The agent
     * that is blocked on it is released at gate.timeout_s with that same default (the approval stays open for the tiers).
     */
    escalate_after_s: z.object({
      high: z.number().int().min(0).max(3600).default(300),
      medium: z.number().int().min(0).max(3600).default(900),
    }).prefault({}),
    /** first tier when a policy names no approvers and the device is managed: the tenant's default security group ("group:<name>", "role:<role>", "user:<id>") */
    default_group: z.string().min(1).max(200).default('role:approver'),
    /** tiers after the first, in order; each entry lists approvers ("user:<id>", "group:<name>", "role:<role>", chat ids) */
    escalation_tiers: z.array(z.array(z.string().min(1).max(200)).min(1).max(50)).max(5).default([['role:admin'], ['role:owner']]),
  }).prefault({}),
  kill: z.object({
    grace_s: z.number().int().min(0).max(60).default(5),
    respawn_block_min: z.number().int().min(0).max(1440).default(15),
    /** item 4: a fleet-wide kill of more than 10 devices needs a second approver */
    fleet_requires_second_approver: z.boolean().default(true),
  }).prefault({}),
  /**
   * items 17, 18 and 49: managed devices. server_url is set by enrolment. Device management enrols silently by setting server_url and
   * enrolment_token_file: the engine joins the fleet at its next start and deletes (or empties) the file. ca_sha256 is the fingerprint
   * of the server's own root certificate; leave it out when the server has a publicly trusted one.
   */
  fleet: z.object({
    server_url: z.string().url().refine((u) => u.startsWith('https://'), 'must be https').nullable().default(null),
    enrolment_token_file: z.string().max(1024).nullable().default(null),
    ca_sha256: z.string().regex(/^[0-9a-f]{64}$/).nullable().default(null),
    rollout: z.object({
      canary_percent: z.number().int().min(1).max(100).default(5),
      auto_rollback_multiplier: z.number().min(1).max(100).default(3),
    }).prefault({}),
  }).prefault({}),
  /** item 31: strict also denies signals to the process and requires an uninstall token on managed devices */
  self_protect: z.object({ level: z.enum(['standard', 'strict']).default('standard') }).prefault({}),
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
    // item 7: credential exposure -> egress correlation
    correlation_window_s: z.number().int().min(10).max(3600).default(300),
    /** score at which a proxied request is blocked synchronously (CRITICAL); lower correlations raise HIGH */
    block_threshold: z.number().int().min(1).max(100).default(80),
    /** learning period before correlation blocks (alerts only meanwhile); starts with the first correlation check */
    correlation_learn_days: z.number().int().min(0).max(90).default(7),
  }).prefault({}),
  // ---- WS-A: secrets broker (item 5) and outbound redaction (item 8) ----
  broker: z.object({
    default_ttl_s: z.number().int().min(1).max(86400).default(900),
    max_ttl_s: z.number().int().min(1).max(86400).default(3600),
    /** managed tenants may set false: only dynamic, revocable credentials are delivered */
    allow_static_secrets: z.boolean().default(true),
    scan_raw_keys: z.boolean().default(true),
    health_interval_s: z.number().int().min(30).max(3600).default(300),
  }).prefault({}),
  redaction: z.object({
    enabled: z.boolean().default(true),
    /** per detector: redact (default), block (refuse the request) or log_only */
    detectors: z.record(z.string().regex(/^[a-z0-9_]{1,64}$/), z.enum(['redact', 'block', 'log_only'])).default({}),
    custom: z.array(z.object({ name: z.string().regex(/^[a-z0-9_]{1,48}$/, 'lowercase letters, digits and _'), regex: z.string().min(1).max(500), mode: z.enum(['redact', 'block', 'log_only']).default('redact') })).max(100).default([]),
    /** placeholders in responses are restored before the agent sees them (values kept in session memory only) */
    reversible: z.boolean().default(true),
    mask_style: z.enum(['typed_hash']).default('typed_hash'),
    /** LLM and remote-tool hosts whose traffic is decrypted for `cortextrace run --intercept`; also the CA's Name Constraints */
    hosts: z.array(z.string().regex(/^(?=.{1,253}$)(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$/)).max(200).default([
      'api.anthropic.com', 'api.openai.com', 'generativelanguage.googleapis.com', 'api.mistral.ai', 'api.cohere.com', 'api.groq.com', 'api.deepseek.com', 'openrouter.ai', 'api.together.xyz',
    ]),
    /** bodies over 10 MB decoded: auto = block when the target is classified restricted, else pass */
    oversize: z.enum(['auto', 'block', 'pass']).default('auto'),
  }).prefault({}),
  // ----- WS-B (items 9 to 14, 16, 40, 42, 45). Defaults are the personal-mode values; fleet bundles set managed ones. -----
  mcp: z.object({
    /** unknown (pending_review) servers: warn = run with a warning (personal), block = refused by the shim (managed) */
    unknown_server_action: z.enum(['warn', 'block']).default('warn'),
    /** routing agent MCP configs through the shim: ask (personal, consent per file), auto (managed/MDM), never */
    rewrite_configs: z.enum(['ask', 'auto', 'never']).default('ask'),
    pin_manifests: z.boolean().default(true),
    on_manifest_change: z.enum(['block', 'warn']).default('block'),
    auto_approve_no_new_permissions: z.boolean().default(true),
  }).prefault({}),
  packages: z.object({
    block_new_under_days: z.number().int().min(0).max(365).default(7),
    osv_sync: z.enum(['daily', 'off']).default('daily'),
    /** package name globs served by internal registries (`@acme/*`, `acme-*`): public typosquat/existence checks are skipped */
    private_registries: z.array(z.string().min(1).max(214)).max(500).default([]),
    /** fetch registry and OSV metadata when not cached (results are cached for offline use) */
    registry_lookups: z.boolean().default(true),
    /** host -> SPKI pins (`sha256/<base64>`, at least a primary and a backup) for the registries, OSV and feeds the engine calls; fetches go only to these hosts */
    registry_pins: z.record(z.string().min(1).max(253), z.array(z.string().regex(PIN_FORMAT, 'pins look like sha256/<44 base64 chars>')).min(2).max(8)).default(() => structuredClone(DEFAULT_PINS)),
  }).prefault({}),
  injection: z.object({
    taint_threshold: z.number().int().min(1).max(100).default(50),
    classifier: z.enum(['off', 'on']).default('off'),
    raise_window: z.object({ actions: z.number().int().min(1).max(1000).default(10), minutes: z.number().int().min(1).max(1440).default(15) }).prefault({}),
    /** repo roots labelled `research` (injection examples on purpose): detections are logged only */
    research_repos: z.array(z.string().max(1024)).max(200).default([]),
  }).prefault({}),
  classification: z.object({
    default: z.enum(['public', 'internal', 'confidential', 'restricted']).default('internal'),
  }).prefault({}),
  git: z.object({
    protected_branches: z.array(z.string().min(1).max(200)).max(200).default(['main', 'master', 'release/*']),
    /** host or host/org globs (`github.com/acme/*`); empty = no restriction, but pushes to new remotes still ask */
    allowed_remotes: z.array(z.string().min(1).max(300)).max(500).default([]),
    attribution_trailer: z.boolean().default(false),
    scan_commits: z.boolean().default(true),
  }).prefault({}),
  llm: z.object({
    /** allowed providers (catalogue ids) with optional regions and model globs; empty = every catalogue provider not blocked */
    allowed: z.array(z.object({ provider: z.string().min(1).max(64), regions: z.array(z.string().max(64)).max(50).default([]), models: z.array(z.string().max(200)).max(200).default([]) })).max(200).default([]),
    restricted_data_local_only: z.boolean().default(false),
  }).prefault({}),
  intel: z.object({
    feeds: z.array(z.object({
      id: z.string().min(1).max(64).regex(/^[a-z0-9._-]+$/), type: z.enum(['cortextrace', 'stix', 'taxii', 'urlhaus']),
      url: z.string().url().refine((u) => u.startsWith('https://'), 'feed URLs must be https'), collection: z.string().max(200).nullable().default(null), enabled: z.boolean().default(true),
      /** file holding the full Authorization header value for feeds that need one (TAXII servers); never the token itself in config */
      token_file: z.string().max(1024).nullable().default(null),
    })).max(50).default([]),
    sync_interval_min: z.number().int().min(5).max(10_080).default(60),
    min_confidence: z.number().int().min(0).max(100).default(50),
    /** extra Ed25519 feed keys (base64 SPKI DER) besides the built-in community key */
    trusted_keys: z.array(z.object({ key_id: z.string().min(1).max(128), public_key: z.string().min(40).max(200) })).max(20).default([]),
  }).prefault({}),
  // ---- WS-D governance (items 76 to 79, 81) ----
  consent: z.object({
    /**
     * personal: v1 behaviour, the onboarding notice is shown and acknowledged but never gates collection.
     * managed (company-owned), work_profile (personal device, item 74), headless (servers, CI): collection waits for
     * the notice acknowledgement or consent. Set by fleet enrolment (WS-C); leaving a managed mode is a weakening.
     */
    device_mode: z.enum(['personal', 'managed', 'work_profile', 'headless']).default('personal'),
    require_for_personal_mode: z.boolean().default(true),
    organisation: z.string().max(200).nullable().default(null),
    grievance_contact: z.string().max(500).nullable().default(null),
    /** where records are stored, shown in the notice */
    storage_region: z.string().max(100).default('This device'),
    languages: z.array(z.string().regex(/^[a-z]{2,3}(-[A-Z]{2})?$/)).min(1).max(30).default(['en']),
    /** kept after the relationship ends; the deployer sets this to what its law requires (docs/legal/) */
    record_retention_years: z.number().int().min(1).max(30).default(7),
    byod_wipe_grace_h: z.number().int().min(0).max(720).default(72),
    withdraw_rate_limit_min: z.number().int().min(0).max(1440).default(10),
  }).prefault({}),
  escalation: z.object({
    notify_manager: z.boolean().default(true),
    ack_sla_h: z.number().int().min(1).max(720).default(24),
  }).prefault({}),
  backup: z.object({
    /** auto: daily on managed, work-profile and headless devices, off in personal mode (v1 behaviour) */
    schedule: z.enum(['auto', 'daily', 'weekly', 'off']).default('auto'),
    /** off-device replica: a directory on another disk or a mounted share; the fleet object store replaces it when enrolled */
    replica_location: z.string().max(1024).nullable().default(null),
    keep_days: z.number().int().min(1).max(3650).default(30),
    keep_local: z.number().int().min(1).max(30).default(2),
    restore_drill: z.enum(['monthly', 'weekly', 'off']).default('monthly'),
    /** optional RSA public key (PEM) of the organisation: every backup data key is also wrapped for it (recovery after device loss) */
    recovery_public_key: z.string().max(8192).nullable().default(null),
  }).prefault({}),
  // Privileged endpoint sensor (items 62 to 75, WS-H). Off by default: personal mode stays unprivileged. Every key lives
  // under `sensor` (rather than the spec's top-level names) so it cannot collide with another area's namespace.
  sensor: z.object({
    enabled: z.boolean().default(false),
    /** override of the OS default endpoint (SENSOR_ENDPOINTS); null = default */
    endpoint: z.string().max(1024).nullable().default(null),
    edr: z.object({ prevention: z.enum(['detect_only', 'prevent']).default('detect_only'), compat_mode: z.enum(['auto', 'on', 'off']).default('auto') }).prefault({}),
    devices: z.object({ stale_after_days: z.number().int().min(1).max(365).default(7) }).prefault({}),
    checks: z.object({ patch_max_age_days: z.number().int().min(1).max(365).default(30), enabled: z.array(z.string().max(64)).max(64).default([]) }).prefault({}),
    apps: z.object({ mode: z.enum(['audit', 'block', 'allow_only']).default('audit') }).prefault({}),
    isolation: z.object({ allow_hosts: z.array(z.string().max(253)).max(50).default([]) }).prefault({}),
    ransomware: z.object({ cache_gb: z.number().min(0).max(500).default(5), cache_hours: z.number().min(1).max(168).default(24), auto_isolate: z.boolean().default(true) }).prefault({}),
    dlp: z.object({ content_inspection: z.enum(['off', 'on']).default('off') }).prefault({}),
    actions: z.object({ wipe_requires_two_person: z.boolean().default(true) }).prefault({}),
    mail: z.object({ remediation: z.enum(['tag_only', 'quarantine', 'remove']).default('tag_only') }).prefault({}),
    extension_mode: z.enum(['audit', 'block']).default('audit'),
    /** extension ids the fleet console blocks or allows (item 73); delivered in the signed bundle and turned into browser policy by the sensor */
    extensions: z.object({ blocked: z.array(z.string().max(128)).max(500).default([]), allowed: z.array(z.string().max(128)).max(500).default([]) }).prefault({}),
    work_profile: z.object({ folders: z.array(z.string().max(1024)).max(64).default([]), repos: z.array(z.string().max(500)).max(256).default([]), browser_profile: z.string().max(200).nullable().default(null) }).prefault({}),
  }).prefault({}),
  /** WS-I item 36: community rule packs. Nothing is fetched until source_url is set; a pack is loaded only if signed by a trusted key. */
  marketplace: z.object({
    /** https URL or local path of a signed rule pack index; empty = not configured (no network use) */
    source_url: z.string().max(2048).default(''),
    /** third-party content is never updated without a person (item 36); turning this on is a weakening change */
    auto_update: z.boolean().default(false),
    /** publisher keys the admin has pinned (key id + raw Ed25519 public key); adding one is a weakening change */
    trusted_keys: z.array(z.strictObject({ key_id: z.string().regex(/^ed25519-[0-9a-f]{32}$/), public_key: z.string().regex(/^[A-Za-z0-9+/]{43}=$/), label: z.string().max(100).default('') })).max(50).default([]),
  }).prefault({}),
  /** WS-I item 29: which framework mappings appear in the compliance view (informational, not legal advice) */
  compliance: z.object({
    frameworks: z.array(z.string().regex(/^[a-z0-9_]{2,32}$/)).max(50).default(['iso27001', 'soc2', 'eu_ai_act', 'nist_ai_rmf', 'dpdp']),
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
  reports: z.object({
    /** logo and accent colour on PDF, PPTX and HTML exports; text colours are always recomputed to stay at 4.5:1 */
    branding: z.object({
      accent: z.string().regex(/^#[0-9a-fA-F]{6}$/).default('#1f4fd8'),
      logo_data_url: z.string().max(400_000).regex(/^data:image\/(png|jpeg);base64,[A-Za-z0-9+/]+={0,2}$/).nullable().default(null),
    }).prefault({}),
    schedules: z.array(reportScheduleSchema).max(20).default([]),
  }).prefault({}),
  ui: z.object({
    theme: z.enum(['system', 'light', 'dark', 'high-contrast']).default('system'),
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
  if (addsTo(a.reports.schedules.map((r) => r.folder), b.reports.schedules.map((r) => r.folder))) w.push('deliver reports to a new folder');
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
  if (b.approvals.escalation_tiers.length < a.approvals.escalation_tiers.length) w.push('remove an approval escalation tier');
  for (const k of ['high', 'medium'] as const) {
    const [x, y] = [a.approvals.escalate_after_s[k], b.approvals.escalate_after_s[k]];
    if (x > 0 && (y === 0 || y > x)) w.push(`escalate ${k.toUpperCase()} approvals later or never`);
  }
  if (b.kill.respawn_block_min < a.kill.respawn_block_min) w.push('shorten the block after a kill');
  if (a.self_protect.level === 'strict' && b.self_protect.level !== 'strict') w.push('lower the self-protection level');
  if (a.kill.fleet_requires_second_approver && !b.kill.fleet_requires_second_approver) w.push('drop the second approver for fleet-wide kills');
  if (a.fleet.server_url && a.fleet.server_url !== b.fleet.server_url) w.push('change or remove the fleet server');
  if (b.fleet.rollout.auto_rollback_multiplier > a.fleet.rollout.auto_rollback_multiplier) w.push('make automatic rollout rollback less sensitive');
  if (a.policy.require_signature && !b.policy.require_signature) w.push('accept unsigned policies');
  if (addsTo(a.marketplace.trusted_keys, b.marketplace.trusted_keys)) w.push('trust a new rule pack publisher key');
  if (!a.marketplace.auto_update && b.marketplace.auto_update) w.push('auto-install third-party rule pack updates');
  if (a.egress.mode === 'enforce' && b.egress.mode === 'learn') w.push('stop enforcing egress allowlists');
  if (a.egress.block_doh && !b.egress.block_doh) w.push('allow DNS over HTTPS');
  // privileged sensor (WS-H)
  if (a.sensor.enabled && !b.sensor.enabled) w.push('turn off the privileged sensor channel');
  if (a.sensor.edr.prevention === 'prevent' && b.sensor.edr.prevention === 'detect_only') w.push('reduce endpoint protection to detection only');
  if (a.sensor.edr.compat_mode !== 'on' && b.sensor.edr.compat_mode === 'on') w.push('force endpoint compatibility mode (detection only)');
  const APPS = { audit: 0, block: 1, allow_only: 2 } as const;
  if (APPS[b.sensor.apps.mode] < APPS[a.sensor.apps.mode]) w.push('relax application control');
  if (a.sensor.extension_mode === 'block' && b.sensor.extension_mode === 'audit') w.push('stop blocking browser extensions');
  if (a.sensor.extensions.blocked.some((x) => !b.sensor.extensions.blocked.includes(x))) w.push('unblock a browser extension');
  if (addsTo(a.sensor.isolation.allow_hosts, b.sensor.isolation.allow_hosts)) w.push('widen the hosts an isolated device can reach');
  if (a.sensor.ransomware.auto_isolate && !b.sensor.ransomware.auto_isolate) w.push('stop auto-isolating on ransomware');
  if (b.sensor.ransomware.cache_gb < a.sensor.ransomware.cache_gb || b.sensor.ransomware.cache_hours < a.sensor.ransomware.cache_hours) w.push('shrink the ransomware rollback cache');
  if (a.sensor.dlp.content_inspection === 'off' && b.sensor.dlp.content_inspection === 'on') w.push('read file content for DLP');
  if (a.sensor.actions.wipe_requires_two_person && !b.sensor.actions.wipe_requires_two_person) w.push('allow a wipe without a second approver');
  if (b.sensor.devices.stale_after_days > a.sensor.devices.stale_after_days) w.push('wait longer before flagging stale devices');
  if (b.sensor.checks.patch_max_age_days > a.sensor.checks.patch_max_age_days) w.push('accept older patches');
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
  // WS-A: broker, redaction, correlation
  if (a.features.broker && !b.features.broker) w.push('turn off the secrets broker');
  if (a.features.redaction && !b.features.redaction) w.push('turn off outbound redaction');
  if (b.egress.correlation_window_s < a.egress.correlation_window_s) w.push('shorten the exfiltration correlation window');
  if (b.egress.block_threshold > a.egress.block_threshold) w.push('raise the exfiltration block threshold');
  if (b.egress.correlation_learn_days > a.egress.correlation_learn_days) w.push('lengthen the correlation learning period');
  if (b.broker.max_ttl_s > a.broker.max_ttl_s || b.broker.default_ttl_s > a.broker.default_ttl_s) w.push('let secrets live longer');
  if (!a.broker.allow_static_secrets && b.broker.allow_static_secrets) w.push('allow static (non-revocable) secrets');
  if (a.broker.scan_raw_keys && !b.broker.scan_raw_keys) w.push('stop scanning for raw keys');
  if (a.redaction.enabled && !b.redaction.enabled) w.push('turn off outbound redaction');
  const RANK = { log_only: 0, redact: 1, block: 2 } as const;
  const modeOf = (c: Config, k: string) => c.redaction.detectors[k] ?? 'redact';
  for (const k of new Set([...Object.keys(a.redaction.detectors), ...Object.keys(b.redaction.detectors)])) if (RANK[modeOf(b, k)] < RANK[modeOf(a, k)]) w.push(`relax the ${k} redaction detector`);
  for (const c of a.redaction.custom) { const n = b.redaction.custom.find((x) => x.name === c.name); if (!n || RANK[n.mode] < RANK[c.mode] || n.regex !== c.regex) w.push(`remove or relax the custom detector ${c.name}`); }
  if (a.redaction.hosts.some((h) => !b.redaction.hosts.includes(h))) w.push('stop redacting traffic to some hosts');
  if (a.redaction.oversize === 'block' && b.redaction.oversize !== 'block') w.push('let oversize bodies pass unredacted');
  // WS-B
  if (a.mcp.unknown_server_action === 'block' && b.mcp.unknown_server_action === 'warn') w.push('let unapproved MCP servers run');
  if (a.mcp.pin_manifests && !b.mcp.pin_manifests) w.push('stop pinning MCP tool manifests');
  if (a.mcp.on_manifest_change === 'block' && b.mcp.on_manifest_change === 'warn') w.push('let changed MCP manifests through');
  if (!a.mcp.auto_approve_no_new_permissions && b.mcp.auto_approve_no_new_permissions) w.push('auto-approve MCP updates');
  if (b.packages.block_new_under_days < a.packages.block_new_under_days) w.push('allow newer packages');
  if (a.packages.osv_sync === 'daily' && b.packages.osv_sync === 'off') w.push('stop syncing package advisories');
  if (addsTo(a.packages.private_registries, b.packages.private_registries)) w.push('skip package checks for more names');
  for (const [host, pins] of Object.entries(a.packages.registry_pins)) {
    const now = b.packages.registry_pins[host];
    if (!now || pins.length !== now.length || pins.some((p) => !now.includes(p))) w.push(`change or remove the pinned certificate keys for ${host}`);
  }
  if (b.injection.taint_threshold > a.injection.taint_threshold) w.push('raise the prompt-injection taint threshold');
  if (b.injection.raise_window.actions < a.injection.raise_window.actions || b.injection.raise_window.minutes < a.injection.raise_window.minutes) w.push('shorten the tainted-session window');
  if (addsTo(a.injection.research_repos, b.injection.research_repos)) w.push('log-only prompt-injection detection for more repos');
  const LABELS = ['public', 'internal', 'confidential', 'restricted'];
  if (LABELS.indexOf(b.classification.default) < LABELS.indexOf(a.classification.default)) w.push('lower the default data classification');
  if (addsTo(b.git.protected_branches, a.git.protected_branches)) w.push('unprotect git branches');
  if (a.git.allowed_remotes.length && (addsTo(a.git.allowed_remotes, b.git.allowed_remotes) || !b.git.allowed_remotes.length)) w.push('allow pushes to more git remotes');
  if (a.git.scan_commits && !b.git.scan_commits) w.push('stop scanning commits for secrets');
  if (a.llm.allowed.length && (addsTo(a.llm.allowed, b.llm.allowed) || !b.llm.allowed.length)) w.push('allow more LLM providers');
  if (a.llm.restricted_data_local_only && !b.llm.restricted_data_local_only) w.push('let restricted data reach cloud LLMs');
  if (a.identity.block_unsigned && !b.identity.block_unsigned) w.push('let unsigned agents run');
  if (b.intel.min_confidence > a.intel.min_confidence) w.push('ignore more threat-intel indicators');
  if (addsTo(a.intel.trusted_keys, b.intel.trusted_keys)) w.push('trust another threat-intel signing key');
  if (addsTo(b.intel.feeds, a.intel.feeds)) w.push('remove or change threat-intel feeds');
  // governance (WS-D)
  if (a.consent.device_mode !== 'personal' && b.consent.device_mode !== a.consent.device_mode) w.push('leave managed consent mode');
  if (a.consent.require_for_personal_mode && !b.consent.require_for_personal_mode) w.push('stop recording the notice acknowledgement');
  if (b.consent.record_retention_years < a.consent.record_retention_years) w.push('delete consent records sooner');
  if (b.consent.byod_wipe_grace_h > a.consent.byod_wipe_grace_h) w.push('lengthen the work-profile wipe grace period');
  if (b.consent.withdraw_rate_limit_min < a.consent.withdraw_rate_limit_min) w.push('loosen the consent change rate limit');
  if (a.escalation.notify_manager && !b.escalation.notify_manager) w.push('stop notifying managers of escalations');
  if (b.escalation.ack_sla_h > a.escalation.ack_sla_h) w.push('lengthen the escalation acknowledgement time');
  const BACKUP = { off: 0, weekly: 1, auto: 2, daily: 2 } as const;
  if (BACKUP[b.backup.schedule] < BACKUP[a.backup.schedule]) w.push('back up less often');
  if (a.backup.replica_location && a.backup.replica_location !== b.backup.replica_location) w.push('change or remove the backup replica');
  if (b.backup.keep_days < a.backup.keep_days || b.backup.keep_local < a.backup.keep_local) w.push('delete backups sooner');
  if (a.backup.restore_drill !== 'off' && b.backup.restore_drill === 'off') w.push('stop restore drills');
  if (a.backup.recovery_public_key && a.backup.recovery_public_key !== b.backup.recovery_public_key) w.push('change or remove the backup recovery key');
  if (b.audit.retention_years < a.audit.retention_years) w.push('delete audit entries sooner');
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

  /** item 49: settings pushed by device management as a managed.json file (managedConfigPath). They win over the local file and cannot be changed locally. */
  readonly managed: Record<string, unknown>;
  /** item 18: dotted paths (a path covers everything below it) locked by the signed bundle of the fleet server; only the fleet or the engine itself changes them */
  fleetLocked: string[] = [];

  constructor(dataDir: string, managedPath: string | null = managedConfigPath()) {
    this.path = join(dataDir, 'config.json');
    this.managed = readManaged(managedPath);
    this.current = this.load();
  }

  /** Dotted paths of the settings that are locked by device management. */
  managedKeys(): string[] { return [...new Set([...leafPaths(this.managed), ...this.fleetLocked])]; }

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
    const mdm = leafPaths(this.managed), differs = (p: string, from: unknown) => JSON.stringify(getPath(patch, p)) !== JSON.stringify(getPath(from, p));
    const locked = leafPaths(patch).filter((p) => (mdm.includes(p) && differs(p, this.managed))
      || (ctx.actor.type !== 'system' && this.fleetLocked.some((l) => p === l || p.startsWith(`${l}.`)) && differs(p, this.current)));
    if (locked.length) throw new Error(`managed_setting_locked: ${locked.join(', ')} ${locked.length > 1 ? 'are' : 'is'} set by your organisation and cannot be changed here`);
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

/** Where device management drops the managed settings file (written by the install scripts of src/integrations/mdm.ts). Only an administrator can write there. */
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
