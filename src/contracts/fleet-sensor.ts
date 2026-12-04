// Fleet API for the endpoint sensor features (items 62 to 75, decision WSH-24): device inventory and posture, compliance
// checks, hunt, quarantine, ransomware, application, device and DLP rules, vulnerabilities, browser extensions, mail
// verdicts and privileged mode. Schemas only; the routes are in fleet.ts and the handlers in server/routes/sensor.ts.
// Kept out of the frozen schema set (fleet.ts is pinned wholesale); only the command additions in fleet.ts are pinned.
import { z } from 'zod';
import { PRIVILEGED_CAPABILITIES } from './policy.ts';

const id = z.string().min(1).max(128).regex(/^[A-Za-z0-9._:-]+$/);
const sha256 = z.string().regex(/^[0-9a-f]{64}$/);
const ms = z.number().int().nonnegative();
const int = z.number().int().nonnegative();
export const sensorReason = z.string().trim().min(1).max(2000);
const scope = z.strictObject({ groups: z.array(id).max(50).optional(), tags: z.array(z.string().min(1).max(64)).max(50).optional() });
const cap = z.enum(PRIVILEGED_CAPABILITIES);

// ---------- device report (device channel) ----------
export const SENSOR_STATUSES = ['inactive', 'awaiting_consent', 'awaiting_os_approval', 'active', 'degraded', 'disabled'] as const;
export const SOFTWARE_KINDS = ['app', 'agent_extension', 'mcp_package', 'model_runtime', 'package'] as const;
export const EXT_BROWSERS = ['chrome', 'edge', 'brave', 'firefox', 'safari'] as const;
const text = (n: number) => z.string().max(n);
export const inventoryReport = z.strictObject({
  hardware: z.strictObject({ model: text(200).nullable(), cpu: text(200).nullable(), cpu_cores: int.nullable(), ram_mb: int.nullable(), disk_gb: int.nullable(), serial_sha256: sha256.nullable() }),
  os: z.strictObject({ name: text(100), version: text(64), build: text(64).nullable(), last_boot: ms.nullable() }),
  users: z.array(text(200)).max(50), ips: z.array(text(64)).max(32), macs: z.array(text(32)).max(32), security_products: z.array(text(100)).max(20),
  software: z.array(z.strictObject({ name: z.string().min(1).max(200), vendor: text(100).nullable().optional(), version: text(64).nullable(), kind: z.enum(SOFTWARE_KINDS).optional(), ecosystem: text(32).optional(), internet_facing: z.boolean().optional(), privileged: z.boolean().optional() })).max(2000),
});
export const sensorStatusReport = z.strictObject({
  status: z.enum(SENSOR_STATUSES), version: text(32).nullable(), active: z.array(cap).max(5), missing_approvals: z.array(z.strictObject({ approval: text(64), detail: text(500) })).max(16),
  other_edr: text(100).nullable(), compat_mode: z.boolean(),
});
export const quarantineReport = z.strictObject({ quarantine_id: id, sha256, original_path: text(4096), reason: text(500), quarantined_at: ms, restored_at: ms.nullable(), restored_by: text(200).nullable() });
export const incidentReport = z.strictObject({ pid: z.number().int(), ts: ms, signal: text(64), files_affected: int, cached_files: int, process_chain: z.array(text(4096)).max(16), status: z.enum(['open', 'restoring', 'restored', 'closed']) });
export const mailReport = z.strictObject({
  message_id_hash: z.string().min(8).max(128), sender_domain: text(253), verdict: z.enum(['clean', 'suspicious', 'phishing']), signals: z.array(text(300)).max(30),
  action: z.enum(['none', 'tag', 'quarantine', 'remove']), ts: ms, target_user: text(200).nullable(), banner: text(500).nullable(),
});
export const extensionReport = z.strictObject({
  browser: z.enum(EXT_BROWSERS), ext_id: z.string().min(1).max(128), name: text(200), version: text(64), permissions: z.array(text(100)).max(100),
  install_source: z.enum(['store', 'sideload', 'policy', 'unknown']), publisher_verified: z.boolean(), recent_owner_change: z.boolean(), threat_intel_hit: z.boolean(), sends_page_content_to_ai: z.boolean(), seen_at: ms,
});
export const sensorStateReport = z.strictObject({
  inventory: inventoryReport.optional(), sensor: sensorStatusReport.optional(),
  quarantine: z.array(quarantineReport).max(500).optional(), incidents: z.array(incidentReport).max(100).optional(),
  mail_verdicts: z.array(mailReport).max(500).optional(), extensions: z.array(extensionReport).max(500).optional(),
});

// ---------- device views ----------
export const deviceSensorView = z.strictObject({
  device_id: id, reported_at: ms.nullable(), inventory: inventoryReport.nullable(),
  health: z.strictObject({ score: z.number(), label: z.enum(['Healthy', 'Needs attention', 'At risk']), factors: z.array(z.strictObject({ factor: z.string(), points: z.number() })) }).nullable(),
  sensor: sensorStatusReport.nullable(), stale: z.boolean(), vulnerable: z.number().int().nonnegative(), checks_failed: z.number().int().nonnegative(),
});
export const checkRow = z.strictObject({ check_id: z.string(), title: z.string(), status: z.enum(['pass', 'fail', 'unknown']), evidence: z.string(), fix: z.string(), checked_at: ms });
export const checksSummary = z.strictObject({
  devices_reporting: z.number().int().nonnegative(),
  checks: z.array(z.strictObject({ check_id: z.string(), title: z.string(), pass: z.number().int(), fail: z.number().int(), unknown: z.number().int(), percent_pass: z.number().nullable() })),
});
export const procNode: z.ZodType<ProcNodeView> = z.lazy(() => z.strictObject({
  pid: z.number().int(), ppid: z.number().int().nullable(), exe: z.string(), cmdline: z.string(), at: ms, signer: z.string().nullable(), sha256: sha256.nullable(),
  network: int, files: int, dns: int, children: z.array(procNode),
}));
export interface ProcNodeView { pid: number; ppid: number | null; exe: string; cmdline: string; at: number; signer: string | null; sha256: string | null; network: number; files: number; dns: number; children: ProcNodeView[] }
export const processesQuery = z.strictObject({ from: z.coerce.number().int().nonnegative().optional(), to: z.coerce.number().int().nonnegative().optional() });
export const processesView = z.strictObject({ roots: z.array(procNode), truncated: z.boolean() });

// ---------- hunt ----------
export const INDICATOR_KINDS = ['sha256', 'domain', 'ip', 'command'] as const;
export const huntRequest = z.strictObject({
  indicator: z.strictObject({ kind: z.enum(INDICATOR_KINDS), value: z.string().trim().min(1).max(512) }), from: ms, to: ms,
  scope: z.strictObject({ device_ids: z.array(id).max(1000).optional(), groups: z.array(id).max(50).optional() }).default({}),
  limit: z.number().int().min(1).max(500).default(200),
});
export const huntHit = z.strictObject({ event_id: z.string(), device_id: z.string().nullable(), hostname: z.string().nullable(), ts: ms, subtype: z.string(), pid: z.number().int().nullable(), summary: z.string() });
export const huntResult = z.strictObject({ items: z.array(huntHit).max(500), truncated: z.boolean(), devices: z.number().int().nonnegative() });

// ---------- quarantine, ransomware, restore ----------
export const quarantineView = quarantineReport.extend({ device_id: id, hostname: z.string().nullable(), restore_pending: z.boolean() });
export const incidentView = incidentReport.extend({ incident_id: z.string(), device_id: id, hostname: z.string().nullable(), last_ts: ms, signals: z.array(z.string()) });
export const restoreFilesRequest = z.strictObject({
  scope: z.enum(['incident', 'time_range']), incident_id: z.string().max(128).optional(), from: ms.optional(), to: ms.optional(), reason: sensorReason,
}).superRefine((b, c) => {
  if (b.scope === 'incident' && !b.incident_id) c.addIssue({ code: 'custom', message: 'incident_id is required for scope incident' });
  if (b.scope === 'time_range' && (b.from === undefined || b.to === undefined || b.to < b.from)) c.addIssue({ code: 'custom', message: 'from and to are required for scope time_range, and to must not be before from' });
});
export const processKillRequest = z.strictObject({ reason: sensorReason });

// ---------- rules: applications (65), device control (66), DLP (68) ----------
export const RULE_KINDS = ['app', 'device_control', 'dlp'] as const;
export const APP_MODES = ['audit', 'block', 'allow_only'] as const;
const appBody = {
  match_type: z.enum(['hash', 'signer', 'path', 'bundle_id', 'package', 'category']), value: z.string().trim().min(1).max(1024),
  action: z.enum(['allow', 'block', 'audit']), mode: z.enum(APP_MODES).default('audit'),
};
const deviceBody = {
  device_class: z.enum(['mass_storage', 'mtp', 'bluetooth', 'thunderbolt', 'hid', 'other']), mode: z.enum(['allow', 'read_only', 'block', 'encrypted_only']),
  vendor_id: z.string().max(8).nullable().default(null), product_id: z.string().max(8).nullable().default(null), serial: z.string().max(128).nullable().default(null),
};
const dlpBody = {
  channels: z.array(z.enum(['removable_media', 'cloud_sync', 'browser_upload', 'clipboard', 'print', 'screen_capture', 'email_attachment', 'agent_egress'])).min(1).max(8),
  classifications: z.array(z.enum(['public', 'internal', 'confidential', 'restricted'])).max(4), destinations: z.array(z.string().min(1).max(255)).max(50).default([]),
  action: z.enum(['allow', 'warn', 'block', 'log']), needs_content: z.boolean().default(false),
};
const common = { scope: scope.default({}), expires_at: ms.nullable().default(null), note: z.string().max(500).optional() };
export const ruleBodies = { app: z.strictObject({ ...appBody, ...common }), device_control: z.strictObject({ ...deviceBody, ...common }), dlp: z.strictObject({ ...dlpBody, ...common }) } as const;
const writeWith = <T extends z.ZodObject>(b: T) => b.extend({ reason: sensorReason });
export const ruleWrite = { app: writeWith(ruleBodies.app), device_control: writeWith(ruleBodies.device_control), dlp: writeWith(ruleBodies.dlp) } as const;
export const ruleView = {
  app: ruleBodies.app.extend({ rule_id: id, created_by: z.string(), created_at: ms, updated_at: ms }),
  device_control: ruleBodies.device_control.extend({ rule_id: id, created_by: z.string(), created_at: ms, updated_at: ms }),
  dlp: ruleBodies.dlp.extend({ rule_id: id, created_by: z.string(), created_at: ms, updated_at: ms }),
} as const;
export const deleteRuleRequest = z.strictObject({ reason: sensorReason });
export const appAuditSummary = z.strictObject({ since: ms, allowed: int, audited: int, would_block: int, blocked: int, audit_started_at: ms.nullable(), allow_only_ready: z.boolean() });
export const dlpEventView = z.strictObject({
  event_id: z.string(), device_id: id, hostname: z.string().nullable(), ts: ms, channel: z.string(), rule_id: z.string(), action: z.enum(['allow', 'warn', 'block', 'log']),
  file_sha256: sha256.nullable(), classification: z.string().nullable(), destination: z.string().nullable(), justification_given: z.boolean(),
});
export const dlpEventsQuery = z.strictObject({
  cursor: z.string().max(512).optional(), limit: z.coerce.number().int().min(1).max(500).optional(),
  channel: z.string().max(32).optional(), action: z.enum(['allow', 'warn', 'block', 'log']).optional(), device: id.optional(), from: z.coerce.number().int().nonnegative().optional(),
});

// ---------- vulnerabilities (72) ----------
export const vulnView = z.strictObject({
  device_id: id, hostname: z.string().nullable(), software: z.string(), version: z.string().nullable(), cve_id: z.string(), cvss: z.number(), epss: z.number(), kev: z.boolean(),
  confidence: z.enum(['confirmed', 'possible']), priority: z.number(), badges: z.array(z.enum(['Exploited', 'Critical'])), fixed_version: z.string().nullable(), remediation: z.string(), status: z.string(),
});
export const vulnQuery = z.strictObject({
  cursor: z.string().max(512).optional(), limit: z.coerce.number().int().min(1).max(500).optional(),
  kev: z.enum(['true', 'false']).optional(), device: id.optional(), cve: z.string().max(32).optional(),
});
export const advisoryImport = z.strictObject({
  advisories: z.array(z.strictObject({
    cve_id: z.string().regex(/^[A-Za-z0-9-]{3,40}$/), name: z.string().min(1).max(200), ecosystem: z.string().max(32).optional(),
    ranges: z.array(z.strictObject({ introduced: z.string().max(64), introduced_exclusive: z.boolean().optional(), fixed: z.string().max(64).nullable(), last_affected: z.string().max(64).nullable().optional() })).min(1).max(20), cvss: z.number().min(0).max(10), epss: z.number().min(0).max(1), kev: z.boolean(), inferred: z.boolean().optional(),
  })).max(5000),
  kev_cves: z.array(z.string().regex(/^[A-Za-z0-9-]{3,40}$/)).max(5000).default([]), reason: sensorReason,
});
export const feedStatusView = z.strictObject({
  sources: z.array(z.strictObject({ source: z.enum(['kev', 'nvd', 'osv', 'epss']), enabled: z.boolean(), last_at: ms.nullable(), advisories: int, errors: z.array(z.string().max(400)).max(20) })),
  advisories_held: int,
});
export const advisoryImportResult = z.strictObject({ imported: int, kev_marked: int, devices_rescanned: int });

// ---------- browser extensions (73) ----------
export const EXT_STATUSES = ['audit', 'allowed', 'blocked'] as const;
export const extensionView = z.strictObject({
  extension_id: z.string(), browser: z.enum(EXT_BROWSERS), ext_id: z.string(), name: z.string(), versions: z.array(z.string()), permissions: z.array(z.string()),
  risk_score: z.number().int(), risk_level: z.enum(['low', 'medium', 'high']), reasons: z.array(z.string()), devices: z.number().int().nonnegative(), users: z.number().int().nonnegative(),
  status: z.enum(EXT_STATUSES), status_reason: z.string().nullable(),
});
export const extensionStatusRequest = z.strictObject({ status: z.enum(EXT_STATUSES), reason: sensorReason });

// ---------- mail verdicts (67) ----------
export const mailVerdictView = mailReport.extend({ device_id: id, hostname: z.string().nullable() });
export const mailQuery = z.strictObject({ cursor: z.string().max(512).optional(), limit: z.coerce.number().int().min(1).max(500).optional(), verdict: z.enum(['clean', 'suspicious', 'phishing']).optional() });
export const mailSummary = z.strictObject({
  counts: z.strictObject({ clean: int, suspicious: int, phishing: int }),
  top_targets: z.array(z.strictObject({ user: z.string(), count: int })).max(10), top_domains: z.array(z.strictObject({ domain: z.string(), count: int })).max(10),
});

// ---------- privileged mode (75) ----------
export const privilegedModeSet = z.strictObject({ enabled: z.boolean(), capabilities: z.array(cap).max(5), notice_version: z.string().max(64).default(''), notice_covers_content_inspection: z.boolean().default(false), reason: sensorReason });
export const privilegedModeView = z.strictObject({
  group_id: id, enabled: z.boolean(), capabilities: z.array(cap), notice_version: z.string(), devices: int, active_devices: int, degraded_devices: int,
  updated_by: z.string().nullable(), updated_at: ms.nullable(), impact: z.array(z.string()), bundle_required: z.boolean(),
});
export const privilegedModeList = z.strictObject({ items: z.array(privilegedModeView).max(500) });
