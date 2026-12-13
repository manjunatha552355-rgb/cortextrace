import { z } from 'zod';
import { DATA_CLASSES, EVENT_TYPES, type EventType } from './event.ts';

// Payload contract per event type (docs/V2_CONTRACTS.md, contract 1).
//
// v1 types keep loose payloads: adapters have always added runtime-specific keys, and v1 ingest must keep working.
// Every v2 type is produced by the engine only (never accepted from agents, see AGENT_EVENT_TYPES) and has a strict
// payload, so a producer cannot slip an extra field (for example a raw secret) into it.
// Payloads never hold secret values: only fingerprints (first 8 hex of SHA-256), digests and placeholder ids.

const sha256 = z.string().regex(/^[0-9a-f]{64}$/);
const fingerprint = z.string().regex(/^[0-9a-f]{8}$/);
const id = z.string().min(1).max(200);
const short = z.string().max(500);
const ids = z.array(id).max(200);
const count = z.number().int().nonnegative();
const port = z.number().int().min(0).max(65535);
const epochMs = z.number().int().nonnegative();

/** Event types an agent, SDK or hook may submit on the ingest API. Everything else is engine-assigned. */
export const AGENT_EVENT_TYPES = EVENT_TYPES.slice(0, EVENT_TYPES.indexOf('gate_decision')) as readonly EventType[];
/** v2 types emitted only by the engine, the broker, the proxy, the sensor channel or the fleet channel. */
export const ENGINE_EVENT_TYPES = EVENT_TYPES.slice(EVENT_TYPES.indexOf('gate_decision')) as readonly EventType[];
export const isAgentEventType = (t: string) => (AGENT_EVENT_TYPES as readonly string[]).includes(t);

// ---------- v1 (loose) ----------
const loose = <T extends z.ZodRawShape>(shape: T) => z.looseObject(shape);
const filePayload = loose({ path: z.string().max(4096).optional(), operation: z.string().max(32).optional(), size: count.optional(), content_length: count.optional(), relative_path: z.string().max(4096).optional(), pattern: z.string().max(4096).optional() });
const toolPayload = loose({ tool_name: z.string().max(200).nullish(), arguments: z.unknown().optional(), success: z.boolean().optional(), error: z.string().max(4096).optional(), output_length: count.optional(), output: z.string().optional() });
const approvalPayload = loose({ approval_id: id.optional(), decision_id: id.optional(), tool_name: z.string().max(200).nullish(), reason: z.string().max(2000).optional() });
const detectionPayload = loose({
  detection_id: id.optional(), rule_id: id.optional(), rule_name: short.optional(), reason: z.string().max(2000).optional(), evidence: z.array(z.string()).optional(),
  classification: z.string().max(64).optional(), confidence: z.number().min(0).max(1).optional(),
  /** v2: detection type and its typed details (DETECTION_DETAIL_SCHEMAS) */
  detection_type: z.string().max(64).optional(), details: z.record(z.string(), z.unknown()).optional(),
});

// ---------- detections (items 7, 14, 37, 47) ----------
export const DETECTION_TYPES = ['rule', 'exfil_correlation', 'prompt_injection', 'anomaly', 'email_exfil'] as const;
export type DetectionType = (typeof DETECTION_TYPES)[number];
export const DETECTION_DETAIL_SCHEMAS = {
  rule: z.strictObject({ rule_id: id, attack_ids: z.array(z.string().max(32)).max(32).default([]) }),
  /** item 7 */
  exfil_correlation: z.strictObject({
    secret_event_id: id, egress_event_id: id, delta_s: z.number().nonnegative(), destination: z.string().max(255),
    reputation: z.enum(['known_service', 'approved_llm', 'new_domain', 'threat_intel', 'unknown']), bytes_out: count.nullable(), score: z.number().min(0).max(100),
  }),
  /** item 14 */
  prompt_injection: z.strictObject({
    source_type: z.enum(['web', 'file', 'mcp_tool_result', 'email', 'repo', 'user', 'other']), source_ref: z.string().max(1024), content_sha256: sha256,
    injection_score: z.number().min(0).max(1), detectors: z.array(z.string().max(64)).max(32), spans: z.array(z.strictObject({ start: count, end: count })).max(100),
  }),
  /** item 37 */
  anomaly: z.strictObject({ feature: z.string().max(100), observed: z.number(), expected_low: z.number(), expected_high: z.number(), rarity: z.number().min(0).max(1) }),
  /** item 47: subject hash and sender domain only, never mail content */
  email_exfil: z.strictObject({
    mail_event_id: id, egress_event_id: id, delta_s: z.number().nonnegative(), sender_domain: z.string().max(255), subject_sha256: sha256,
    destination: z.string().max(255), label: z.enum(DATA_CLASSES).nullable(),
  }),
} satisfies Record<DetectionType, z.ZodType>;

// ---------- sensor events (items 62 to 75; wire format in proto/cortextrace/sensor/v1) ----------
const proc = { pid: z.number().int(), ppid: z.number().int().nullable(), exe: z.string().max(4096), sha256: sha256.nullable(), signer: z.string().max(200).nullable(), user: z.string().max(200).nullable() };
export const SENSOR_SUBTYPES = [
  'process_start', 'process_exit', 'image_load', 'file_activity', 'registry_change', 'network_connect', 'dns_query',
  'privilege_change', 'script_activity', 'dlp', 'posture_check', 'app_control', 'ransomware_signal', 'extension_change', 'quarantine_record', 'mail_verdict', 'extension_record',
] as const;
export const sensorEventPayloadSchema = z.discriminatedUnion('subtype', [
  z.strictObject({ subtype: z.literal('process_start'), ...proc, cmdline: z.string().max(32_768), parent_chain: z.array(z.string().max(4096)).max(16) }),
  z.strictObject({ subtype: z.literal('process_exit'), pid: z.number().int(), exit_code: z.number().int().nullable() }),
  z.strictObject({ subtype: z.literal('image_load'), pid: z.number().int(), path: z.string().max(4096), sha256: sha256.nullable(), signer: z.string().max(200).nullable() }),
  z.strictObject({ subtype: z.literal('file_activity'), pid: z.number().int(), op: z.enum(['create', 'modify', 'delete', 'rename']), path: z.string().max(4096), new_path: z.string().max(4096).nullable(), sha256: sha256.nullable(), entropy: z.number().min(0).max(8).nullable() }),
  z.strictObject({ subtype: z.literal('registry_change'), pid: z.number().int(), key: z.string().max(1024), value_name: z.string().max(256).nullable(), op: z.enum(['set', 'delete', 'create']) }),
  z.strictObject({ subtype: z.literal('network_connect'), pid: z.number().int(), direction: z.enum(['outbound', 'inbound']), remote_ip: z.string().max(64), remote_port: port, protocol: z.enum(['tcp', 'udp']), host: z.string().max(255).nullable(), bytes_out: count.nullable() }),
  z.strictObject({ subtype: z.literal('dns_query'), pid: z.number().int().nullable(), name: z.string().max(255), qtype: z.string().max(16), answers: z.array(z.string().max(64)).max(32) }),
  z.strictObject({ subtype: z.literal('privilege_change'), pid: z.number().int(), from_user: z.string().max(200).nullable(), to_user: z.string().max(200), method: z.string().max(64) }),
  z.strictObject({ subtype: z.literal('script_activity'), pid: z.number().int(), engine: z.enum(['powershell', 'amsi', 'wscript', 'osascript', 'other']), content_sha256: sha256, length: count, verdict: z.enum(['clean', 'suspicious', 'malicious', 'unknown']) }),
  z.strictObject({ subtype: z.literal('dlp'), channel: z.enum(['removable_media', 'cloud_sync', 'browser_upload', 'clipboard', 'print', 'screen_capture', 'email_attachment', 'agent_egress']), rule_id: id, action: z.enum(['allow', 'warn', 'block', 'log']), file_sha256: sha256.nullable(), classification: z.enum(DATA_CLASSES).nullable(), destination: z.string().max(255).nullable(), justification_given: z.boolean() }),
  z.strictObject({ subtype: z.literal('posture_check'), check_id: z.string().max(64), status: z.enum(['pass', 'fail', 'unknown']), evidence: z.string().max(1000) }),
  z.strictObject({ subtype: z.literal('app_control'), ...proc, rule_id: id.nullable(), action: z.enum(['allowed', 'audited', 'blocked']), mode: z.enum(['audit', 'block', 'allow_only']) }),
  z.strictObject({ subtype: z.literal('ransomware_signal'), pid: z.number().int(), signal: z.enum(['canary_touched', 'mass_rename', 'entropy_rise', 'ransom_note', 'shadow_copy_delete', 'backup_tamper']), files_affected: count, cached_files: count, process_chain: z.array(z.string().max(4096)).max(16) }),
  z.strictObject({ subtype: z.literal('quarantine_record'), quarantine_id: id, sha256, original_path: z.string().max(4096), reason: z.string().max(500), quarantined_at_ms: count, restored_at_ms: count.nullable(), restored_by: z.string().max(200).nullable() }),
  z.strictObject({ subtype: z.literal('mail_verdict'), message_id_hash: z.string().min(8).max(128), sender_domain: z.string().max(253), verdict: z.enum(['clean', 'suspicious', 'phishing']), signals: z.array(z.string().max(300)).max(30), action: z.enum(['none', 'tag', 'quarantine', 'remove']), target_user: z.string().max(200).nullable(), banner: z.string().max(500).nullable() }),
  z.strictObject({ subtype: z.literal('extension_record'), browser: z.enum(['chrome', 'edge', 'brave', 'firefox', 'safari']), ext_id: z.string().max(128), name: z.string().max(200), version: z.string().max(64), permissions: z.array(z.string().max(100)).max(100), install_source: z.enum(['store', 'sideload', 'policy', 'unknown']), publisher_verified: z.boolean(), recent_owner_change: z.boolean(), threat_intel_hit: z.boolean(), sends_page_content_to_ai: z.boolean() }),
  z.strictObject({ subtype: z.literal('extension_change'), browser: z.enum(['chrome', 'edge', 'brave', 'firefox', 'safari']), ext_id: z.string().max(128), version: z.string().max(64), change: z.enum(['installed', 'updated', 'removed', 'blocked']), permissions: z.array(z.string().max(100)).max(100) }),
]);
export type SensorEventPayload = z.infer<typeof sensorEventPayloadSchema>;

// ---------- payload per event type ----------
export const DEVICE_ACTIONS = ['kill', 'lock', 'wipe_selective', 'wipe_full_mdm', 'isolate', 'release', 'process_kill', 'restore_files'] as const;

export const PAYLOAD_SCHEMAS = {
  agent_started: loose({ executable: z.string().max(4096).nullish(), version: z.string().max(64).nullish() }),
  agent_stopped: loose({ executable: z.string().max(4096).nullish() }),
  session_started: loose({ cwd: z.string().max(4096).nullish() }),
  session_completed: loose({ reason: z.string().max(200).nullish() }),
  prompt_observed: loose({ prompt_length: count.optional(), prompt_sha256: sha256.optional(), prompt: z.string().optional() }),
  response_metadata: loose({ model: z.string().max(200).optional(), input_tokens: count.optional(), output_tokens: count.optional(), cost_usd: z.number().nonnegative().optional() }),
  tool_call: toolPayload,
  tool_result: toolPayload,
  command_execution: loose({ command: z.string().optional(), tool_name: z.string().max(200).nullish(), cwd: z.string().max(4096).nullish(), executable: z.string().max(4096).nullish(), success: z.boolean().optional(), exit_code: z.number().int().nullish() }),
  process_started: loose({ executable: z.string().max(4096).nullish(), command: z.string().optional(), parent_name: z.string().max(200).nullish() }),
  process_exited: loose({ exit_code: z.number().int().nullish() }),
  file_created: filePayload, file_modified: filePayload, file_deleted: filePayload, file_read: filePayload, directory_access: filePayload,
  network_connection_metadata: loose({ remote_ip: z.string().max(64).optional(), remote_port: port.optional(), host: z.string().max(255).optional(), url: z.string().max(4096).optional(), loopback: z.boolean().optional(), direction: z.string().max(16).optional(), process_name: z.string().max(200).optional(), via: z.string().max(32).optional() }),
  mcp_call: loose({ mcp_server: z.string().max(200).optional(), mcp_tool: z.string().max(200).optional(), tool_name: z.string().max(200).nullish(), arguments: z.unknown().optional() }),
  mcp_server_activity: loose({ mcp_server: z.string().max(200).optional(), transport: z.string().max(32).optional() }),
  approval_requested: approvalPayload, approval_granted: approvalPayload, approval_denied: approvalPayload,
  authentication_event: loose({ method: z.string().max(64).optional(), outcome: z.string().max(32).optional(), provider: z.string().max(64).optional() }),
  error: loose({ message: z.string().max(4096).optional(), code: z.string().max(64).optional() }),
  warning: loose({ message: z.string().max(4096).optional(), code: z.string().max(64).optional() }),
  security_detection: detectionPayload,
  policy_violation: detectionPayload,

  // ----- v2, engine-only, strict -----
  /** item 1: emitted by Gate.record (src/gate/gate.ts) */
  gate_decision: z.strictObject({
    decision_id: id, action_kind: z.string().max(32), target: short, tool_name: z.string().max(200).nullable(),
    would_decision: z.enum(['allow', 'ask', 'deny']), decided_by: z.string().max(32), mode: z.enum(['observe', 'ask_on_risky', 'enforce']),
    rule_ids: ids, policy_ids: ids, reason: short, latency_ms: z.number().nonnegative(),
  }),
  /** item 5 */
  secret_requested: z.strictObject({ request_id: id, ref_id: id, purpose: short, ttl_s: z.number().int().positive(), decision_id: id.nullable() }),
  secret_issued: z.strictObject({
    token_id: id, ref_id: id, vault_id: id.nullable(), fingerprint, ttl_s: z.number().int().positive(), expires_at: epochMs,
    revocable: z.boolean(), dynamic: z.boolean(), delivery: z.enum(['env', 'mcp', 'sdk']),
  }),
  secret_revoked: z.strictObject({ token_id: id, ref_id: id, fingerprint, cause: z.enum(['ttl', 'session_end', 'kill', 'manual', 'vault_error']), lease_revoked: z.boolean() }),
  /** item 8: placeholder ids only (`aws_key:3f9a`), never the value */
  redaction_applied: z.strictObject({
    detector: z.string().max(64), count: z.number().int().positive(), destination: z.string().max(255), mode: z.enum(['redact', 'block', 'log_only']),
    direction: z.enum(['request', 'response']), placeholder_ids: z.array(z.string().regex(/^[a-z0-9_]{1,64}:[0-9a-f]{4,16}$/)).max(200),
  }),
  /** item 15: emitted by Engine (src/core/engine.ts) */
  egress_blocked: z.strictObject({ host: z.string().max(255), remote_port: port, reason: short, blocked_id: id }),
  /** item 9 */
  mcp_server_discovered: z.strictObject({
    server_id: id, name: z.string().max(200), transport: z.enum(['stdio', 'http', 'sse']), source: z.enum(['config', 'process', 'egress', 'shim']),
    source_digest: z.string().max(200).nullable(), publisher: z.string().max(200).nullable(), version: z.string().max(64).nullable(), config_path: z.string().max(4096).nullable(),
  }),
  /** items 10, 11 */
  mcp_manifest_changed: z.strictObject({
    server_id: id, previous_sha256: sha256.nullable(), sha256, added: z.array(z.string().max(200)).max(500), removed: z.array(z.string().max(200)).max(500),
    changed: z.array(z.string().max(200)).max(500), poisoning_signals: z.array(z.string().max(64)).max(32), action: z.enum(['blocked', 'warned', 'approved']),
  }),
  /** item 12 */
  package_installed: z.strictObject({
    ecosystem: z.enum(['npm', 'pypi', 'cargo', 'go', 'rubygems', 'brew', 'other']), name: z.string().max(214), version: z.string().max(64).nullable(),
    verdict: z.enum(['allow', 'warn', 'block', 'unknown']), risk_score: z.number().min(0).max(100), signals: z.array(z.string().max(64)).max(32),
  }),
  /** item 38 */
  canary_triggered: z.strictObject({ canary_id: id, kind: z.enum(['cloud_key', 'env_entry', 'ssh_key', 'honey_file', 'url']), location: z.string().max(4096), trigger: z.enum(['file_read', 'key_use', 'dns', 'url']), actor: z.enum(['agent', 'human', 'indexer', 'external']) }),
  /** item 44 */
  rollback_performed: z.strictObject({ snapshot_id: id, scope: z.enum(['session', 'point', 'files']), files_count: count, bytes: count, conflicts: count, trigger: z.enum(['user', 'kill', 'detection']) }),
  /** items 76 to 78: record ids and notice digests only; the withdrawal comment never leaves the consent record */
  consent_given: z.strictObject({ consent_id: id, notice_version: z.string().max(64), notice_sha256: sha256, language: z.string().max(16), items: z.array(z.string().max(64)).max(64), method: z.enum(['click', 'mdm', 'admin_on_behalf']) }),
  consent_withdrawn: z.strictObject({ consent_id: id, notice_version: z.string().max(64), items: z.array(z.string().max(64)).max(64), tier: z.enum(['baseline', 'optional', 'personal_device']), escalation_id: id.nullable() }),
  /** items 31, 79 */
  protection_disabled: z.strictObject({
    component: z.enum(['gate', 'egress', 'sensor', 'hooks', 'monitoring', 'audit', 'app']),
    route: z.enum(['setting', 'tamper', 'uninstall', 'process_stopped', 'hooks_removed', 'proxy_bypassed', 'heartbeat_lost']),
    by: z.enum(['user', 'admin', 'system', 'unknown']), audit_seq: z.number().int().positive().nullable(),
    /** hooks_removed (WSH-30): the config file that changed, what happened to it and, when the sensor saw it, the process */
    file: z.string().max(4096).optional(), change: z.enum(['removed', 'altered']).optional(), pid: z.number().int().optional(), process_name: z.string().max(200).optional(),
  }),
  /** item 31 */
  integrity_failed: z.strictObject({ component: z.string().max(64), expected_sha256: sha256.nullable(), actual_sha256: sha256.nullable(), detail: short }),
  /** items 4, 69, 70 */
  device_action: z.strictObject({
    command_id: id, action: z.enum(DEVICE_ACTIONS), status: z.enum(['received', 'applied', 'failed', 'expired', 'cancelled', 'rejected']),
    issued_by: z.string().max(200), detail: short,
  }),
  /** items 62 to 75 */
  sensor_event: sensorEventPayloadSchema,
  /** item 43 */
  browser_action: z.strictObject({
    url_host: z.string().max(255), action: z.enum(['navigate', 'submit_form', 'download', 'upload', 'oauth_consent', 'click', 'type']), automated: z.boolean(),
    automation: z.enum(['cdp', 'webdriver', 'playwright', 'puppeteer', 'accessibility', 'extension', 'computer_use', 'unknown']),
    sensitive_domain: z.boolean(), field_types: z.array(z.string().max(32)).max(64),
  }),
  /** item 66: names, sizes and hashes only, never content */
  removable_media: z.strictObject({
    action: z.enum(['mounted', 'blocked', 'read_only', 'copy', 'removed']), device_class: z.enum(['mass_storage', 'mtp', 'bluetooth', 'thunderbolt', 'other']),
    vendor_id: z.string().max(8).nullable(), product_id: z.string().max(8).nullable(), serial_sha256: sha256.nullable(), files_count: count, bytes: count,
  }),
} satisfies Record<EventType, z.ZodType>;

/** Validates a payload against its event type's contract. Returns null when valid, else the first problems. */
export function payloadProblems(type: EventType, payload: unknown): string | null {
  const r = PAYLOAD_SCHEMAS[type].safeParse(payload);
  return r.success ? null : r.error.issues.slice(0, 5).map((i) => `${i.path.join('.') || '(payload)'}: ${i.message}`).join('; ');
}

