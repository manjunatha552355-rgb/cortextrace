// Contract 6: connector interfaces (items 6, 23, 25, 26, 38, 47, 49, 67). Interfaces and zod config schemas only;
// implementations are WS-A (vaults) and WS-E (the rest).
//
// Rules for every connector:
// - Config objects never hold credentials. They name a credential (`credential_ref`) kept in the OS keychain on the
//   endpoint or in the server's envelope-encrypted store (KMS-wrapped data keys). Config is safe to store, audit and show.
// - Read-only scopes by default; write scopes (revoke sessions, wipe, remediate mail) are opt-in per tenant and every
//   write is step-up authenticated and audited by the caller.
// - test() never throws for a reachable-but-misconfigured target: it returns ok=false with a fix hint.
// - Outbound messages and exports are redacted before they leave (no secret values, no full commands with secrets).
import { z } from 'zod';
import type { AgentEvent } from '../core/schema.ts';
import { DATA_CLASSES, SEVERITIES } from '../core/schema.ts';
import type { Page } from './storage.ts';

const credentialRef = z.string().min(1).max(200).regex(/^(keychain|kms|env):[A-Za-z0-9._\/-]+$/, 'credential_ref names a keychain/kms/env entry, never a secret value');
const httpsUrl = z.url({ protocol: /^https$/ });
const name = z.string().min(1).max(200);

export interface TestResult {
  ok: boolean;
  /** human-readable, with a fix hint when not ok (403 policy, wrong mount path, expired token, ...) */
  detail: string;
  /** item 6: the credential can do more than this connector needs; the UI warns */
  wider_than_needed?: boolean;
}

// ---------- vaults (items 5, 6; WS-A) ----------
/** A value only ever lives in memory for delivery; callers zero `value` after use (buffer.fill(0)). */
export interface SecretValue { value: Buffer; lease_id: string | null; ttl_s: number | null; revocable: boolean }

export interface VaultConnector {
  readonly type: string;
  test(): Promise<TestResult>;
  read(path: string): Promise<SecretValue>;
  mintDynamic?(role: string, ttlS: number): Promise<SecretValue>;
  revoke(leaseId: string): Promise<void>;
  list?(prefix: string): Promise<string[]>;
}

export const VAULT_TYPES = ['hashicorp_vault', 'aws_secrets_manager', 'aws_sts', 'azure_key_vault', 'gcp_secret_manager', 'onepassword', 'os_keychain'] as const;
export const vaultConfigSchema = z.discriminatedUnion('type', [
  z.strictObject({ type: z.literal('hashicorp_vault'), display_name: name, address: httpsUrl, namespace: z.string().max(200).nullable(), auth_method: z.enum(['token', 'approle', 'kubernetes']), mount: z.string().min(1).max(200), engine: z.enum(['kv2', 'database', 'aws']), role: z.string().max(200).nullable(), credential_ref: credentialRef }),
  z.strictObject({ type: z.literal('aws_secrets_manager'), display_name: name, region: z.string().regex(/^[a-z]{2}(-[a-z]+)+-\d$/), auth_method: z.enum(['iam_role', 'sso_profile']), role_arn: z.string().max(2048).nullable(), profile: z.string().max(200).nullable() }),
  z.strictObject({ type: z.literal('aws_sts'), display_name: name, region: z.string().regex(/^[a-z]{2}(-[a-z]+)+-\d$/), auth_method: z.enum(['iam_role', 'sso_profile']), role_arn: z.string().max(2048), profile: z.string().max(200).nullable() }),
  z.strictObject({ type: z.literal('azure_key_vault'), display_name: name, vault_url: httpsUrl, auth_method: z.enum(['managed_identity', 'service_principal']), tenant_id: z.string().max(64).nullable(), client_id: z.string().max(64).nullable(), credential_ref: credentialRef.nullable() }),
  z.strictObject({ type: z.literal('gcp_secret_manager'), display_name: name, project_id: z.string().min(1).max(100), auth_method: z.enum(['workload_identity', 'service_account']), credential_ref: credentialRef.nullable() }),
  z.strictObject({ type: z.literal('onepassword'), display_name: name, mode: z.enum(['connect', 'service_account']), connect_url: httpsUrl.nullable(), credential_ref: credentialRef }),
  z.strictObject({ type: z.literal('os_keychain'), display_name: name, service_prefix: z.string().min(1).max(100) }),
]);
export type VaultConfig = z.infer<typeof vaultConfigSchema>;

// ---------- SIEM export, OCSF 1.3 (item 23; WS-E) ----------
export const OCSF_VERSION = '1.3.0';
/** OCSF class_uid per Cortextrace event type (spec item 23 mapping). Cortextrace-only fields go in `unmapped` under `cortextrace.`. */
export const OCSF_CLASSES = {
  file_system_activity: 1001, process_activity: 1007, detection_finding: 2004, account_change: 3001, authentication: 3002,
  entity_management: 3004, network_activity: 4001, http_activity: 4002, dns_activity: 4003, api_activity: 6003,
} as const;
export const OCSF_CLASS_FOR_EVENT = {
  agent_started: 'process_activity', agent_stopped: 'process_activity', session_started: 'api_activity', session_completed: 'api_activity',
  prompt_observed: 'api_activity', response_metadata: 'api_activity', tool_call: 'api_activity', tool_result: 'api_activity',
  command_execution: 'process_activity', process_started: 'process_activity', process_exited: 'process_activity',
  file_created: 'file_system_activity', file_modified: 'file_system_activity', file_deleted: 'file_system_activity', file_read: 'file_system_activity', directory_access: 'file_system_activity',
  network_connection_metadata: 'network_activity', mcp_call: 'api_activity', mcp_server_activity: 'api_activity',
  approval_requested: 'api_activity', approval_granted: 'api_activity', approval_denied: 'api_activity',
  authentication_event: 'authentication', error: 'api_activity', warning: 'api_activity', security_detection: 'detection_finding', policy_violation: 'detection_finding',
  gate_decision: 'api_activity', secret_requested: 'api_activity', secret_issued: 'api_activity', secret_revoked: 'api_activity', redaction_applied: 'http_activity',
  egress_blocked: 'network_activity', mcp_server_discovered: 'entity_management', mcp_manifest_changed: 'entity_management', package_installed: 'process_activity',
  canary_triggered: 'detection_finding', rollback_performed: 'file_system_activity', consent_given: 'entity_management', consent_withdrawn: 'entity_management',
  protection_disabled: 'entity_management', device_action: 'entity_management', sensor_event: 'process_activity', integrity_failed: 'detection_finding',
  browser_action: 'http_activity', removable_media: 'file_system_activity',
} as const satisfies Record<AgentEvent['event_type'], keyof typeof OCSF_CLASSES>;

/** Base attributes every exported OCSF record carries; class-specific attributes are added by the mapper. */
export const ocsfRecordSchema = z.looseObject({
  class_uid: z.number().int(), category_uid: z.number().int().min(1).max(9), activity_id: z.number().int().min(0).max(99), type_uid: z.number().int(),
  time: z.number().int().nonnegative(), severity_id: z.number().int().min(0).max(6), status_id: z.number().int().min(0).max(99).optional(),
  metadata: z.looseObject({ version: z.literal(OCSF_VERSION), uid: z.string(), product: z.looseObject({ name: z.literal('Cortextrace'), vendor_name: z.literal('Cortextrace') }) }),
  unmapped: z.record(z.string().regex(/^cortextrace\./), z.unknown()).optional(),
});
export type OcsfRecord = z.infer<typeof ocsfRecordSchema>;
/** OCSF severity_id: 1 Informational .. 5 Critical (0 Unknown, 6 Fatal unused). */
export const OCSF_SEVERITY = { INFO: 1, LOW: 2, MEDIUM: 3, HIGH: 4, CRITICAL: 5 } as const satisfies Record<(typeof SEVERITIES)[number], number>;

export interface OcsfMapper { toOcsf(e: AgentEvent): OcsfRecord }

export interface SendResult { accepted: number; failed: { index: number; error: string; retryable: boolean }[] }
/** At-least-once: the caller retries retryable failures and moves the rest to the dead-letter store. */
export interface SiemExporter {
  readonly type: SiemType;
  test(): Promise<TestResult>;
  send(batch: OcsfRecord[]): Promise<SendResult>;
}
export const SIEM_TYPES = ['splunk_hec', 'sentinel', 'elastic', 'google_secops', 'syslog', 'kafka', 'security_lake', 'webhook'] as const;
export type SiemType = (typeof SIEM_TYPES)[number];
const exportFilters = z.strictObject({ min_severity: z.enum(SEVERITIES).default('INFO'), event_types: z.array(z.string().max(64)).max(64).optional(), info_sample_rate: z.number().min(0).max(1).default(1) });
export const siemConfigSchema = z.discriminatedUnion('type', [
  z.strictObject({ type: z.literal('splunk_hec'), url: httpsUrl, index: z.string().max(100).nullable(), credential_ref: credentialRef, filters: exportFilters }),
  z.strictObject({ type: z.literal('sentinel'), dce_url: httpsUrl, dcr_immutable_id: z.string().max(100), stream_name: z.string().max(100), tenant_id: z.string().max(64), client_id: z.string().max(64), credential_ref: credentialRef, filters: exportFilters }),
  z.strictObject({ type: z.literal('elastic'), url: httpsUrl, index: z.string().max(100), credential_ref: credentialRef, filters: exportFilters }),
  z.strictObject({ type: z.literal('google_secops'), region: z.string().max(32), customer_id: z.string().max(64), credential_ref: credentialRef, filters: exportFilters }),
  /** RFC 5424 over TLS; `insecure_tcp` only for explicit on-prem syslog on a trusted network, shown with a warning */
  z.strictObject({ type: z.literal('syslog'), host: z.string().min(1).max(253), port: z.number().int().min(1).max(65535), transport: z.enum(['tls', 'insecure_tcp']), ca_ref: credentialRef.nullable(), filters: exportFilters }),
  z.strictObject({ type: z.literal('kafka'), brokers: z.array(z.string().max(253)).min(1).max(20), topic: z.string().max(249), sasl: z.enum(['scram_sha_512', 'oauthbearer', 'mtls']), credential_ref: credentialRef, filters: exportFilters }),
  z.strictObject({ type: z.literal('security_lake'), bucket: z.string().max(63), region: z.string().max(32), role_arn: z.string().max(2048), filters: exportFilters }),
  z.strictObject({ type: z.literal('webhook'), url: httpsUrl, hmac_ref: credentialRef, filters: exportFilters }),
]);
export type SiemConfig = z.infer<typeof siemConfigSchema>;

// ---------- identity providers (item 25; WS-E) ----------
export const idpUserSchema = z.strictObject({
  idp_id: z.string().min(1).max(200), email: z.email(), display_name: z.string().max(200), manager_id: z.string().max(200).nullable(),
  groups: z.array(z.string().max(200)).max(1000), active: z.boolean(), account_kind: z.enum(['person', 'service', 'shared']),
  risk_level: z.enum(['none', 'low', 'medium', 'high']).nullable(), updated_at: z.number().int().nonnegative(),
});
export type IdpUser = z.infer<typeof idpUserSchema>;
export const idpGroupSchema = z.strictObject({ idp_id: z.string().min(1).max(200), name: z.string().max(200), member_count: z.number().int().nonnegative().nullable() });
export type IdpGroup = z.infer<typeof idpGroupSchema>;
export const IDENTITY_SIGNALS = ['sign_in', 'mfa_failure', 'impossible_travel', 'risky_user', 'token_revoked', 'password_reset', 'account_disabled'] as const;
export const identitySignalSchema = z.strictObject({
  signal_id: z.string().min(1).max(200), idp_user_id: z.string().max(200), kind: z.enum(IDENTITY_SIGNALS), outcome: z.enum(['success', 'failure', 'unknown']),
  risk_level: z.enum(['none', 'low', 'medium', 'high']), ip: z.string().max(64).nullable(), country: z.string().length(2).nullable(), app: z.string().max(200).nullable(), at: z.number().int().nonnegative(),
});
export type IdentitySignal = z.infer<typeof identitySignalSchema>;

export interface IdpConnector {
  readonly type: IdpType;
  test(): Promise<TestResult>;
  listUsers(cursor?: string | null): Promise<Page<IdpUser>>;
  listGroups(cursor?: string | null): Promise<Page<IdpGroup>>;
  /** sign-ins and risk signals since `since` (epoch ms) */
  signals(since: number, cursor?: string | null): Promise<Page<IdentitySignal>>;
  /** write scope, opt-in: revoke the user's IdP sessions (step-up, responder role, audited by the caller) */
  revokeSessions?(idpUserId: string): Promise<void>;
}
export const IDP_TYPES = ['okta', 'entra_id', 'google_workspace'] as const;
export type IdpType = (typeof IDP_TYPES)[number];
const writeScopes = z.boolean().default(false);
export const idpConfigSchema = z.discriminatedUnion('type', [
  z.strictObject({ type: z.literal('okta'), org_url: httpsUrl, client_id: z.string().max(100), credential_ref: credentialRef, write_scopes: writeScopes }),
  z.strictObject({ type: z.literal('entra_id'), tenant_id: z.string().max(64), client_id: z.string().max(64), credential_ref: credentialRef, write_scopes: writeScopes }),
  z.strictObject({ type: z.literal('google_workspace'), customer_id: z.string().max(64), admin_email: z.email(), credential_ref: credentialRef, write_scopes: writeScopes }),
]);
export type IdpConfig = z.infer<typeof idpConfigSchema>;

// ---------- MDM (items 49, 69; WS-E) ----------
export const mdmDeviceSchema = z.strictObject({
  mdm_id: z.string().min(1).max(200), serial: z.string().max(100).nullable(), hostname: z.string().max(255), os: z.enum(['windows', 'macos', 'linux', 'ios', 'android', 'chromeos']),
  os_version: z.string().max(64), owner_email: z.email().nullable(), compliant: z.boolean().nullable(), managed: z.boolean(), last_check_in: z.number().int().nonnegative().nullable(),
});
export type MdmDevice = z.infer<typeof mdmDeviceSchema>;
export const deployPackageSchema = z.strictObject({
  os: z.enum(['windows', 'macos', 'linux']), package_url: httpsUrl, package_sha256: z.string().regex(/^[0-9a-f]{64}$/),
  /** MSI properties / managed preferences (domain io.cortextrace.agent): SERVER_URL, MODE and an enrolment token ref, never the token in clear text in logs */
  settings: z.record(z.string().regex(/^[A-Z_]+$/), z.string().max(2048)), enrolment_token_ref: credentialRef, target_groups: z.array(z.string().max(200)).min(1).max(100),
});
export type DeployPackage = z.infer<typeof deployPackageSchema>;
export interface MdmConnector {
  readonly type: MdmType;
  test(): Promise<TestResult>;
  listDevices(cursor?: string | null): Promise<Page<MdmDevice>>;
  deployPackage(p: DeployPackage): Promise<{ deployment_id: string }>;
  /** item 69: full wipe only through MDM (write scope, two-person rule enforced by the server before calling) */
  wipe?(mdmId: string): Promise<{ action_id: string }>;
  lock?(mdmId: string, message: string | null): Promise<{ action_id: string }>;
}
export const MDM_TYPES = ['intune', 'jamf', 'kandji'] as const;
export type MdmType = (typeof MDM_TYPES)[number];
export const mdmConfigSchema = z.discriminatedUnion('type', [
  z.strictObject({ type: z.literal('intune'), tenant_id: z.string().max(64), client_id: z.string().max(64), credential_ref: credentialRef, write_scopes: writeScopes }),
  z.strictObject({ type: z.literal('jamf'), url: httpsUrl, client_id: z.string().max(100), credential_ref: credentialRef, write_scopes: writeScopes }),
  z.strictObject({ type: z.literal('kandji'), api_url: httpsUrl, credential_ref: credentialRef, write_scopes: writeScopes }),
]);
export type MdmConfig = z.infer<typeof mdmConfigSchema>;

// ---------- ticketing and chat (item 26; approvals item 3; WS-E) ----------
/** Every alert and decision message has the three lines of the global UI rules. No secret values, no full secret-bearing commands. */
export const alertMessageSchema = z.strictObject({
  alert_id: z.string().min(1).max(128), incident_id: z.string().max(128).nullable(), severity: z.enum(SEVERITIES), title: z.string().max(200),
  what: z.string().max(500), why: z.string().max(1000), next: z.string().max(500), console_url: httpsUrl, tags: z.array(z.string().max(64)).max(20),
});
export type AlertMessage = z.infer<typeof alertMessageSchema>;
export const approvalCardSchema = z.strictObject({
  approval_id: z.string().min(1).max(128), severity: z.enum(SEVERITIES), agent: z.string().max(100), user: z.string().max(200).nullable(), device: z.string().max(255),
  action: z.string().max(500), what: z.string().max(500), why: z.string().max(1000), expires_at: z.number().int().nonnegative(),
  /** single-use signed tokens bound to the approver identity, one per button (item 3 security) */
  action_tokens: z.strictObject({ approve: z.string().min(32).max(1024), deny: z.string().min(32).max(1024), ask_info: z.string().min(32).max(1024).optional(), kill_session: z.string().min(32).max(1024).optional() }),
});
export type ApprovalCard = z.infer<typeof approvalCardSchema>;
export const CALLBACK_ACTIONS = ['approve', 'deny', 'ask_info', 'kill_session', 'acknowledge', 'ticket_updated', 'ticket_closed'] as const;
/** What a verified inbound callback resolves to. The server re-checks the actor's role before acting. */
export const callbackResultSchema = z.strictObject({
  action: z.enum(CALLBACK_ACTIONS), target_id: z.string().min(1).max(128), external_actor_id: z.string().min(1).max(200),
  token_id: z.string().max(200).nullable(), reason: z.string().max(2000).nullable(), external_ref: z.string().max(500).nullable(),
});
export type CallbackResult = z.infer<typeof callbackResultSchema>;
export interface InboundRequest { headers: Record<string, string | undefined>; rawBody: Buffer; receivedAt: number }

export interface NotificationChannel {
  readonly type: ChannelType;
  test(): Promise<TestResult>;
  /** creates a message or ticket; idempotent by alert_id / incident_id (no duplicate tickets) */
  deliver(msg: AlertMessage): Promise<{ external_ref: string }>;
  update?(externalRef: string, msg: AlertMessage): Promise<void>;
  resolve?(externalRef: string): Promise<void>;
  /**
   * Verifies a provider callback (Slack v0 HMAC-SHA256 with a 5-minute replay window, Teams Bot Framework JWT,
   * ticketing webhook HMAC). Returns null when verification fails; never acts on an unverified request.
   */
  verifyCallback?(req: InboundRequest): Promise<CallbackResult | null>;
}
/** Chat channels that render approval cards with buttons (Slack, Teams, Google Chat). */
export interface InteractiveChannel extends NotificationChannel {
  sendApproval(card: ApprovalCard): Promise<{ external_ref: string }>;
  verifyCallback(req: InboundRequest): Promise<CallbackResult | null>;
}
export const CHANNEL_TYPES = ['jira', 'servicenow', 'pagerduty', 'opsgenie', 'slack', 'teams', 'google_chat', 'email'] as const;
export type ChannelType = (typeof CHANNEL_TYPES)[number];
export const CALLBACK_REPLAY_WINDOW_S = 300;
const rate = z.number().int().min(1).max(600).default(30);
export const channelConfigSchema = z.discriminatedUnion('type', [
  z.strictObject({ type: z.literal('jira'), base_url: httpsUrl, project_key: z.string().max(20), issue_type: z.string().max(50), credential_ref: credentialRef, webhook_secret_ref: credentialRef, rate_per_min: rate }),
  z.strictObject({ type: z.literal('servicenow'), instance_url: httpsUrl, table: z.string().max(80), assignment_group: z.string().max(200).nullable(), credential_ref: credentialRef, webhook_secret_ref: credentialRef, rate_per_min: rate }),
  z.strictObject({ type: z.literal('pagerduty'), routing_key_ref: credentialRef, min_severity: z.enum(SEVERITIES).default('CRITICAL'), rate_per_min: rate }),
  z.strictObject({ type: z.literal('opsgenie'), region: z.enum(['us', 'eu']), credential_ref: credentialRef, min_severity: z.enum(SEVERITIES).default('CRITICAL'), rate_per_min: rate }),
  z.strictObject({ type: z.literal('slack'), team_id: z.string().max(32), channel_id: z.string().max(32), bot_token_ref: credentialRef, signing_secret_ref: credentialRef, interactive: z.boolean().default(true), rate_per_min: rate }),
  z.strictObject({ type: z.literal('teams'), tenant_id: z.string().max(64), app_id: z.string().max(64), credential_ref: credentialRef, conversation_ref: z.string().max(500), interactive: z.boolean().default(true), rate_per_min: rate }),
  z.strictObject({ type: z.literal('google_chat'), space: z.string().max(200), credential_ref: credentialRef, interactive: z.boolean().default(true), rate_per_min: rate }),
  z.strictObject({ type: z.literal('email'), smtp_host: z.string().min(1).max(253), smtp_port: z.number().int().min(1).max(65535), starttls: z.literal(true), from: z.email(), to: z.array(z.email()).min(1).max(50), credential_ref: credentialRef.nullable(), rate_per_min: rate }),
]);
export type ChannelConfig = z.infer<typeof channelConfigSchema>;

// ---------- mail (items 47, 67; WS-E) ----------
/** Metadata only. Bodies and attachments are processed in memory by scan() and never stored (items 47, 67). */
export const mailMessageMetaSchema = z.strictObject({
  message_id_sha256: z.string().regex(/^[0-9a-f]{64}$/), mailbox: z.email(), sender_domain: z.string().max(255), recipient_domains: z.array(z.string().max(255)).max(500),
  subject_sha256: z.string().regex(/^[0-9a-f]{64}$/), received_at: z.number().int().nonnegative(), direction: z.enum(['inbound', 'outbound', 'internal']),
  auth: z.strictObject({ spf: z.enum(['pass', 'fail', 'softfail', 'none', 'unknown']), dkim: z.enum(['pass', 'fail', 'none', 'unknown']), dmarc: z.enum(['pass', 'fail', 'none', 'unknown']) }),
  attachments: z.array(z.strictObject({ name_sha256: z.string().regex(/^[0-9a-f]{64}$/), extension: z.string().max(16), size: z.number().int().nonnegative(), sha256: z.string().regex(/^[0-9a-f]{64}$/) })).max(100),
  label: z.enum(DATA_CLASSES).nullable(),
});
export type MailMessageMeta = z.infer<typeof mailMessageMetaSchema>;
export const MAIL_VERDICTS = ['clean', 'spam', 'phishing', 'malware', 'prompt_injection', 'suspicious'] as const;
export const mailVerdictSchema = z.strictObject({
  message_id_sha256: z.string().regex(/^[0-9a-f]{64}$/), sender_domain: z.string().max(255), verdict: z.enum(MAIL_VERDICTS),
  signals: z.array(z.string().max(64)).max(50), action: z.enum(['none', 'tag', 'quarantine', 'remove', 'banner']),
});
export type MailVerdict = z.infer<typeof mailVerdictSchema>;
export interface MailConnector {
  readonly type: MailType;
  test(): Promise<TestResult>;
  /** new or sent mail since `since`, metadata only */
  listMessages(since: number, cursor?: string | null): Promise<Page<MailMessageMeta>>;
  /** fetches the message into memory, runs `fn`, and drops the bytes; the content never reaches storage */
  scan<T>(messageIdSha256: string, fn: (body: Buffer, attachments: { name: string; data: Buffer }[]) => Promise<T>): Promise<T>;
  /** write scope, opt-in (mail.remediation default tag_only) */
  remediate?(messageIdSha256: string, action: 'tag' | 'quarantine' | 'remove'): Promise<void>;
}
export const MAIL_TYPES = ['m365', 'google_workspace'] as const;
export type MailType = (typeof MAIL_TYPES)[number];
export const mailConfigSchema = z.discriminatedUnion('type', [
  z.strictObject({ type: z.literal('m365'), tenant_id: z.string().max(64), client_id: z.string().max(64), credential_ref: credentialRef, remediation: z.enum(['tag_only', 'quarantine', 'remove']).default('tag_only') }),
  z.strictObject({ type: z.literal('google_workspace'), customer_id: z.string().max(64), admin_email: z.email(), credential_ref: credentialRef, remediation: z.enum(['tag_only', 'quarantine', 'remove']).default('tag_only') }),
]);
export type MailConfig = z.infer<typeof mailConfigSchema>;
