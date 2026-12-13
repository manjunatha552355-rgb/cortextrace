// Contract 5: fleet server API (items 17 to 22, 76 to 81, fleet kill of item 4, bundles of item 18).
// One route table drives the OpenAPI 3.1 document (fleet-openapi.ts, docs/fleet-openapi.json) and gives the server
// (WS-C) and the endpoint the zod schema of every request and response body. The endpoint <-> server streaming channel
// is gRPC (proto/cortextrace/fleet/v1); every gRPC call has an HTTPS JSON fallback below with the same semantics.
//
// Conventions (spec "API and IPC conventions"):
// - HTTPS only, TLS 1.3 only, no plaintext listener. Paths under /v2.
// - Endpoints authenticate with mTLS device certificates; humans with OIDC access tokens; integrations with scoped
//   API keys (`ctk_` prefix, stored argon2id-hashed, shown once).
// - Tenant comes from the authenticated principal (device certificate, token, key), never from a path, query or body.
//   An id that belongs to another tenant answers 404, exactly like a missing one.
// - Identity fields (tenant_id, device_id) in device uploads are overwritten from the certificate.
// - Errors: {"error": {"code", "message", "request_id"}}; every response carries X-Request-Id.
// - Lists: ?cursor=&limit= (1..500, default 100) -> {items, next_cursor}.
// - Writes take Idempotency-Key (UUID or 16..128 [A-Za-z0-9_-]); a replay with the same key and body returns the
//   first response; the same key with a different body is 409 idempotency_conflict. Keys are kept 24 hours.
// - Real-time: WebSocket /v2/stream with topic subscriptions (STREAM_TOPICS).
import { z } from 'zod';
import { eventSchema, SEVERITIES, AUDIT_CATEGORIES, DEVICE_ACTIONS } from '../core/schema.ts';
import { ACTION_KINDS } from '../gate/action.ts';
import { GATE_DECISIONS } from '../gate/policy.ts';
import { BUNDLE_SCOPE_TYPES, PRIVILEGED_CAPABILITIES, SIGNED_PAYLOAD_TYPES, signedEnvelopeSchema } from './policy.ts';
import { MAX_PAGE } from './storage.ts';
import * as S from './fleet-sensor.ts';

// ---------- primitives ----------
const id = z.string().min(1).max(128).regex(/^[A-Za-z0-9._:-]+$/);
const sha256 = z.string().regex(/^[0-9a-f]{64}$/);
const ms = z.number().int().nonnegative();
const reason = z.string().trim().min(1).max(2000);
const tags = z.array(z.string().min(1).max(64).regex(/^[a-z0-9._:-]+$/)).max(50);
const pem = (label: string) => z.string().max(16_384).regex(new RegExp(`^-----BEGIN ${label}-----[\\s\\S]+-----END ${label}-----\\s*$`));
const b64 = z.string().regex(/^[A-Za-z0-9+/]+={0,2}$/);

export const ROLES = ['owner', 'admin', 'policy_admin', 'responder', 'analyst', 'approver', 'auditor', 'executive', 'developer'] as const;
export type Role = (typeof ROLES)[number];

export const ERROR_CODES = [
  'bad_request', 'validation_failed', 'unauthenticated', 'forbidden', 'not_found', 'conflict', 'idempotency_conflict', 'payload_too_large',
  'unsupported_encoding', 'rate_limited', 'quota_exceeded', 'step_up_required', 'second_approver_required', 'typed_confirmation_mismatch',
  'enrolment_token_invalid', 'certificate_revoked', 'signature_invalid', 'sequence_rollback', 'chain_gap', 'query_too_large', 'internal', 'unavailable',
] as const;
export const errorSchema = z.strictObject({ error: z.strictObject({ code: z.enum(ERROR_CODES), message: z.string().max(2000), request_id: z.string().min(1).max(128) }) });
export type FleetError = z.infer<typeof errorSchema>;

export const pageQuery = z.strictObject({ cursor: z.string().max(512).optional(), limit: z.coerce.number().int().min(1).max(MAX_PAGE).optional() });
export const page = <T extends z.ZodType>(item: T) => z.strictObject({ items: z.array(item).max(MAX_PAGE), next_cursor: z.string().max(512).nullable() });
export const IDEMPOTENCY_KEY = /^[A-Za-z0-9_-]{16,128}$/;

/** Which devices (and sessions) a command or rollout targets. At least one field. */
export const selectorSchema = z.strictObject({
  device_ids: z.array(id).max(10_000).optional(), device_tags: tags.optional(), groups: z.array(id).max(100).optional(),
  agent_types: z.array(z.string().min(1).max(64)).max(100).optional(), session_ids: z.array(z.string().min(1).max(200)).max(1000).optional(),
}).refine((s) => Object.values(s).some((v) => Array.isArray(v) && v.length > 0), 'selector needs at least one target');

// ---------- enrolment and devices (item 17) ----------
export const OS = ['windows', 'macos', 'linux'] as const;
export const DEVICE_MODES = ['managed', 'work_profile', 'headless'] as const;
export const enrolmentTokenCreate = z.strictObject({
  tags, mode: z.enum(DEVICE_MODES), max_uses: z.number().int().min(1).max(100_000), expires_at: ms, note: z.string().max(500).optional(),
});
export const enrolmentToken = z.strictObject({
  token_id: id, tags, mode: z.enum(DEVICE_MODES), max_uses: z.number().int(), used: z.number().int(), expires_at: ms, created_by: z.string(), created_at: ms,
  /** only in the create response, never again (stored hashed) */
  token: z.string().min(32).max(256).optional(),
  install_commands: z.partialRecord(z.enum(OS), z.string().max(4000)).optional(),
});
export const enrolRequest = z.strictObject({
  token: z.string().min(32).max(256),
  /** PKCS#10, key generated in the OS keystore (TPM / Secure Enclave where available), never exported */
  csr_pem: pem('CERTIFICATE REQUEST'),
  device: z.strictObject({
    hostname: z.string().min(1).max(255), os: z.enum(OS), os_version: z.string().max(64), arch: z.string().max(32),
    hardware_serial_sha256: sha256.nullable(), engine_version: z.string().max(32), sensor_version: z.string().max(32).nullable(),
  }),
});
export const serverKey = z.strictObject({ key_id: id, alg: z.literal('Ed25519'), public_key: b64, purposes: z.array(z.enum(SIGNED_PAYLOAD_TYPES)).min(1), not_after: ms.nullable() });
export const certificateResponse = z.strictObject({
  certificate_pem: pem('CERTIFICATE'), chain_pem: z.string().max(65_536), serial: z.string().max(64), not_after: ms,
  /** renew from here on (20 days into a 30-day certificate) */
  renew_after: ms,
});
export const enrolResponse = certificateResponse.extend({
  device_id: id, tenant_id: id,
  /** keys that sign bundles, commands and approval verdicts; pinned by the endpoint, rotated only through a bundle signed by a current key */
  server_keys: z.array(serverKey).min(1).max(16),
  grpc_endpoint: z.url({ protocol: /^https$/ }), https_endpoint: z.url({ protocol: /^https$/ }),
});
export const renewRequest = z.strictObject({ csr_pem: pem('CERTIFICATE REQUEST') });
export const deviceSchema = z.strictObject({
  device_id: id, hostname: z.string(), os: z.enum(OS), os_version: z.string(), mode: z.enum(DEVICE_MODES), owner_user_id: id.nullable(), tags,
  status: z.enum(['active', 'stale', 'revoked', 'retired']), isolation_state: z.enum(['none', 'isolating', 'isolated', 'releasing']),
  cert_fingerprint: sha256.nullable(), cert_not_after: ms.nullable(), last_seen: ms.nullable(), engine_version: z.string().nullable(),
  sensor_version: z.string().nullable(), sensor_capabilities: z.array(z.enum(PRIVILEGED_CAPABILITIES)), bundle_sha256: sha256.nullable(),
  health_score: z.number().min(0).max(100).nullable(), mdm_id: z.string().nullable(), mdm_compliant: z.boolean().nullable(),
  created_at: ms, updated_at: ms,
});
export const deviceListQuery = pageQuery.extend({
  health: z.enum(['healthy', 'needs_attention', 'at_risk']).optional(), os: z.enum(OS).optional(), group: id.optional(), tag: z.string().max(64).optional(),
  status: z.enum(['active', 'stale', 'revoked', 'retired']).optional(),
});

// ---------- policies (item 2, server side) and bundles (item 18) ----------
export const policyWrite = z.strictObject({ yaml: z.string().min(1).max(256 * 1024), comment: reason });
export const policySummary = z.strictObject({
  policy_id: z.string(), name: z.string(), version: z.number().int(), mode: z.enum(['enforce', 'dry_run', 'disabled']), decision: z.enum(GATE_DECISIONS),
  scope: z.record(z.string(), z.array(z.string())), updated_at: ms, updated_by: z.string(), hits_24h: z.number().int().nonnegative(),
});
export const policyVersion = z.strictObject({ policy_id: z.string(), version: z.number().int(), yaml: z.string(), sha256, signature: b64.nullable(), change_comment: z.string(), author: z.string(), created_at: ms });
export const policySaveResult = z.strictObject({ saved: z.array(z.strictObject({ policy_id: z.string(), version: z.number().int() })), warnings: z.array(z.string()) });
export const policyTest = z.union([z.strictObject({ event_id: id }), z.strictObject({ event: eventSchema })]);
export const policyTestResult = z.strictObject({ decision: z.enum(GATE_DECISIONS), matched: z.array(z.string()), winner: z.string().nullable(), explanation: z.string() });

export const bundleBuild = z.strictObject({
  scope: z.strictObject({ type: z.enum(BUNDLE_SCOPE_TYPES), id }), priority: z.number().int().min(0).max(100_000), comment: reason,
});
export const BUNDLE_STATUSES = ['built', 'rolling_out', 'active', 'rolled_back', 'superseded'] as const;
export const bundleSummary = z.strictObject({
  bundle_id: id, sha256, sequence: z.number().int().positive(), scope: z.strictObject({ type: z.enum(BUNDLE_SCOPE_TYPES), id }),
  status: z.enum(BUNDLE_STATUSES), created_by: z.string(), created_at: ms,
});
export const rolloutRequest = z.strictObject({
  /** for example [{percent: 5, selector: {groups: ["canary"]}}, {percent: 100}] */
  stages: z.array(z.strictObject({ percent: z.number().int().min(1).max(100), selector: selectorSchema.optional(), min_soak_s: z.number().int().min(0).max(604_800).default(600) })).min(1).max(10),
  auto_rollback_multiplier: z.number().min(1).max(100).default(3),
});
export const bundleStatus = bundleSummary.extend({
  stages: z.array(z.strictObject({ percent: z.number().int(), state: z.enum(['pending', 'active', 'done', 'rolled_back']), applied: z.number().int(), pending: z.number().int(), errors: z.number().int() })),
  block_rate: z.number().nonnegative().nullable(), baseline_block_rate: z.number().nonnegative().nullable(),
});
/** `version` (WSC-18, additive): SHA-256 over the sorted envelope hashes; send it back as `have` with `wait` to long-poll. */
export const deviceBundles = z.strictObject({ bundles: z.array(signedEnvelopeSchema).max(64), version: sha256.optional() });
/** WSC-18 (additive): hold the request up to `wait` seconds while the bundle set still equals `have`; answers at once when it differs. */
export const bundlePollQuery = z.strictObject({ wait: z.coerce.number().int().min(0).max(30).default(0), have: sha256.optional() });
export const BUNDLE_APPLY_ERRORS = ['signature_invalid', 'sequence_rollback', 'schema_too_new', 'policy_invalid', 'sha256_mismatch', 'expired'] as const;
export const bundleState = z.strictObject({
  states: z.array(z.strictObject({ bundle_sha256: sha256, sequence: z.number().int().positive(), applied_at: ms.nullable(), error: z.enum(BUNDLE_APPLY_ERRORS).nullable() })).min(1).max(64),
});

// ---------- commands: fleet kill and device actions (items 4, 62, 69, 70) ----------
export const COMMAND_TYPES = DEVICE_ACTIONS;
export type CommandType = (typeof COMMAND_TYPES)[number];
/** Types that need a second approver (two-person rule), on top of `kill.fleet_requires_second_approver` above 10 devices. */
export const TWO_PERSON_COMMANDS: readonly CommandType[] = ['wipe_selective', 'wipe_full_mdm'];
/** Types that need step-up authentication and a typed confirmation of the target name. */
export const CRITICAL_COMMANDS: readonly CommandType[] = ['wipe_selective', 'wipe_full_mdm', 'isolate'];
export const commandParams = z.strictObject({
  lock_message: z.string().max(200).optional(), pid: z.number().int().positive().optional(), allow_hosts: z.array(z.string().max(253)).max(50).optional(),
  /** restore_files (WSH-24): a quarantined file (with the path and hash the server holds), or the files cached between from and to */
  quarantine_id: z.string().max(128).optional(), path: z.string().max(4096).optional(), sha256: sha256.optional(), from: ms.optional(), to: ms.optional(),
});
export const commandCreate = z.strictObject({
  type: z.enum(COMMAND_TYPES), selector: selectorSchema, reason, params: commandParams.default({}),
  /** user id of the required second approver; null lets any eligible approver confirm */
  second_approver: id.nullable().default(null),
  /** the device name (single device) or the number of targeted devices (fleet-wide), typed by the issuer */
  typed_confirmation: z.string().max(255).optional(),
  /** kill: 24 hours (spec item 4); device actions: up to 30 days (item 69) */
  expires_in_s: z.number().int().min(60).max(30 * 86_400).optional(),
});
export const deviceActionCreate = z.strictObject({ type: z.enum(COMMAND_TYPES), reason, params: commandParams.default({}), second_approver: id.nullable().default(null), typed_confirmation: z.string().max(255).optional() });
export const COMMAND_STATUSES = ['pending_approval', 'queued', 'delivering', 'done', 'expired', 'cancelled'] as const;
export const commandSchema = z.strictObject({
  command_id: id, type: z.enum(COMMAND_TYPES), selector: z.record(z.string(), z.array(z.string())), reason: z.string(), params: commandParams,
  issued_by: z.string(), second_approver: z.string().nullable(), approved_by: z.string().nullable(), status: z.enum(COMMAND_STATUSES),
  created_at: ms, expires_at: ms, cancel_until: ms.nullable(),
  devices: z.strictObject({ total: z.number().int(), applied: z.number().int(), failed: z.number().int(), pending: z.number().int() }),
});
export const COMMAND_RESULT_STATUSES = ['received', 'applied', 'failed', 'rejected', 'expired'] as const;
export const commandResult = z.strictObject({ status: z.enum(COMMAND_RESULT_STATUSES), detail: z.string().max(2000), at: ms });
export const commandDeviceResult = commandResult.extend({ device_id: id });
/**
 * Payload of a signed `command` envelope. The endpoint applies it only if its own device_id is listed (or one of its
 * tags matches and device_ids is empty), it has not expired, the command_id was not seen before, and for a
 * TWO_PERSON_COMMANDS type approved_by is set and differs from issued_by.
 */
export const fleetCommandSchema = z.strictObject({
  command_id: id, tenant_id: id, type: z.enum(COMMAND_TYPES), device_ids: z.array(id).max(10_000), device_tags: tags,
  session_ids: z.array(z.string().max(200)).max(1000), agent_types: z.array(z.string().max(64)).max(100), params: commandParams,
  issued_by: z.string().min(1).max(200), approved_by: z.string().max(200).nullable(), reason, issued_at: ms, expires_at: ms, nonce: z.string().min(16).max(64),
});
export type FleetCommand = z.infer<typeof fleetCommandSchema>;
export const deviceCommands = z.strictObject({ commands: z.array(signedEnvelopeSchema).max(100) });

// ---------- ingest (items 17, 22, 35) ----------
/** Wire limits: 1 MB compressed (gzip or zstd), 8 MB decompressed, 5000 events per batch. */
export const INGEST_LIMITS = { max_wire_bytes: 1024 * 1024, max_decoded_bytes: 8 * 1024 * 1024, max_events: 5000, encodings: ['gzip', 'zstd'] } as const;
export const ingestBatch = z.strictObject({
  /** equals the Idempotency-Key header */
  batch_id: z.string().regex(IDEMPOTENCY_KEY),
  /** strictly increasing per device; a gap is flagged (item 81 "device lost before shipping") */
  device_seq: z.number().int().nonnegative(),
  events: z.array(eventSchema).min(1).max(INGEST_LIMITS.max_events),
});
export const ingestResult = z.strictObject({
  accepted: z.number().int().nonnegative(), duplicates: z.number().int().nonnegative(),
  rejected: z.array(z.strictObject({ index: z.number().int().nonnegative(), code: z.enum(['validation_failed', 'too_old', 'too_new', 'quota_exceeded']) })).max(INGEST_LIMITS.max_events),
  acknowledged_seq: z.number().int().nonnegative(),
});
export const ciTokenExchange = z.strictObject({ provider: z.enum(['github', 'gitlab', 'kubernetes']), id_token: z.string().min(20).max(16_384), audience: z.string().max(255) });
export const ciTokenResponse = z.strictObject({ access_token: z.string(), token_type: z.literal('Bearer'), expires_in: z.number().int().positive().max(3600), workload_id: id });

// ---------- consent, escalation (items 76 to 79) ----------
export const CONSENT_STATUSES = ['given', 'withdrawn', 'expired', 'superseded'] as const;
export const consentRecord = z.strictObject({
  consent_id: id, user_id: id, notice_version: z.string().min(1).max(64), notice_sha256: sha256, language: z.string().max(16),
  /** one entry per itemised choice; none pre-ticked */
  choices: z.record(z.string().max(64), z.boolean()), status: z.enum(CONSENT_STATUSES), method: z.enum(['click', 'mdm', 'admin_on_behalf']),
  given_at: ms.nullable(), withdrawn_at: ms.nullable(), app_version: z.string().max(32),
  /** Ed25519 by the device key over canonical(record without device_signature) */
  device_signature: b64,
  /** only when the user chose to share it (item 79 fair process) */
  shared_comment: z.string().max(2000).nullable(),
});
export const consentView = consentRecord.extend({ device_id: id, audit_seq: z.number().int().positive(), received_at: ms });
export const consentListQuery = pageQuery.extend({ user: id.optional(), device: id.optional(), status: z.enum(CONSENT_STATUSES).optional(), notice_version: z.string().max(64).optional() });
export const ESCALATION_TRIGGERS = ['baseline_consent_withdrawn', 'personal_consent_withdrawn', 'optional_consent_withdrawn', 'protection_disabled', 'tamper', 'device_silent'] as const;
export const escalationSchema = z.strictObject({
  escalation_id: id, trigger: z.enum(ESCALATION_TRIGGERS), user_id: id.nullable(), device_id: id.nullable(), notified: z.array(z.string()),
  status: z.enum(['open', 'acknowledged', 'resolved']), acknowledged_by: z.string().nullable(),
  resolution: z.enum(['re_consented', 'exception_granted', 'device_retired', 'other']).nullable(), created_at: ms, resolved_at: ms.nullable(), sla_due_at: ms,
});
export const escalationAck = z.strictObject({ note: z.string().max(2000).optional() });
export const escalationResolve = z.strictObject({ resolution: z.enum(['re_consented', 'exception_granted', 'device_retired', 'other']), note: reason, exception_expires_at: ms.optional() });

// ---------- audit chain shipping (items 28, 80, 81) ----------
export const auditEntryWire = z.strictObject({
  seq: z.number().int().positive(), ts: ms, tenant_id: z.string().nullable(),
  actor: z.strictObject({ type: z.enum(['user', 'device', 'system']), id: z.string(), role: z.string().nullable(), via: z.string() }),
  action: z.string(), category: z.enum(AUDIT_CATEGORIES), target: z.string(), subject: z.string().nullable(), before: z.unknown(), after: z.unknown(),
  reason: z.string().nullable(), request_id: z.string(), links: z.record(z.string(), z.union([z.string(), z.number()])), prev_hash: sha256, hash: sha256,
});
export const auditSegment = z.strictObject({
  /** hash of the entry before entries[0] (genesis = 64 zeros): the server rejects a segment that does not continue its copy */
  prev_hash: sha256, entries: z.array(auditEntryWire).min(1).max(5000),
  /** device-key Ed25519 signature over `${last.seq}:${last.hash}` */
  head_signature: b64,
});
export const auditAck = z.strictObject({ acknowledged_seq: z.number().int().nonnegative(), head_hash: sha256 });
export const auditListQuery = pageQuery.extend({ actor: z.string().max(200).optional(), action: z.string().max(100).optional(), category: z.enum(AUDIT_CATEGORIES).optional(), subject: z.string().max(200).optional(), device: id.optional() });
export const auditVerifyRequest = z.strictObject({ device_id: id.nullable().default(null) });
export const auditVerifyResult = z.strictObject({ ok: z.boolean(), checked: z.number().int(), head_seq: z.number().int(), head_hash: sha256, first_bad_seq: z.number().int().nullable(), problems: z.array(z.strictObject({ code: z.string(), seq: z.number().int().nullable(), message: z.string() })) });
export const auditExportQuery = z.strictObject({ from: z.coerce.number().int().nonnegative(), to: z.coerce.number().int().nonnegative() });

// ---------- approvals inbox (items 3, 56) ----------
export const APPROVAL_STATUSES = ['pending', 'approved', 'denied', 'expired', 'abandoned'] as const;
export const approvalForward = z.strictObject({
  /** the endpoint's approval id; the server keeps it, so the verdict maps straight back */
  approval_id: id, decision_id: id, severity: z.enum(SEVERITIES), risk_score: z.number().min(0).max(100),
  action: z.strictObject({ kind: z.enum(ACTION_KINDS), target: z.string().max(1024), tool_name: z.string().max(200).nullable() }),
  agent_type: z.string().max(64), session_id: z.string().max(200).nullable(), user_id: id.nullable(),
  rule_ids: z.array(z.string()).max(200), policy_ids: z.array(z.string()).max(200), approvers: z.array(z.string().max(200)).max(50),
  explanation: z.strictObject({ what: z.string().max(500), why: z.string().max(1000), next: z.string().max(500) }), expires_at: ms,
});
export const approvalSchema = approvalForward.extend({
  device_id: id, status: z.enum(APPROVAL_STATUSES), approver: z.string().nullable(), channel: z.enum(['desktop', 'console', 'slack', 'teams', 'mobile']).nullable(),
  reason: z.string().nullable(), asked_info: z.array(z.strictObject({ question: z.string(), asked_by: z.string(), at: ms, answer: z.string().nullable() })),
  escalation_level: z.number().int().nonnegative(), created_at: ms, decided_at: ms.nullable(),
  /** everyone who may decide right now: the tiers up to escalation_level plus delegates (owners and admins always may) */
  approvers_now: z.array(z.string().max(200)), delegated_to: z.array(z.string().max(200)),
  tier_count: z.number().int().positive(), next_escalation_at: ms.nullable(),
});
export const approvalListQuery = pageQuery.extend({ status: z.enum(APPROVAL_STATUSES).optional(), device: id.optional(), severity: z.enum(SEVERITIES).optional() });
/** reason is required for deny and for approving HIGH or CRITICAL (server checks the approval's severity) */
export const approvalApprove = z.strictObject({ reason: z.string().trim().max(2000).optional(), scope: z.enum(['once', 'session']).default('once') });
export const approvalDeny = z.strictObject({ reason });
/** to: "user:<id>" or "group:<name>" (or "role:<role>") */
export const approvalDelegate = z.strictObject({ to: z.string().trim().regex(/^(user|group|role):[A-Za-z0-9._@:-]{1,150}$/), reason });
export const approvalMetricsQuery = z.strictObject({ from: z.coerce.number().int().nonnegative().optional(), to: z.coerce.number().int().nonnegative().optional() });
export const approvalMetrics = z.strictObject({
  total: z.number().int(), pending: z.number().int(), decided_by_people: z.number().int(), median_time_to_decide_ms: z.number().nullable(), p90_time_to_decide_ms: z.number().nullable(),
  decisions_per_approver: z.record(z.string(), z.number().int()), auto_timeouts: z.number().int(), abandoned: z.number().int(), escalated: z.number().int(),
});
export const approvalAskInfo = z.strictObject({ question: z.string().trim().min(1).max(1000) });
/**
 * What became of a forwarded approval on the device (decided there, in chat, expired or abandoned), and the requester's answers to
 * questions (matched by the question's `at`).
 */
export const approvalState = z.strictObject({
  status: z.enum(APPROVAL_STATUSES), approver: z.string().max(200).nullable(), channel: z.enum(['desktop', 'console', 'slack', 'teams', 'mobile']).nullable(), reason: z.string().max(2000).nullable(),
  answers: z.array(z.strictObject({ at: ms, answer: z.string().max(2000) })).max(50),
});
/**
 * Provider callbacks (chat buttons, ticket webhooks, canary service) waiting for this device, as received. The server cannot verify them: the
 * provider's secret is on the device, which checks the signature. `url` is the address to register at the provider; `key` in it ties it to this device.
 */
export const callbacksQuery = z.strictObject({ after: z.coerce.number().int().nonnegative().default(0) });
export const deviceCallbacks = z.strictObject({
  url: z.string(), items: z.array(z.strictObject({ seq: z.number().int(), type: z.string(), channel_id: z.string().nullable(), headers: z.record(z.string(), z.string()), body_b64: z.string(), received_at: ms })),
  questions: z.array(z.strictObject({ approval_id: id, question: z.string(), asked_by: z.string(), at: ms })),
});
export const callbackQuery = z.looseObject({ tenant: id, device: id, key: z.string().min(32).max(128), channel: z.string().min(1).max(64).optional() });
export const CALLBACK_TYPES = ['slack', 'teams', 'jira', 'servicenow', 'canary'] as const;
/** Payload of a signed `approval_verdict` envelope sent back to the device that forwarded the approval. */
export const approvalVerdictSchema = z.strictObject({
  approval_id: id, device_id: id, tenant_id: id, verdict: z.enum(['allow_once', 'allow_session', 'deny']), approver: z.string().min(1).max(200),
  reason: z.string().max(2000).nullable(), decided_at: ms, expires_at: ms, nonce: z.string().min(16).max(64),
});

// ---------- incidents (item 57) ----------
export const INCIDENT_STATUSES = ['new', 'investigating', 'contained', 'resolved', 'false_positive'] as const;
export const incidentListQuery = pageQuery.extend({ status: z.enum(INCIDENT_STATUSES).optional(), severity: z.enum(SEVERITIES).optional(), owner: id.optional(), device: id.optional() });
export const fleetIncident = z.strictObject({
  incident_id: id, title: z.string(), severity: z.enum(SEVERITIES), status: z.enum(INCIDENT_STATUSES), owner: z.string().nullable(), ticket_url: z.string().nullable(), first_ts: ms, last_ts: ms,
  alert_count: z.number().int().nonnegative(), acked_at: ms.nullable(), resolution: z.string().nullable(), merged_into: id.nullable(),
  /** time to acknowledge for the severity (server config `incidents.sla_minutes`) */
  sla: z.strictObject({ state: z.enum(['none', 'running', 'met', 'breached']), remaining_ms: z.number() }),
});
export const incidentDetail = fleetIncident.extend({
  summary: z.strictObject({ what: z.string(), why: z.string(), next: z.string() }),
  /** the alerts and the other events of their sessions, oldest first; `pinned` names the alerts */
  timeline: z.array(eventSchema), pinned: z.array(z.string()), truncated: z.boolean(),
  entities: z.strictObject({ users: z.array(z.string()), devices: z.array(z.string()), sessions: z.array(z.string()), destinations: z.array(z.string()), repos: z.array(z.string()), secrets: z.array(z.string()) }),
  log: z.array(z.strictObject({ entry_id: z.string(), kind: z.enum(['note', 'action', 'status']), at: ms, by: z.string(), text: z.string(), data: z.record(z.string(), z.unknown()) })),
});
/** `note` is required when the status changes */
export const incidentUpdate = z.strictObject({ status: z.enum(INCIDENT_STATUSES).optional(), owner: id.nullable().optional(), ticket_url: z.url({ protocol: /^https$/ }).max(1000).nullable().optional(), note: z.string().trim().max(2000).optional() });
export const incidentNote = z.strictObject({ text: z.string().trim().min(1).max(4000) });
/** Follows the fleet command rules (signed, typed confirmation, second approver); for `kill`, `session_id` null means every session of the device in the incident */
export const incidentActionBody = z.strictObject({ type: z.enum(['kill', 'isolate', 'release']), device_id: id, session_id: z.string().max(200).nullable().default(null), reason, second_approver: id.nullable().default(null), typed_confirmation: z.string().max(255).optional() });
export const incidentMerge = z.strictObject({ incident_ids: z.array(id).min(1).max(50), reason });
export const incidentSplit = z.strictObject({ event_ids: z.array(z.string().max(200)).min(1).max(500), reason });
export const incidentReport = z.strictObject({ filename: z.string(), markdown: z.string() });

// ---------- backups and legal holds (item 81) ----------
export const backupRun = z.strictObject({ backup_id: id, type: z.enum(['postgres', 'clickhouse', 'audit_anchors', 'evidence', 'endpoint_logs']), started_at: ms, finished_at: ms.nullable(), size: z.number().int().nonnegative(), location: z.string(), status: z.enum(['running', 'ok', 'failed']), verified: z.boolean() });
export const backupVerify = z.strictObject({ backup_id: id.optional() });
/** WSC-36: the restore drill runs in process against an isolated database and answers with its result. */
export const backupVerifyResult = z.strictObject({ backup_id: id, ok: z.boolean(), checked_entries: z.number().int().nonnegative(), head_seq: z.number().int().nonnegative(), head_hash: z.string(), restored: z.record(z.string(), z.number().int().nonnegative()), detail: z.string() });
export const jobAccepted = z.strictObject({ job_id: id, status: z.literal('queued') });
export const legalHoldCreate = z.strictObject({ scope: z.strictObject({ users: z.array(id).max(1000).optional(), devices: z.array(id).max(1000).optional(), incidents: z.array(id).max(1000).optional() }), reason });
export const legalHold = legalHoldCreate.extend({ hold_id: id, created_by: z.string(), created_at: ms, released_at: ms.nullable() });
export const legalHoldRelease = z.strictObject({ reason });

// ---------- identity, tenants, API keys (items 19, 20, 58) ----------
export const meSchema = z.strictObject({
  user_id: id, email: z.email(), tenant_id: id, tenants: z.array(z.strictObject({ tenant_id: id, name: z.string() })),
  roles: z.array(z.enum(ROLES)), permissions: z.array(z.string()), default_view: z.enum(['analyst', 'developer', 'executive']),
});
export const switchTenant = z.strictObject({ tenant_id: id });
export const tokenResponse = z.strictObject({ access_token: z.string(), token_type: z.literal('Bearer'), expires_in: z.number().int().positive() });
export const tenantCreate = z.strictObject({ name: z.string().min(1).max(200), region: z.string().max(32), parent_tenant_id: id.nullable().default(null), quotas: z.record(z.string(), z.number().int().nonnegative()).default({}) });
export const tenantSchema = tenantCreate.extend({ tenant_id: id, plan: z.string(), kms_key_id: z.string().nullable(), created_at: ms });
export const API_KEY_SCOPES = ['ingest', 'read', 'export', 'approvals', 'commands', 'policies', 'admin'] as const;
export const apiKeyCreate = z.strictObject({ name: z.string().min(1).max(200), scopes: z.array(z.enum(API_KEY_SCOPES)).min(1), expires_at: ms.nullable() });
export const apiKeySchema = z.strictObject({
  key_id: id, name: z.string(), scopes: z.array(z.enum(API_KEY_SCOPES)), prefix: z.string().regex(/^ctk_[A-Za-z0-9]{4,12}$/), created_by: z.string(), created_at: ms,
  expires_at: ms.nullable(), last_used_at: ms.nullable(), revoked_at: ms.nullable(),
  /** only in the create response; stored as argon2id */
  secret: z.string().regex(/^ctk_[A-Za-z0-9_-]{32,128}$/).optional(),
});
/** WSC-29: a binding names a built-in role or a custom role as `custom:<role_id>` (custom roles are created by POST /v2/roles). */
export const bindableRole = z.union([z.enum(ROLES), z.string().regex(/^custom:[A-Za-z0-9._-]{1,120}$/)]);
export const roleBindingCreate = z.strictObject({ subject: z.string().min(1).max(200).regex(/^(user|group):.+$/), role: bindableRole, scope: z.strictObject({ type: z.enum(['tenant', 'device_group', 'business_unit']), id: id.nullable() }) });
export const roleBinding = roleBindingCreate.extend({ binding_id: id, created_by: z.string(), created_at: ms });

// ---------- additive changes after the freeze (decisions WSC-17 to WSC-20) ----------
/** WSC-17: item 31 uninstall tokens. The token is shown once, stored hashed, valid 30 minutes, for one device, once. */
export const uninstallTokenIssue = z.strictObject({ reason });
export const uninstallTokenSchema = z.strictObject({ token: z.string().regex(/^ctu_[A-Za-z0-9_-]{32,128}$/), expires_at: ms });
export const uninstallTokenConsume = z.strictObject({ token: z.string().min(32).max(256) });
export const uninstallTokenResult = z.strictObject({ valid: z.literal(true) });
/** WSC-19: custom and deny roles (item 19). A permission is a route `operationId` a signed-in person may call. */
export const customRoleCreate = z.strictObject({ name: z.string().min(1).max(64), effect: z.enum(['allow', 'deny']).default('allow'), permissions: z.array(z.string().min(1).max(64)).min(1).max(200) });
export const customRoleUpdate = z.strictObject({ name: z.string().min(1).max(64).optional(), effect: z.enum(['allow', 'deny']).optional(), permissions: z.array(z.string().min(1).max(64)).min(1).max(200).optional() });
export const customRoleSchema = z.strictObject({ role_id: id, name: z.string(), effect: z.enum(['allow', 'deny']), permissions: z.array(z.string()), created_by: z.string(), created_at: ms, updated_at: ms });
/** WSC-21: SAML 2.0 HTTP-POST binding; the IdP posts a form (not JSON) to the assertion consumer service. */
export const samlAcsForm = z.strictObject({ SAMLResponse: z.string().min(1).max(262_144), RelayState: z.string().max(512).optional() });

// ---------- query (item 21) ----------
export const eventFilters = z.strictObject({
  agent_types: z.array(z.string().max(64)).max(50).optional(), device_ids: z.array(id).max(500).optional(), user_ids: z.array(id).max(500).optional(),
  session_ids: z.array(z.string().max(200)).max(500).optional(), event_types: z.array(z.string().max(64)).max(64).optional(),
  min_severity: z.enum(SEVERITIES).optional(), decision: z.enum(['allow', 'deny', 'ask', 'none']).optional(), attack: z.array(z.string().max(32)).max(32).optional(),
  search: z.string().max(200).optional(),
});
export const queryRequest = z.strictObject({
  from: ms, to: ms, filters: eventFilters.default({}), group_by: z.array(z.enum(['agent_type', 'device_id', 'user_id', 'event_type', 'severity', 'hour', 'day'])).max(3).optional(),
  /** confirm a query the cost guard refused (query_too_large) */
  confirm_large: z.boolean().default(false), cursor: z.string().max(512).optional(), limit: z.number().int().min(1).max(MAX_PAGE).default(100),
});
export const queryResponse = z.strictObject({
  items: z.array(eventSchema).max(MAX_PAGE), buckets: z.array(z.strictObject({ key: z.record(z.string(), z.union([z.string(), z.number()])), count: z.number().int() })).optional(),
  next_cursor: z.string().nullable(), scanned_rows: z.number().int().nonnegative(),
});
export const eventListQuery = pageQuery.extend({ from: z.coerce.number().int().optional(), to: z.coerce.number().int().optional(), agent: z.string().max(64).optional(), device: id.optional(), user: id.optional(), min_severity: z.enum(SEVERITIES).optional(), type: z.string().max(64).optional() });

// ---------- inbound integration callbacks (item 26) ----------
export const INTEGRATION_TYPES = ['slack', 'teams', 'jira', 'servicenow', 'pagerduty', 'canary'] as const;

// ---------- WebSocket /v2/stream ----------
/** WSC-31: the device's governance signing key (Ed25519), pinned once over the authenticated channel; consent records are verified against it. */
export const governanceKeyRegister = z.strictObject({ public_key_pem: pem('PUBLIC KEY') });
export const governanceKeyResult = z.strictObject({ fingerprint: sha256 });
/** WSC-33: rotating the pinned key: the new key, signed (as `rotate-governance-key:<sha256 of the new key's DER SPKI>`) by the key being replaced. */
export const governanceKeyRotate = z.strictObject({ new_public_key_pem: pem('PUBLIC KEY'), signature_by_old_key: b64 });
/** WSC-32: an escalation as the device raised it (routing already applied); the server keeps it and owns acknowledgement and SLA from then on. */
export const escalationShip = escalationSchema.extend({ caused_by: z.enum(['user', 'admin', 'system', 'unknown']), flags: z.array(z.string().max(64)).max(16), group_count: z.number().int().positive() });
/** Setup steps that happen on devices (item 60), read from the audit chains they ship. The console works out the other steps from the lists it already loads. */
export const onboardingState = z.strictObject({ siem_or_chat: z.boolean(), compliance_report: z.boolean() });
/** WSC-28: aggregate-only read for the executive view (item 58) and the home screen (item 52). No device names, no event content. */
export const dashboardSummary = z.strictObject({
  generated_at: ms,
  devices: z.strictObject({ total: z.number().int().nonnegative(), active: z.number().int().nonnegative(), online: z.number().int().nonnegative(), silent: z.number().int().nonnegative(), isolated: z.number().int().nonnegative(),
    at_risk: z.number().int().nonnegative(), no_bundle: z.number().int().nonnegative() }),
  approvals: z.strictObject({ pending: z.number().int().nonnegative(), waiting_over_15m: z.number().int().nonnegative(), oldest_at: ms.nullable() }),
  /** event counts in the last 24 hours by severity */
  alerts_24h: z.partialRecord(z.enum(SEVERITIES), z.number().int().nonnegative()),
});
/** WSC-28: the live feed is served as Server-Sent Events (see the `stream` route); `topics` is a comma list of STREAM_TOPICS. */
export const streamQuery = z.strictObject({ topics: z.string().max(200).optional() });
export const STREAM_TOPICS = ['events', 'approvals', 'alerts', 'incidents', 'devices', 'commands', 'bundles', 'escalations', 'posture'] as const;
export const streamClientMessage = z.discriminatedUnion('type', [
  z.strictObject({ type: z.literal('subscribe'), id: z.string().max(64), topics: z.array(z.strictObject({ topic: z.enum(STREAM_TOPICS), filter: eventFilters.optional() })).min(1).max(STREAM_TOPICS.length) }),
  z.strictObject({ type: z.literal('unsubscribe'), id: z.string().max(64), topics: z.array(z.enum(STREAM_TOPICS)).min(1) }),
  z.strictObject({ type: z.literal('ping'), id: z.string().max(64) }),
]);
export const streamServerMessage = z.discriminatedUnion('type', [
  /** seq is per connection and gap-free; a client that sees a gap re-reads the list route */
  z.strictObject({ type: z.literal('message'), topic: z.enum(STREAM_TOPICS), seq: z.number().int().nonnegative(), data: z.record(z.string(), z.unknown()) }),
  z.strictObject({ type: z.literal('ack'), id: z.string() }),
  z.strictObject({ type: z.literal('pong'), id: z.string() }),
  z.strictObject({ type: z.literal('error'), id: z.string().nullable(), error: errorSchema.shape.error }),
  /** server is shedding load (backpressure); the client reconnects after retry_after_ms */
  z.strictObject({ type: z.literal('overloaded'), retry_after_ms: z.number().int().positive() }),
]);

// ---------- route table ----------
export type Auth = 'device' | 'user' | 'api_key' | 'none' | 'signed_callback';
export interface FleetRoute {
  method: 'get' | 'post' | 'put' | 'delete';
  path: string;
  op: string;
  tag: string;
  summary: string;
  items: number[];
  auth: Auth[];
  /** roles allowed for user and api_key principals; empty for device-only routes */
  roles: Role[];
  query?: z.ZodObject;
  body?: z.ZodType;
  /** null: 204 No Content; 'ndjson': a signed JSONL stream; 'redirect': 302 */
  response: z.ZodType | null | 'ndjson' | 'redirect';
  status?: 200 | 201 | 202;
  /** writes: required unless the caller is a third party that cannot send it (OIDC, provider callbacks) */
  idempotency?: 'required' | 'optional';
  step_up?: boolean;
  description?: string;
  /** body is application/x-www-form-urlencoded (SAML HTTP-POST binding) instead of JSON */
  form?: boolean;
}

const R = { admin: ['owner', 'admin'] as Role[], policy: ['owner', 'admin', 'policy_admin'] as Role[], respond: ['owner', 'admin', 'responder'] as Role[], triage: ['owner', 'admin', 'responder', 'analyst'] as Role[], read: ['owner', 'admin', 'policy_admin', 'responder', 'analyst', 'auditor'] as Role[], audit: ['owner', 'admin', 'auditor'] as Role[], approve: ['owner', 'admin', 'responder', 'approver'] as Role[] };
const human: Auth[] = ['user', 'api_key'];
const write = { idempotency: 'required' as const };

export const FLEET_ROUTES: FleetRoute[] = [
  // health
  { method: 'get', path: '/healthz', op: 'healthz', tag: 'meta', summary: 'Liveness', items: [17], auth: ['none'], roles: [], response: z.strictObject({ ok: z.literal(true) }) },
  { method: 'get', path: '/readyz', op: 'readyz', tag: 'meta', summary: 'Readiness (database, queue, object store reachable)', items: [17], auth: ['none'], roles: [], response: z.strictObject({ ok: z.boolean(), checks: z.record(z.string(), z.boolean()) }) },
  // enrolment and devices
  { method: 'post', path: '/v2/enrolment-tokens', op: 'createEnrolmentToken', tag: 'enrolment', summary: 'Create an enrolment token (shown once, stored hashed)', items: [17, 49], auth: human, roles: R.admin, body: enrolmentTokenCreate, response: enrolmentToken, status: 201, ...write },
  { method: 'get', path: '/v2/enrolment-tokens', op: 'listEnrolmentTokens', tag: 'enrolment', summary: 'List enrolment tokens', items: [17], auth: human, roles: R.admin, query: pageQuery, response: page(enrolmentToken) },
  { method: 'post', path: '/v2/enrol', op: 'enrol', tag: 'enrolment', summary: 'Enrol a device: enrolment token and CSR in, 30-day device certificate out', items: [17], auth: ['none'], roles: [], body: enrolRequest, response: enrolResponse, status: 201, ...write, description: 'Server-authenticated TLS only (the device has no certificate yet). The token is the credential: single or multi-use with a device cap and expiry, bound to a tenant and tags. Rate limited per source address.' },
  { method: 'post', path: '/v2/devices/self/renew', op: 'renewCertificate', tag: 'enrolment', summary: 'Renew the device certificate (from 20 days into its 30)', items: [17], auth: ['device'], roles: [], body: renewRequest, response: certificateResponse, ...write },
  { method: 'get', path: '/v2/devices', op: 'listDevices', tag: 'devices', summary: 'Devices', items: [17, 63], auth: human, roles: R.read, query: deviceListQuery, response: page(deviceSchema) },
  { method: 'post', path: '/v2/devices/{id}/uninstall-token', op: 'issueUninstallToken', tag: 'devices', summary: 'Issue a one-time uninstall token for one device (30 minutes; shown once)', items: [31], auth: ['user'], roles: R.admin, body: uninstallTokenIssue, response: uninstallTokenSchema, status: 201, step_up: true, ...write },
  { method: 'get', path: '/v2/devices/{id}', op: 'getDevice', tag: 'devices', summary: 'One device', items: [17, 63], auth: human, roles: R.read, response: deviceSchema },
  { method: 'post', path: '/v2/devices/{id}/revoke', op: 'revokeDevice', tag: 'devices', summary: 'Revoke a device certificate (refused within 60 s on every node)', items: [17], auth: human, roles: R.admin, body: z.strictObject({ reason }), response: deviceSchema, ...write },
  // policies
  { method: 'get', path: '/v2/policies', op: 'listPolicies', tag: 'policies', summary: 'Policies', items: [2], auth: human, roles: R.read, query: pageQuery, response: page(policySummary) },
  { method: 'post', path: '/v2/policies', op: 'createPolicies', tag: 'policies', summary: 'Create policies from YAML (lint, regex safety, shadowing, 7-day test run)', items: [2], auth: human, roles: R.policy, body: policyWrite, response: policySaveResult, status: 201, ...write },
  { method: 'put', path: '/v2/policies/{id}', op: 'updatePolicy', tag: 'policies', summary: 'New version of a policy (weakening needs a reason; disabling an enforce policy needs a second approver when separation of duties is on)', items: [2], auth: human, roles: R.policy, body: policyWrite.extend({ reason: reason.optional() }), response: policySaveResult, ...write },
  { method: 'get', path: '/v2/policies/{id}/versions', op: 'listPolicyVersions', tag: 'policies', summary: 'Version history', items: [2], auth: human, roles: R.read, query: pageQuery, response: page(policyVersion) },
  { method: 'post', path: '/v2/policies/{id}/test', op: 'testPolicy', tag: 'policies', summary: 'Decide an event or past event id against this policy', items: [2], auth: human, roles: R.policy, body: policyTest, response: policyTestResult, idempotency: 'optional' },
  { method: 'post', path: '/v2/policies/{id}/promote', op: 'promotePolicy', tag: 'policies', summary: 'Promote dry_run to enforce', items: [2], auth: human, roles: R.policy, body: z.strictObject({ comment: reason }), response: policySaveResult, ...write },
  { method: 'post', path: '/v2/policies/{id}/rollback', op: 'rollbackPolicy', tag: 'policies', summary: 'Restore an earlier version as a new version', items: [2], auth: human, roles: R.policy, body: z.strictObject({ version: z.number().int().positive(), comment: reason, reason: reason.optional() }), response: policySaveResult, ...write },
  // bundles
  { method: 'post', path: '/v2/bundles/build', op: 'buildBundle', tag: 'bundles', summary: 'Compile and sign a bundle for a scope (Ed25519, tenant signing key in KMS/HSM)', items: [18], auth: human, roles: R.policy, body: bundleBuild, response: bundleSummary, status: 201, ...write },
  { method: 'post', path: '/v2/bundles/{id}/rollout', op: 'rolloutBundle', tag: 'bundles', summary: 'Staged rollout (canary percentages, automatic rollback multiplier)', items: [18], auth: human, roles: R.policy, body: rolloutRequest, response: bundleStatus, ...write },
  { method: 'post', path: '/v2/bundles/{id}/rollback', op: 'rollbackBundle', tag: 'bundles', summary: 'Roll back to the previous bundle (re-signed with a higher sequence)', items: [18], auth: human, roles: R.policy, body: z.strictObject({ reason }), response: bundleStatus, ...write },
  { method: 'get', path: '/v2/bundles/{id}/status', op: 'getBundleStatus', tag: 'bundles', summary: 'Rollout progress and per-stage device counts', items: [18], auth: human, roles: R.read, response: bundleStatus },
  { method: 'get', path: '/v2/devices/self/bundles', op: 'getDeviceBundles', tag: 'device-channel', summary: 'HTTPS fallback of PolicyService.Watch: the signed bundles that apply to this device', items: [18], auth: ['device'], roles: [], query: bundlePollQuery, response: deviceBundles },
  { method: 'post', path: '/v2/devices/self/uninstall-token/consume', op: 'consumeUninstallToken', tag: 'device-channel', summary: 'Present an uninstall token: valid for this device only, once, before it expires', items: [31], auth: ['device'], roles: [], body: uninstallTokenConsume, response: uninstallTokenResult, ...write },
  { method: 'post', path: '/v2/devices/self/bundle-state', op: 'reportBundleState', tag: 'device-channel', summary: 'Report applied bundle hashes and apply errors', items: [18], auth: ['device'], roles: [], body: bundleState, response: null, ...write },
  // commands
  { method: 'post', path: '/v2/commands', op: 'createCommand', tag: 'commands', summary: 'Fleet command: kill, lock, wipe, isolate, release (signed, second approver per TWO_PERSON_COMMANDS and above 10 devices)', items: [4, 69, 70], auth: human, roles: R.respond, body: commandCreate, response: commandSchema, status: 202, step_up: true, ...write },
  { method: 'get', path: '/v2/commands/{id}', op: 'getCommand', tag: 'commands', summary: 'Command with per-device counts', items: [4], auth: human, roles: R.read, response: commandSchema },
  { method: 'get', path: '/v2/commands/{id}/results', op: 'listCommandResults', tag: 'commands', summary: 'Per-device results', items: [4, 69], auth: human, roles: R.read, query: pageQuery, response: page(commandDeviceResult) },
  { method: 'post', path: '/v2/commands/{id}/approve', op: 'approveCommand', tag: 'commands', summary: 'Second approver confirms (must not be the issuer)', items: [4, 69], auth: ['user'], roles: R.respond, body: z.strictObject({ reason }), response: commandSchema, step_up: true, ...write },
  { method: 'post', path: '/v2/commands/{id}/cancel', op: 'cancelCommand', tag: 'commands', summary: 'Cancel a queued command (wipes: within the 10-minute cancel window)', items: [69], auth: human, roles: R.respond, body: z.strictObject({ reason }), response: commandSchema, ...write },
  { method: 'post', path: '/v2/devices/{id}/actions', op: 'createDeviceAction', tag: 'commands', summary: 'Device action (lock, wipe, isolate, release) for one device; same rules as /v2/commands', items: [69, 70], auth: ['user'], roles: R.respond, body: deviceActionCreate, response: commandSchema, status: 202, step_up: true, ...write },
  { method: 'get', path: '/v2/devices/self/commands', op: 'getDeviceCommands', tag: 'device-channel', summary: 'HTTPS fallback of CommandService.Watch: pending signed commands and approval verdicts', items: [4, 69], auth: ['device'], roles: [], response: deviceCommands },
  { method: 'post', path: '/v2/devices/self/commands/{id}/result', op: 'reportCommandResult', tag: 'device-channel', summary: 'Acknowledge a command with its result', items: [4, 69], auth: ['device'], roles: [], body: commandResult, response: null, ...write },
  // endpoint sensor (items 62 to 75, WSH-24)
  { method: 'post', path: '/v2/devices/self/sensor-state', op: 'reportSensorState', tag: 'device-channel', summary: 'Report inventory, sensor status, quarantine, ransomware incidents, mail verdicts and browser extensions', items: [62, 63, 71, 73, 75], auth: ['device'], roles: [], body: S.sensorStateReport, response: null, ...write },
  { method: 'get', path: '/v2/devices/{id}/sensor', op: 'getDeviceSensor', tag: 'devices', summary: 'Inventory, health factors and sensor status of one device', items: [63, 75], auth: human, roles: R.read, response: S.deviceSensorView },
  { method: 'get', path: '/v2/devices/{id}/checks', op: 'listDeviceChecks', tag: 'devices', summary: 'Compliance checks of one device with evidence and fix guidance', items: [64], auth: human, roles: R.read, response: z.strictObject({ items: z.array(S.checkRow) }) },
  { method: 'get', path: '/v2/checks/summary', op: 'getChecksSummary', tag: 'devices', summary: 'Fleet compliance: percentage passing per check', items: [64], auth: human, roles: R.read, response: S.checksSummary },
  { method: 'get', path: '/v2/devices/{id}/processes', op: 'getDeviceProcesses', tag: 'devices', summary: 'Process tree built from the device\'s endpoint events', items: [62], auth: human, roles: R.read, query: S.processesQuery, response: S.processesView },
  { method: 'post', path: '/v2/devices/{id}/processes/{pid}/kill', op: 'killDeviceProcess', tag: 'commands', summary: 'Kill one process tree on a device (a signed process_kill command)', items: [62], auth: ['user'], roles: R.respond, body: S.processKillRequest, response: commandSchema, status: 202, ...write },
  { method: 'post', path: '/v2/hunt', op: 'hunt', tag: 'query', summary: 'Retro-hunt endpoint events for a hash, domain, IP or command pattern across visible devices', items: [62], auth: human, roles: R.read, body: S.huntRequest, response: S.huntResult, ...write },
  { method: 'get', path: '/v2/quarantine', op: 'listQuarantine', tag: 'sensor', summary: 'Quarantined files across the fleet', items: [62], auth: human, roles: R.read, query: pageQuery, response: page(S.quarantineView) },
  { method: 'post', path: '/v2/quarantine/{id}/restore', op: 'restoreQuarantine', tag: 'sensor', summary: 'Restore a quarantined file (a signed restore_files command; reason required)', items: [62], auth: ['user'], roles: R.respond, body: S.processKillRequest, response: commandSchema, status: 202, ...write },
  { method: 'get', path: '/v2/ransomware/incidents', op: 'listRansomwareIncidents', tag: 'sensor', summary: 'Ransomware incidents', items: [71], auth: human, roles: R.read, query: pageQuery, response: page(S.incidentView) },
  { method: 'post', path: '/v2/devices/{id}/restore', op: 'restoreDeviceFiles', tag: 'sensor', summary: 'Restore files the sensor cached during a ransomware incident or time range (a signed restore_files command)', items: [71], auth: ['user'], roles: R.respond, body: S.restoreFilesRequest, response: commandSchema, status: 202, ...write },
  ...(['app', 'device_control', 'dlp'] as const).flatMap((k) => {
    const [path, noun, Noun, item] = k === 'app' ? ['/v2/app-rules', 'AppRule', 'Application', 65] as const : k === 'device_control' ? ['/v2/device-control-rules', 'DeviceControlRule', 'Device control', 66] as const : ['/v2/dlp-rules', 'DlpRule', 'DLP', 68] as const;
    return [
      { method: 'get', path, op: `list${noun}s`, tag: 'sensor', summary: `${Noun} rules`, items: [item], auth: human, roles: R.read, query: pageQuery, response: page(S.ruleView[k]) },
      { method: 'post', path, op: `create${noun}`, tag: 'sensor', summary: `Create a ${Noun.toLowerCase()} rule (reason required; delivered in the signed bundle)`, items: [item], auth: human, roles: R.policy, body: S.ruleWrite[k], response: S.ruleView[k], status: 201, ...write },
      { method: 'put', path: `${path}/{id}`, op: `update${noun}`, tag: 'sensor', summary: `Change a ${Noun.toLowerCase()} rule`, items: [item], auth: human, roles: R.policy, body: S.ruleWrite[k], response: S.ruleView[k], ...write },
      { method: 'delete', path: `${path}/{id}`, op: `delete${noun}`, tag: 'sensor', summary: `Delete a ${Noun.toLowerCase()} rule (reason required)`, items: [item], auth: human, roles: R.policy, query: S.deleteRuleRequest, response: null, ...write },
    ] satisfies FleetRoute[];
  }),
  { method: 'get', path: '/v2/app-rules/audit', op: 'getAppAudit', tag: 'sensor', summary: 'What application control would have blocked in the last 7 days, and whether allow-only is available', items: [65], auth: human, roles: R.read, response: S.appAuditSummary },
  { method: 'get', path: '/v2/dlp/events', op: 'listDlpEvents', tag: 'sensor', summary: 'DLP events by channel and action', items: [68], auth: human, roles: R.read, query: S.dlpEventsQuery, response: page(S.dlpEventView) },
  { method: 'get', path: '/v2/vulnerabilities', op: 'listVulnerabilities', tag: 'sensor', summary: 'Vulnerable software on devices, exploited first', items: [72], auth: human, roles: R.read, query: S.vulnQuery, response: page(S.vulnView) },
  { method: 'post', path: '/v2/vulnerabilities/advisories', op: 'importAdvisories', tag: 'sensor', summary: 'Import an advisory bundle (offline or air-gapped) and the CISA KEV list; every device is matched again', items: [72], auth: ['user'], roles: R.admin, body: S.advisoryImport, response: S.advisoryImportResult, ...write },
  { method: 'get', path: '/v2/vulnerabilities/feeds', op: 'getFeedStatus', tag: 'sensor', summary: 'Advisory feed sources: which are on, when each last ran, and what failed', items: [72], auth: human, roles: R.read, response: S.feedStatusView },
  { method: 'get', path: '/v2/browser-extensions', op: 'listBrowserExtensions', tag: 'sensor', summary: 'Browser extensions across the fleet with risk, devices and fleet decision', items: [73], auth: human, roles: R.read, query: pageQuery, response: page(S.extensionView) },
  { method: 'post', path: '/v2/browser-extensions/{id}/status', op: 'setExtensionStatus', tag: 'sensor', summary: 'Block, allow or return one extension to audit (reason required; delivered in the signed bundle)', items: [73], auth: human, roles: R.policy, body: S.extensionStatusRequest, response: S.extensionView, ...write },
  { method: 'get', path: '/v2/mail/verdicts', op: 'listMailVerdicts', tag: 'sensor', summary: 'Mail verdicts with their signals', items: [67], auth: human, roles: R.read, query: S.mailQuery, response: page(S.mailVerdictView) },
  { method: 'get', path: '/v2/mail/summary', op: 'getMailSummary', tag: 'sensor', summary: 'Verdict counts, top targeted users and sender domains', items: [67], auth: human, roles: R.read, response: S.mailSummary },
  { method: 'get', path: '/v2/groups/privileged-mode', op: 'listPrivilegedMode', tag: 'sensor', summary: 'Privileged mode per device group', items: [75], auth: human, roles: R.read, response: S.privilegedModeList },
  { method: 'put', path: '/v2/groups/{id}/privileged-mode', op: 'setPrivilegedMode', tag: 'sensor', summary: 'Enable or disable privileged mode for a device group (owner or admin, step-up, reason; signed into the next bundle)', items: [75], auth: ['user'], roles: R.admin, body: S.privilegedModeSet, response: S.privilegedModeView, step_up: true, ...write },
  // ingest
  { method: 'post', path: '/v2/ingest/events', op: 'ingestEvents', tag: 'ingest', summary: 'HTTPS fallback of EventStream.Push: one event batch', items: [17, 22, 35], auth: ['device', 'api_key'], roles: ['owner', 'admin'], body: ingestBatch, response: ingestResult, ...write, description: 'Content-Encoding gzip or zstd; 1 MB on the wire, 8 MB decoded, 5000 events (413 beyond). Idempotency-Key = batch_id; event_id de-duplicates across batches (at-least-once). tenant_id and device_id are overwritten from the certificate. API keys need the ingest scope (CI workloads use a token from /v2/ci/token-exchange).' },
  { method: 'post', path: '/v2/ci/token-exchange', op: 'ciTokenExchange', tag: 'ingest', summary: 'Exchange a CI or Kubernetes OIDC token for a short-lived ingest credential', items: [22], auth: ['none'], roles: [], body: ciTokenExchange, response: ciTokenResponse, idempotency: 'optional', description: 'The provider id_token is the credential (signature, issuer, audience and repo/namespace mapping verified).' },
  { method: 'get', path: '/v2/events', op: 'listEvents', tag: 'query', summary: 'Events (activity feed)', items: [21, 53], auth: human, roles: R.read, query: eventListQuery, response: page(eventSchema) },
  { method: 'get', path: '/v2/events/{id}', op: 'getEvent', tag: 'query', summary: 'One event', items: [21], auth: human, roles: R.read, response: eventSchema },
  { method: 'post', path: '/v2/query', op: 'query', tag: 'query', summary: 'Structured query (no raw SQL), time-bounded, with a cost guard', items: [21], auth: human, roles: R.read, body: queryRequest, response: queryResponse, idempotency: 'optional' },
  // consent and escalation
  { method: 'post', path: '/v2/devices/self/consents', op: 'shipConsent', tag: 'device-channel', summary: 'Ship a consent record (append-only, linked into the audit chain)', items: [77, 78], auth: ['device'], roles: [], body: consentRecord, response: consentView, status: 201, ...write },
  { method: 'post', path: '/v2/devices/self/governance-key', op: 'registerGovernanceKey', tag: 'device-channel', summary: 'Pin the device governance signing key (set once; a different key later is refused and audited)', items: [77, 81], auth: ['device'], roles: [], body: governanceKeyRegister, response: governanceKeyResult, ...write },
  { method: 'post', path: '/v2/devices/self/governance-key/rotate', op: 'rotateGovernanceKey', tag: 'device-channel', summary: 'Replace the pinned governance key; the new key must be signed by the current one (refused and audited otherwise)', items: [77, 81], auth: ['device'], roles: [], body: governanceKeyRotate, response: governanceKeyResult, ...write },
  { method: 'post', path: '/v2/devices/self/legal-holds', op: 'shipLegalHold', tag: 'device-channel', summary: 'Ship a legal hold created or released on the device (the device is the only scope it can name; held data is kept on the server too)', items: [81], auth: ['device'], roles: [], body: legalHold, response: legalHold, status: 201, ...write },
  { method: 'post', path: '/v2/devices/self/escalations', op: 'shipEscalation', tag: 'device-channel', summary: 'Ship an escalation record raised on the device', items: [79], auth: ['device'], roles: [], body: escalationShip, response: escalationSchema, status: 201, ...write },
  { method: 'post', path: '/v2/devices/self/backups', op: 'shipBackupRun', tag: 'device-channel', summary: 'Ship the result of an endpoint log backup', items: [81], auth: ['device'], roles: [], body: backupRun, response: backupRun, status: 201, ...write },
  { method: 'get', path: '/v2/consents', op: 'listConsents', tag: 'consent', summary: 'Consent records (read-only for every role)', items: [77], auth: human, roles: ['owner', 'admin', 'auditor'], query: consentListQuery, response: page(consentView) },
  { method: 'get', path: '/v2/escalations', op: 'listEscalations', tag: 'consent', summary: 'Escalation queue', items: [79], auth: human, roles: ['owner', 'admin', 'responder', 'auditor'], query: pageQuery.extend({ status: z.enum(['open', 'acknowledged', 'resolved']).optional() }), response: page(escalationSchema) },
  { method: 'post', path: '/v2/escalations/{id}/acknowledge', op: 'acknowledgeEscalation', tag: 'consent', summary: 'Acknowledge (within the SLA, default 24 h)', items: [79], auth: ['user'], roles: ['owner', 'admin', 'responder'], body: escalationAck, response: escalationSchema, ...write },
  { method: 'post', path: '/v2/escalations/{id}/resolve', op: 'resolveEscalation', tag: 'consent', summary: 'Resolve, optionally granting a documented exception with expiry', items: [79], auth: ['user'], roles: ['owner', 'admin', 'responder'], body: escalationResolve, response: escalationSchema, ...write },
  // audit
  { method: 'post', path: '/v2/devices/self/audit', op: 'shipAuditSegment', tag: 'device-channel', summary: 'Ship the next segment of the device audit chain (must continue the server copy)', items: [28, 81], auth: ['device'], roles: [], body: auditSegment, response: auditAck, ...write },
  { method: 'get', path: '/v2/audit', op: 'listAudit', tag: 'audit', summary: 'Audit log (server chain and shipped device chains)', items: [28, 80], auth: human, roles: R.audit, query: auditListQuery, response: page(auditEntryWire) },
  { method: 'post', path: '/v2/audit/verify', op: 'verifyAudit', tag: 'audit', summary: 'Verify a chain (server or one device)', items: [28], auth: human, roles: R.audit, body: auditVerifyRequest, response: auditVerifyResult, idempotency: 'optional' },
  { method: 'get', path: '/v2/audit/export', op: 'exportAudit', tag: 'audit', summary: 'Signed JSONL bundle for a time range', items: [28], auth: human, roles: R.audit, query: auditExportQuery, response: 'ndjson' },
  // incidents
  { method: 'get', path: '/v2/incidents', op: 'listIncidents', tag: 'incidents', summary: 'Incidents, most recently active first', items: [57], auth: human, roles: R.read, query: incidentListQuery, response: page(fleetIncident) },
  { method: 'get', path: '/v2/incidents/{id}', op: 'getIncident', tag: 'incidents', summary: 'One incident: summary, timeline with the alerts pinned, entities, notes and actions', items: [54, 57], auth: human, roles: R.read, response: incidentDetail },
  { method: 'post', path: '/v2/incidents/{id}', op: 'updateIncident', tag: 'incidents', summary: 'Change status (with a note), owner or ticket link', items: [57], auth: ['user'], roles: R.triage, body: incidentUpdate, response: incidentDetail, ...write },
  { method: 'post', path: '/v2/incidents/{id}/notes', op: 'addIncidentNote', tag: 'incidents', summary: 'Add a note; @user-id mentions a colleague', items: [57], auth: ['user'], roles: R.triage, body: incidentNote, response: incidentDetail, status: 201, ...write },
  { method: 'post', path: '/v2/incidents/{id}/actions', op: 'incidentAction', tag: 'incidents', summary: 'Respond: stop sessions, isolate or release a device of the incident', items: [4, 57, 70], auth: ['user'], roles: R.respond, body: incidentActionBody, response: commandSchema, status: 202, step_up: true, ...write },
  { method: 'post', path: '/v2/incidents/{id}/merge', op: 'mergeIncidents', tag: 'incidents', summary: 'Merge other incidents into this one', items: [57], auth: ['user'], roles: R.respond, body: incidentMerge, response: incidentDetail, ...write },
  { method: 'post', path: '/v2/incidents/{id}/split', op: 'splitIncident', tag: 'incidents', summary: 'Move some alerts into a new incident', items: [57], auth: ['user'], roles: R.respond, body: incidentSplit, response: incidentDetail, status: 201, ...write },
  { method: 'get', path: '/v2/incidents/{id}/report', op: 'incidentReport', tag: 'incidents', summary: 'Post-incident report in Markdown (same timeline and actions as the page)', items: [57], auth: human, roles: R.read, response: incidentReport },
  // approvals
  { method: 'post', path: '/v2/devices/self/approvals', op: 'forwardApproval', tag: 'device-channel', summary: 'Forward a held action for routing to the console, chat and mobile', items: [3, 56], auth: ['device'], roles: [], body: approvalForward, response: approvalSchema, status: 201, ...write },
  { method: 'post', path: '/v2/devices/self/approvals/{id}/state', op: 'syncApproval', tag: 'device-channel', summary: 'Report what became of a forwarded approval on the device and the answers to questions', items: [3], auth: ['device'], roles: [], body: approvalState, response: approvalSchema, ...write },
  { method: 'get', path: '/v2/devices/self/callbacks', op: 'getDeviceCallbacks', tag: 'device-channel', summary: 'What waits for this device: provider callbacks (kept 5 minutes) and unanswered questions on its approvals; also the callback URL to register', items: [3, 26, 38], auth: ['device'], roles: [], query: callbacksQuery, response: deviceCallbacks },
  { method: 'get', path: '/v2/approvals', op: 'listApprovals', tag: 'approvals', summary: 'Approval inbox', items: [3, 56], auth: human, roles: R.approve, query: approvalListQuery, response: page(approvalSchema) },
  { method: 'get', path: '/v2/approvals/metrics', op: 'approvalMetrics', tag: 'approvals', summary: 'Approver metrics: median and p90 time to decide, decisions per approver, auto-timeouts, escalations', items: [3], auth: human, roles: R.read.concat(['approver']), query: approvalMetricsQuery, response: approvalMetrics },
  { method: 'get', path: '/v2/approvals/{id}', op: 'getApproval', tag: 'approvals', summary: 'One approval with context', items: [3], auth: human, roles: R.approve, response: approvalSchema },
  { method: 'post', path: '/v2/approvals/{id}/approve', op: 'approve', tag: 'approvals', summary: 'Approve (first write wins; 409 when already decided)', items: [3], auth: ['user'], roles: R.approve, body: approvalApprove, response: approvalSchema, ...write },
  { method: 'post', path: '/v2/approvals/{id}/deny', op: 'deny', tag: 'approvals', summary: 'Deny (reason required)', items: [3], auth: ['user'], roles: R.approve, body: approvalDeny, response: approvalSchema, ...write },
  { method: 'post', path: '/v2/approvals/{id}/delegate', op: 'delegateApproval', tag: 'approvals', summary: 'Delegate an approval to a user, group or role (current approvers only; audited)', items: [3], auth: ['user'], roles: R.approve, body: approvalDelegate, response: approvalSchema, ...write },
  { method: 'post', path: '/v2/approvals/{id}/ask-info', op: 'askInfo', tag: 'approvals', summary: 'Ask the requester a question (timer pauses up to 10 minutes)', items: [3], auth: ['user'], roles: R.approve, body: approvalAskInfo, response: approvalSchema, ...write },
  { method: 'post', path: '/v2/integrations/{type}/callback', op: 'integrationCallback', tag: 'integrations', summary: 'Inbound provider callback (Slack, Teams, ticketing, canary service)', items: [3, 26, 38], auth: ['signed_callback'], roles: [], query: callbackQuery, body: z.record(z.string(), z.unknown()), response: z.record(z.string(), z.unknown()), idempotency: 'optional', description: 'Relayed as received (JSON or form body, at most 256 KiB) to the device named in the URL, which holds the provider secret. Verified there with the provider signature (Slack v0 HMAC with a 5-minute replay window, Teams/Bot Framework JWT, HMAC for the others) and, for approvals, a single-use token bound to the approver identity. See src/contracts/connectors.ts.' },
  // backups and legal holds
  { method: 'get', path: '/v2/backups', op: 'listBackups', tag: 'backups', summary: 'Backup runs', items: [81], auth: human, roles: R.audit, query: pageQuery, response: page(backupRun) },
  { method: 'post', path: '/v2/backups/verify', op: 'verifyBackup', tag: 'backups', summary: 'Restore the latest server backup into an isolated database and verify the audit chain and row counts (404 when there is no backup)', items: [81], auth: human, roles: R.audit, body: backupVerify, response: backupVerifyResult, ...write },
  { method: 'get', path: '/v2/legal-holds', op: 'listLegalHolds', tag: 'backups', summary: 'Legal holds', items: [81], auth: human, roles: R.audit, query: pageQuery, response: page(legalHold) },
  { method: 'post', path: '/v2/legal-holds', op: 'createLegalHold', tag: 'backups', summary: 'Pause deletion for named subjects or incidents', items: [81], auth: ['user'], roles: R.audit, body: legalHoldCreate, response: legalHold, status: 201, ...write },
  { method: 'post', path: '/v2/legal-holds/{id}/release', op: 'releaseLegalHold', tag: 'backups', summary: 'Release a hold', items: [81], auth: ['user'], roles: R.admin, body: legalHoldRelease, response: legalHold, ...write },
  // identity, tenants, keys
  { method: 'get', path: '/v2/auth/oidc/login', op: 'oidcLogin', tag: 'auth', summary: 'Start OIDC (authorization code + PKCE; no implicit flow)', items: [19], auth: ['none'], roles: [], query: z.strictObject({ tenant: id.optional(), return_to: z.string().max(2048).optional() }), response: 'redirect' },
  { method: 'get', path: '/v2/auth/oidc/callback', op: 'oidcCallback', tag: 'auth', summary: 'OIDC redirect URI (exact-match validation; accepts the extra iss and session_state parameters IdPs add, RFC 9207)', items: [19], auth: ['none'], roles: [], query: z.looseObject({ code: z.string().max(4096).optional(), state: z.string().max(512), error: z.string().max(200).optional(), iss: z.string().max(2048).optional() }), response: 'redirect' },
  { method: 'get', path: '/v2/auth/saml/login', op: 'samlLogin', tag: 'auth', summary: 'Start SAML 2.0 sign-in (SP-initiated, HTTP-POST binding)', items: [19], auth: ['none'], roles: [], query: z.strictObject({ tenant: id.optional(), return_to: z.string().max(2048).optional() }), response: 'redirect' },
  { method: 'post', path: '/v2/auth/saml/acs', op: 'samlAcs', tag: 'auth', summary: 'SAML assertion consumer service (signed assertion required; replay refused)', items: [19], auth: ['none'], roles: [], body: samlAcsForm, form: true, response: 'redirect', idempotency: 'optional' },
  { method: 'post', path: '/v2/auth/switch-tenant', op: 'switchTenant', tag: 'auth', summary: 'Tenant switcher token exchange (audited in both tenants)', items: [20], auth: ['user'], roles: ROLES.slice(), body: switchTenant, response: tokenResponse, idempotency: 'optional' },
  { method: 'post', path: '/v2/auth/logout', op: 'logout', tag: 'auth', summary: 'Sign out: ends the calling session on the server (audited)', items: [19], auth: ['user'], roles: ROLES.slice(), response: null, ...write },
  { method: 'get', path: '/v2/me', op: 'getMe', tag: 'auth', summary: 'Roles, permissions and default view of the caller', items: [19, 58], auth: ['user'], roles: ROLES.slice(), response: meSchema },
  { method: 'get', path: '/v2/tenants', op: 'listTenants', tag: 'tenants', summary: 'Tenants (owner only; MSP parents see their children)', items: [20], auth: ['user'], roles: ['owner'], query: pageQuery, response: page(tenantSchema) },
  { method: 'post', path: '/v2/tenants', op: 'createTenant', tag: 'tenants', summary: 'Create a tenant', items: [20], auth: ['user'], roles: ['owner'], body: tenantCreate, response: tenantSchema, status: 201, step_up: true, ...write },
  { method: 'get', path: '/v2/api-keys', op: 'listApiKeys', tag: 'auth', summary: 'Scoped API keys (never the secret)', items: [19], auth: ['user'], roles: R.admin, query: pageQuery, response: page(apiKeySchema) },
  { method: 'post', path: '/v2/api-keys', op: 'createApiKey', tag: 'auth', summary: 'Create a scoped API key (secret shown once, stored argon2id)', items: [19], auth: ['user'], roles: R.admin, body: apiKeyCreate, response: apiKeySchema, status: 201, step_up: true, ...write },
  { method: 'post', path: '/v2/api-keys/{id}/revoke', op: 'revokeApiKey', tag: 'auth', summary: 'Revoke an API key', items: [19], auth: ['user'], roles: R.admin, body: z.strictObject({ reason }), response: apiKeySchema, ...write },
  { method: 'get', path: '/v2/role-bindings', op: 'listRoleBindings', tag: 'auth', summary: 'Role bindings', items: [19], auth: human, roles: R.admin, query: pageQuery, response: page(roleBinding) },
  { method: 'post', path: '/v2/role-bindings', op: 'createRoleBinding', tag: 'auth', summary: 'Bind a role to a user or group, scoped', items: [19], auth: ['user'], roles: R.admin, body: roleBindingCreate, response: roleBinding, status: 201, step_up: true, ...write },
  { method: 'delete', path: '/v2/role-bindings/{id}', op: 'deleteRoleBinding', tag: 'auth', summary: 'Remove a role binding', items: [19], auth: ['user'], roles: R.admin, response: null, ...write },
  // stream
  { method: 'get', path: '/v2/roles', op: 'listRoles', tag: 'auth', summary: 'Custom and deny roles', items: [19], auth: ['user'], roles: R.admin, query: pageQuery, response: page(customRoleSchema) },
  { method: 'post', path: '/v2/roles', op: 'createRole', tag: 'auth', summary: 'Create a custom (allow) or deny role from route operations; identity operations are not assignable', items: [19], auth: ['user'], roles: R.admin, body: customRoleCreate, response: customRoleSchema, status: 201, step_up: true, ...write },
  { method: 'put', path: '/v2/roles/{id}', op: 'updateRole', tag: 'auth', summary: 'Change a custom role (refused when it would leave the tenant without an administrator)', items: [19], auth: ['user'], roles: R.admin, body: customRoleUpdate, response: customRoleSchema, step_up: true, ...write },
  { method: 'delete', path: '/v2/roles/{id}', op: 'deleteRole', tag: 'auth', summary: 'Delete a custom role; its bindings go with it', items: [19], auth: ['user'], roles: R.admin, response: null, step_up: true, ...write },

  { method: 'get', path: '/v2/dashboard/summary', op: 'getDashboardSummary', tag: 'dashboard', summary: 'Fleet counts, pending approvals and alerts by severity (aggregates only; includes the executive role)', items: [52, 58], auth: human, roles: [...R.read, 'executive'], response: dashboardSummary },
  { method: 'get', path: '/v2/onboarding', op: 'getOnboarding', tag: 'dashboard', summary: 'Setup steps done on devices: a SIEM export or chat channel exists, a compliance report was made', items: [60], auth: human, roles: R.read, response: onboardingState },
  { method: 'get', path: '/v2/stream', op: 'stream', tag: 'stream', summary: 'Live feed: Server-Sent Events (text/event-stream); each message is a streamServerMessage', items: [3, 53, 56], auth: human, roles: [...new Set([...R.read, ...R.approve])], query: streamQuery, response: null, description: `Topics served: events, alerts (events at MEDIUM and above), approvals; the others in ${STREAM_TOPICS.join(', ')} answer 422 until they have a producer. ?topics=a,b picks topics (default: every served topic the caller may read). Roles: those that may read events or approvals (an executive and a developer get 403); custom roles cannot hold this route and poll instead. Device scoping applies to every message. seq is per connection and gap-free; the connection closes after 10 minutes and the client reconnects (the session is checked again). Clients that cannot stream poll the list routes.` },
];

