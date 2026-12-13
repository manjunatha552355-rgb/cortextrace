// Contract 3: policy document format (YAML v2, item 2) and the signed bundle envelope used by fleet distribution (item 18).
// gatePolicySchema in src/gate/policy.ts is the frozen policy format; the bundle and envelope below are types only:
// WS-C builds and signs bundles, the engine verifies and applies them.
import { z } from 'zod';
export { gatePolicySchema, GATE_DECISIONS, OPS, parsePolicies, yamlSha256, type GatePolicy, type Decision, type Cond } from '../gate/policy.ts';

const sha256 = z.string().regex(/^[0-9a-f]{64}$/);
const b64 = z.string().regex(/^[A-Za-z0-9+/]+={0,2}$/);
const id = z.string().min(1).max(128).regex(/^[A-Za-z0-9._:-]+$/);

// ---------- signed envelope (bundles, commands, approval verdicts, notices, rule packs, evidence packs) ----------
// rule_pack and evidence_pack were added by the approved additive contract change WSI-CR1 (docs/V2_DECISIONS.md WSI-18).
export const SIGNED_PAYLOAD_TYPES = ['policy_bundle', 'command', 'approval_verdict', 'rule_pack', 'evidence_pack'] as const;
export type SignedPayloadType = (typeof SIGNED_PAYLOAD_TYPES)[number];

/**
 * Everything the server tells an endpoint to *do* travels in this envelope.
 * - `payload` is the base64 of the canonical JSON (keys sorted, as src/storage/audit.ts canonical()) of the inner object.
 * - `sha256` is the hex SHA-256 of the decoded payload bytes: the content address (bundle id, dedupe key).
 * - `signature.value` is Ed25519 over `signingMessage(payload_type, payloadBytes)`: the domain prefix stops a signed
 *   command from being replayed as a bundle and vice versa.
 * Endpoints verify against the tenant key pinned at enrolment (key_id), and refuse unknown key ids, a bad signature,
 * a sha256 mismatch, or a payload whose own checks (sequence, expiry, device scope) fail.
 */
export const signedEnvelopeSchema = z.strictObject({
  envelope_version: z.literal(1),
  payload_type: z.enum(SIGNED_PAYLOAD_TYPES),
  payload: b64.max(16 * 1024 * 1024),
  sha256,
  signature: z.strictObject({ alg: z.literal('Ed25519'), key_id: id, value: b64.length(88) }),
});
export type SignedEnvelope = z.infer<typeof signedEnvelopeSchema>;

export const signingMessage = (type: SignedPayloadType, payload: Uint8Array) =>
  Buffer.concat([Buffer.from(`cortextrace/${type}/v1\n`, 'utf8'), payload]);

// ---------- policy bundle (item 18) ----------
export const BUNDLE_SCOPE_TYPES = ['tenant', 'group', 'device_tag', 'device'] as const;
/** Item 75 capability checklist. */
export const PRIVILEGED_CAPABILITIES = ['edr', 'device_control', 'dlp_content_inspection', 'isolation', 'ransomware_protection'] as const;
export type PrivilegedCapability = (typeof PRIVILEGED_CAPABILITIES)[number];

/**
 * Sections owned by later workstreams. Each carries its own schema_version so its owner can evolve the item schema
 * without changing the bundle contract; an endpoint that does not know a section's schema_version keeps its last good
 * bundle and reports the error (item 18 edge case).
 */
export const BUNDLE_SECTIONS = [
  'rule_packs', 'egress_rules', 'classifications', 'mcp_servers', 'llm_endpoints', 'app_rules', 'device_control_rules', 'dlp_rules',
  'work_profile', 'label_mappings', 'canaries', 'intel_indicators',
] as const;
export type BundleSection = (typeof BUNDLE_SECTIONS)[number];

export const policyBundleSchema = z.strictObject({
  apiVersion: z.literal('cortextrace.io/v2'),
  kind: z.literal('PolicyBundle'),
  bundle_id: id,
  tenant_id: id,
  /** strictly increasing per (tenant, scope): endpoints refuse a bundle whose sequence is not above the applied one (rollback protection) */
  sequence: z.number().int().positive(),
  scope: z.strictObject({ type: z.enum(BUNDLE_SCOPE_TYPES), id: id }),
  /** merge order when a device is in several scopes: higher wins, ties go to the more specific scope type */
  priority: z.number().int().min(0).max(100_000),
  created_at: z.number().int().nonnegative(),
  created_by: z.string().min(1).max(200),
  expires_at: z.number().int().nonnegative().nullable(),
  /** oldest engine that may apply it; older engines keep their last good bundle and report `schema_too_new` */
  min_engine_version: z.string().regex(/^\d+\.\d+\.\d+$/),
  /** each YAML must parse as one gatePolicySchema document and hash to its sha256 */
  policies: z.array(z.strictObject({ policy_id: z.string().min(1).max(64), version: z.number().int().positive(), sha256, yaml: z.string().min(1).max(256 * 1024) })).max(1000),
  /** fleet-managed settings: a config patch, plus the dotted keys that are locked on the endpoint ("Managed by your organisation") */
  settings: z.strictObject({ values: z.record(z.string(), z.unknown()), locked: z.array(z.string().regex(/^[a-z_]+(\.[a-z0-9_]+)*$/)).max(500) }),
  /** item 76: the notice is signed in the bundle so it cannot be altered locally */
  notice: z.strictObject({ version: z.string().min(1).max(64), sha256, texts: z.record(z.string().regex(/^[a-z]{2,3}(-[A-Z]{2})?$/), z.string().min(1).max(200_000)) }).nullable(),
  /** item 75: per group, never per user */
  privileged_mode: z.strictObject({ enabled: z.boolean(), capabilities: z.array(z.enum(PRIVILEGED_CAPABILITIES)).max(PRIVILEGED_CAPABILITIES.length), notice_version: z.string().min(1).max(64) }).nullable(),
  sections: z.partialRecord(z.enum(BUNDLE_SECTIONS), z.strictObject({ schema_version: z.number().int().positive(), items: z.array(z.unknown()).max(100_000) })),
});
export type PolicyBundle = z.infer<typeof policyBundleSchema>;
