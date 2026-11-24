import { z } from 'zod';

// Item 80 categories, plus `system` for audited actions that are not governance changes (exports, ordinary settings, alert triage).
export const AUDIT_CATEGORIES = ['consent', 'policy', 'protection', 'privilege', 'identity', 'data_lifecycle', 'system'] as const;
export type AuditCategory = (typeof AUDIT_CATEGORIES)[number];

export const auditActorSchema = z.object({
  type: z.enum(['user', 'device', 'system']),
  id: z.string().min(1).max(200),
  role: z.string().max(64).nullable().default(null),
  /** where the action came from: desktop, cli, engine, fleet */
  via: z.string().max(32).default('engine'),
});
export type AuditActor = z.infer<typeof auditActorSchema>;

export const auditLinksSchema = z.object({
  incident_id: z.string().max(128).optional(),
  approval_id: z.string().max(128).optional(),
  escalation_id: z.string().max(128).optional(),
  alert_id: z.string().max(128).optional(),
  parent_seq: z.number().int().positive().optional(),
}).strict();

/** What a caller hands to AuditLog.append. Everything else (seq, ts, hashes) is assigned by the log. */
export const auditInputSchema = z.object({
  actor: auditActorSchema,
  action: z.string().min(1).max(100).regex(/^[a-z0-9_.]+$/),
  category: z.enum(AUDIT_CATEGORIES),
  target: z.string().max(500),
  /** person, device or policy the change affected; drives the per-subject views of item 80 */
  subject: z.string().max(200).nullable().default(null),
  /** redacted values or {sha256} digests, never raw secrets */
  before: z.unknown().optional(),
  after: z.unknown().optional(),
  reason: z.string().max(2000).nullable().default(null),
  request_id: z.string().max(128).optional(),
  links: auditLinksSchema.default({}),
  tenant_id: z.string().max(128).nullable().default(null),
});
export type AuditInput = z.input<typeof auditInputSchema>;

export interface AuditEntry {
  seq: number;
  ts: number;
  tenant_id: string | null;
  actor: AuditActor;
  action: string;
  category: AuditCategory;
  target: string;
  subject: string | null;
  before: unknown;
  after: unknown;
  reason: string | null;
  request_id: string;
  links: z.infer<typeof auditLinksSchema>;
  prev_hash: string;
  hash: string;
}

export const GENESIS_HASH = '0'.repeat(64);

export interface VerifyResult {
  ok: boolean;
  checked: number;
  head_seq: number;
  head_hash: string;
  verified_at: number;
  /** first entry that failed, null when ok */
  first_bad_seq: number | null;
  problems: { severity: 'CRITICAL' | 'WARNING'; code: string; seq: number | null; message: string }[];
  remote: { checked: number; last_seq: number | null; unanchored_entries: number } | null;
}
