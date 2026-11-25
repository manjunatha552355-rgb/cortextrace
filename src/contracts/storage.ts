// Contract 4: storage interfaces (item 21). The local engine implements them over SQLite and files
// (src/storage/adapters.ts, src/storage/blobs.ts); the fleet server implements them over Postgres (ConfigStore),
// ClickHouse or partitioned Postgres (EventStore) and an object store (BlobStore).
//
// Rules for every implementation:
// - Tenant scoping is the store's job, never the caller's: a server instance is created per request for the
//   authenticated principal's tenant (Postgres RLS, a ClickHouse filter added by the query layer). There is no
//   tenant_id parameter to forget.
// - Methods may be synchronous (local) or asynchronous (server): callers always `await`.
// - No secret values are ever stored: events and audit entries carry fingerprints and redacted values only.
import type { AgentEvent, AuditEntry, AuditInput, AuditCategory, Severity, Source, EventType } from '../core/schema.ts';
import type { Config, ChangeContext } from '../core/config.ts';
import type { GatePolicy } from '../gate/policy.ts';

export type Awaitable<T> = T | Promise<T>;

/** Cursor pagination, as the fleet API (`?cursor=&limit=`, max 500). Cursors are opaque strings. */
export interface Page<T> { items: T[]; next_cursor: string | null }
export const MAX_PAGE = 500;

// ---------- EventStore ----------
export interface EventFilter {
  from?: number;
  to?: number;
  agent_id?: string;
  agent_type?: string;
  session_id?: string;
  device_id?: string;
  user_id?: string;
  types?: EventType[];
  sources?: Source[];
  min_severity?: Severity;
  correlation_id?: string;
  /** substring over the event summary; servers may implement it with a token index */
  search?: string;
}

export interface EventPageQuery extends EventFilter { cursor?: string | null; limit?: number; order?: 'asc' | 'desc' }

export interface EventStore {
  /** At-least-once safe: an event_id already stored is ignored (no error, no duplicate). */
  appendEvents(events: AgentEvent[]): Awaitable<void>;
  getEvent(eventId: string): Awaitable<AgentEvent | null>;
  /** Newest first by default; `limit` is clamped to 1..MAX_PAGE. */
  queryEvents(q: EventPageQuery): Awaitable<Page<AgentEvent>>;
  countEvents(q: EventFilter): Awaitable<number>;
}

// ---------- ConfigStore ----------
export interface PolicySummary {
  policy_id: string; name: string; version: number; mode: string; decision: string; priority: number;
  updated_at: number; updated_by: string; deleted: boolean; integrity_ok: boolean;
}
export interface PolicyVersion { policy_id: string; version: number; yaml: string; sha256: string; mode: string; change_comment: string; author: string; created_at: number }
export interface AuditListQuery { category?: AuditCategory; subject?: string; action?: string; actor?: string; cursor?: number; limit?: number }

/**
 * Transactional configuration: settings, policy versions and the audit chain. Later workstreams add their records
 * (approvals, consents, devices, ...) to this interface through a logged contract decision.
 */
export interface ConfigStore {
  getSettings(): Awaitable<Config>;
  /** Weakening changes need actor role admin and a reason (throws ChangeRefused); every applied change is audited first. */
  updateSettings(patch: unknown, ctx: ChangeContext): Awaitable<Config>;

  listPolicies(): Awaitable<PolicySummary[]>;
  /** Latest version when `version` is omitted. */
  getPolicyVersion(policyId: string, version?: number): Awaitable<PolicyVersion | null>;
  listPolicyVersions(policyId: string): Awaitable<PolicyVersion[]>;
  /** Stores each document as a new immutable version (sha256 of its YAML kept for integrity). Caller has linted and audited. */
  savePolicyVersions(docs: { policy: GatePolicy; yaml: string }[], comment: string, author: string): Awaitable<{ policy_id: string; version: number }[]>;
  removePolicy(policyId: string, author: string): Awaitable<void>;

  /** Append-only hash chain (items 28, 80): seq, ts and hashes are assigned by the store. */
  appendAudit(input: AuditInput): Awaitable<AuditEntry>;
  listAudit(q: AuditListQuery): Awaitable<{ entries: AuditEntry[]; next_cursor: number | null }>;
  auditHead(): Awaitable<{ seq: number; hash: string }>;

  kvGet(key: string): Awaitable<string | null>;
  kvSet(key: string, value: string): Awaitable<void>;
}

// ---------- BlobStore ----------
/** Keys are relative, lower-case, slash-separated; no `..`, no leading slash, no `.meta` suffix. */
export const BLOB_KEY = /^(?!.*\.\.)(?!.*\.meta$)[a-z0-9][a-z0-9._\/-]{0,511}$/;

export interface BlobMeta {
  key: string;
  size: number;
  sha256: string;
  content_type: string;
  created_at: number;
  /** retention: the store may delete after this time (null = keep) */
  expires_at: number | null;
  /** WORM: cannot be deleted or overwritten before this time (null = mutable) */
  retain_until: number | null;
}

export interface BlobPutOptions { content_type?: string; expires_at?: number | null; retain_until?: number | null }

/**
 * Bytes by key: content blobs for replay (item 30), evidence packs (29), log backups and anchors (81), snapshots (44).
 * The store encrypts at rest (server: tenant KMS key; local: user-only files). Content that must stay confidential
 * even from the storage operator (item 30 content blobs, item 81 backups) is AES-256-GCM encrypted by the caller first.
 */
export interface BlobStore {
  /** true when retain_until is enforced (object lock). Callers that need WORM (audit anchors, evidence) must check it. */
  readonly worm: boolean;
  put(key: string, data: Uint8Array, opts?: BlobPutOptions): Awaitable<BlobMeta>;
  get(key: string): Awaitable<{ data: Buffer; meta: BlobMeta } | null>;
  head(key: string): Awaitable<BlobMeta | null>;
  /** false when absent; throws when retain_until is in the future */
  delete(key: string): Awaitable<boolean>;
  list(prefix: string, cursor?: string | null, limit?: number): Awaitable<Page<BlobMeta>>;
}
