import { randomUUID, createHash } from 'node:crypto';
import { hostname } from 'node:os';
import { z } from 'zod';

export const SCHEMA_VERSION = 2;
/** Oldest event_version accepted on ingest and on read. v1 stays accepted until at least 12 months after v2.0 ships. */
export const MIN_SCHEMA_VERSION = 1;

export const SEVERITIES = ['INFO', 'LOW', 'MEDIUM', 'HIGH', 'CRITICAL'] as const;
export type Severity = (typeof SEVERITIES)[number];
export const severityRank = (s: Severity) => SEVERITIES.indexOf(s);

export const EVENT_TYPES = [
  'agent_started', 'agent_stopped', 'session_started', 'session_completed',
  'prompt_observed', 'response_metadata', 'tool_call', 'tool_result',
  'command_execution', 'process_started', 'process_exited',
  'file_created', 'file_modified', 'file_deleted', 'file_read', 'directory_access',
  'network_connection_metadata', 'mcp_call', 'mcp_server_activity',
  'approval_requested', 'approval_granted', 'approval_denied',
  'authentication_event', 'error', 'warning', 'security_detection', 'policy_violation',
  // v2
  'gate_decision', 'secret_requested', 'secret_issued', 'secret_revoked', 'redaction_applied', 'egress_blocked',
  'mcp_server_discovered', 'mcp_manifest_changed', 'package_installed', 'canary_triggered', 'rollback_performed',
  'consent_given', 'consent_withdrawn', 'protection_disabled', 'device_action', 'sensor_event',
  // v2 contracts (C-2): named in items 31, 43 and 66
  'integrity_failed', 'browser_action', 'removable_media',
] as const;

export const DATA_CLASSES = ['public', 'internal', 'confidential', 'restricted'] as const;
export type DataClass = (typeof DATA_CLASSES)[number];
export const DECISIONS = ['allow', 'deny', 'ask', 'none'] as const;
export type GateDecision = (typeof DECISIONS)[number];
export type EventType = (typeof EVENT_TYPES)[number];

// How the fact reached us. "observed" = reported by the agent runtime or OS; "inferred" = attributed by correlation heuristics.
export const SOURCES = ['hook', 'otlp', 'process', 'network', 'filesystem', 'config', 'api', 'synthetic', 'engine'] as const;
export type Source = (typeof SOURCES)[number];

export const eventSchema = z.object({
  event_id: z.string().min(1).max(128),
  event_version: z.number().int().min(1),
  timestamp: z.number().int().nonnegative(),
  host_id: z.string().max(128),
  // v2: fleet identity (null in personal mode), data classification, gate decision, MITRE ATT&CK / ATLAS technique ids
  tenant_id: z.string().max(128).nullable(),
  device_id: z.string().max(128).nullable(),
  user_id: z.string().max(200).nullable(),
  classification: z.enum(DATA_CLASSES).nullable(),
  decision: z.enum(DECISIONS),
  attack: z.array(z.string().regex(/^(T|AML\.T)\d{4}(\.\d{3})?$/)).max(32),
  agent_id: z.string().max(200),
  agent_type: z.string().max(64),
  agent_version: z.string().max(64).nullable(),
  session_id: z.string().max(200).nullable(),
  process_id: z.number().int().nullable(),
  parent_process_id: z.number().int().nullable(),
  workspace: z.string().max(1024).nullable(),
  event_type: z.enum(EVENT_TYPES),
  source: z.enum(SOURCES),
  fidelity: z.enum(['observed', 'inferred']),
  severity: z.enum(SEVERITIES),
  duration_ms: z.number().nonnegative().nullable(),
  payload: z.record(z.string(), z.unknown()),
  correlation_id: z.string().max(200).nullable(),
  trace_id: z.string().max(64).nullable(),
  span_id: z.string().max(32).nullable(),
  parent_span_id: z.string().max(32).nullable(),
  risk_score: z.number().min(0).max(100),
  security_labels: z.array(z.string().max(64)).max(64),
});
export type AgentEvent = z.infer<typeof eventSchema>;

export type EventInput = Partial<AgentEvent> & Pick<AgentEvent, 'event_type' | 'source'>;

export const HOST_ID = createHash('sha256').update(process.env.CORTEXTRACE_HOSTNAME || hostname()).digest('hex').slice(0, 16);

export function makeEvent(input: EventInput): AgentEvent {
  return {
    event_id: input.event_id ?? randomUUID(),
    event_version: SCHEMA_VERSION,
    timestamp: input.timestamp ?? Date.now(),
    host_id: input.host_id ?? HOST_ID,
    tenant_id: input.tenant_id ?? null,
    device_id: input.device_id ?? null,
    user_id: input.user_id ?? null,
    classification: input.classification ?? null,
    decision: input.decision ?? 'none',
    attack: input.attack ?? [],
    agent_id: input.agent_id ?? 'unknown',
    agent_type: input.agent_type ?? 'unknown',
    agent_version: input.agent_version ?? null,
    session_id: input.session_id ?? null,
    process_id: input.process_id ?? null,
    parent_process_id: input.parent_process_id ?? null,
    workspace: input.workspace ?? null,
    event_type: input.event_type,
    source: input.source,
    fidelity: input.fidelity ?? 'observed',
    severity: input.severity ?? 'INFO',
    duration_ms: input.duration_ms ?? null,
    payload: input.payload ?? {},
    correlation_id: input.correlation_id ?? null,
    trace_id: input.trace_id ?? null,
    span_id: input.span_id ?? null,
    parent_span_id: input.parent_span_id ?? null,
    risk_score: input.risk_score ?? 0,
    security_labels: input.security_labels ?? [],
  };
}

// Backward compatibility: stored rows carry event_version; readers upgrade old shapes here, never in callers.
// v1 rows are never rewritten on disk; they are mapped to v2 here with the new fields null/defaulted.
export function upgradeEvent(raw: Record<string, unknown>): AgentEvent {
  const v = Number(raw.event_version ?? 1);
  if (v > SCHEMA_VERSION) throw new Error(`event_version ${v} is newer than supported ${SCHEMA_VERSION}`);
  if (v < MIN_SCHEMA_VERSION) throw new Error(`event_version ${v} is no longer supported`);
  if (v === 1) {
    raw = { tenant_id: null, device_id: null, user_id: null, classification: null, decision: 'none', attack: [], ...raw, event_version: SCHEMA_VERSION };
  }
  return eventSchema.parse(raw);
}

export const stableId = (...parts: (string | number | null | undefined)[]) =>
  createHash('sha256').update(parts.map((p) => String(p ?? '')).join('\u0000')).digest('hex').slice(0, 16);

export type Classification = 'observation' | 'suspicious_indicator' | 'policy_violation';

export const RISK_DIMENSIONS = [
  'command', 'filesystem', 'network', 'credential', 'privilege',
  'persistence', 'data_access', 'mcp_tool', 'anomaly', 'policy',
] as const;
export type RiskDimension = (typeof RISK_DIMENSIONS)[number];

export interface Detection {
  detection_id: string;
  timestamp: number;
  rule_id: string;
  rule_name: string;
  agent_id: string;
  agent_type: string;
  session_id: string | null;
  event_id: string;
  classification: Classification;
  dimension: RiskDimension;
  severity: Severity;
  confidence: number;
  reason: string;
  evidence: string[];
  recommended_action: string;
  related_event_ids: string[];
  /** v2 (WS-E, optional): ATT&CK/ATLAS ids carried by imported Sigma rules; detection type (DETECTION_TYPES; absent means rule) and typed details (DETECTION_DETAIL_SCHEMAS) */
  attack?: string[];
  detection_type?: string;
  details?: Record<string, unknown>;
}

export interface AgentRecord {
  agent_id: string;
  agent_type: string;
  display_name: string;
  version: string | null;
  runtime: string;
  executable: string | null;
  first_seen: number;
  last_seen: number;
  trust: 'trusted' | 'untrusted' | 'unknown';
  installed: boolean;
  running: boolean;
}

export interface SessionRecord {
  session_id: string;
  agent_id: string;
  agent_type: string;
  process_id: number | null;
  workspace: string | null;
  user: string | null;
  started_at: number;
  last_activity: number;
  ended_at: number | null;
  event_count: number;
  risk_score: number;
  /** v2: "killed" after the kill switch (item 4) */
  status?: 'active' | 'killed';
}
