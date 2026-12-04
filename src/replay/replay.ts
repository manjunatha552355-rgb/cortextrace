/**
 * Item 30: session replay, reconstructed from stored events (no screen recording). Metadata only by default; file
 * contents are reachable only when replay.content_level allows it, only for blobs this session's snapshot holds, and
 * only by an analyst or admin (audited by the engine). Gaps are shown explicitly, never interpolated.
 */
import type { AgentEvent } from '../core/schema.ts';

export type StepKind = 'session' | 'prompt' | 'tool' | 'command' | 'file' | 'network' | 'gate' | 'approval' | 'detection' | 'redaction' | 'other';
export interface ReplayStep {
  index: number; ts: number; kind: StepKind; label: string; event_id: string; event_type: string; severity: string;
  /** tool / command / path / host summary: metadata already stored on the event */
  detail: Record<string, unknown>;
  /** present when the step changed a file and a snapshot holds both versions (content is fetched separately) */
  content_ref?: { path: string; before: string | null; after: string | null };
  detection: boolean;
}
export interface ReplayGap { after_index: number; from_ts: number; to_ts: number; reason: string }

const KIND: Record<string, StepKind> = {
  session_started: 'session', session_completed: 'session', agent_started: 'session', agent_stopped: 'session',
  prompt_observed: 'prompt', response_metadata: 'prompt', tool_call: 'tool', tool_result: 'tool', mcp_call: 'tool', mcp_server_activity: 'tool',
  command_execution: 'command', process_started: 'command', process_exited: 'command',
  file_created: 'file', file_modified: 'file', file_deleted: 'file', file_read: 'file', directory_access: 'file',
  network_connection_metadata: 'network', egress_blocked: 'network', browser_action: 'network',
  gate_decision: 'gate', approval_requested: 'approval', approval_granted: 'approval', approval_denied: 'approval',
  security_detection: 'detection', policy_violation: 'detection', canary_triggered: 'detection', redaction_applied: 'redaction', rollback_performed: 'session',
};
const DETAIL_KEYS = ['tool_name', 'command', 'exit_code', 'path', 'size', 'host', 'port', 'url', 'decision', 'reason', 'rule_name', 'mcp_server', 'mcp_tool', 'kind', 'action', 'success', 'model', 'input_tokens', 'output_tokens'];

export function buildReplay(
  events: (AgentEvent & { summary?: string | null })[],
  opts: { gap_s?: number; versions?: { rel_path: string; version: number; ts: number; sha256: string | null }[]; workspace?: string | null; includeRefs: boolean },
) {
  const gapMs = (opts.gap_s ?? 600) * 1000;
  const steps: ReplayStep[] = [];
  const gaps: ReplayGap[] = [];
  const byPath = new Map<string, { version: number; ts: number; sha256: string | null }[]>();
  for (const v of opts.versions ?? []) (byPath.get(v.rel_path) ?? byPath.set(v.rel_path, []).get(v.rel_path)!).push(v);
  const ws = (opts.workspace ?? '').replaceAll(String.fromCharCode(92), '/').replace(/\/$/, '');
  let prev: number | null = null;
  for (const e of events) {
    if (prev !== null && e.timestamp - prev > gapMs) gaps.push({ after_index: steps.length - 1, from_ts: prev, to_ts: e.timestamp, reason: `no events for ${Math.round((e.timestamp - prev) / 1000)} s` });
    prev = e.timestamp;
    const p = e.payload as Record<string, unknown>;
    const detail: Record<string, unknown> = {};
    for (const k of DETAIL_KEYS) if (p[k] !== undefined && typeof p[k] !== 'object') detail[k] = p[k];
    const step: ReplayStep = { index: steps.length, ts: e.timestamp, kind: KIND[e.event_type] ?? 'other', label: e.summary ?? e.event_type, event_id: e.event_id, event_type: e.event_type, severity: e.severity, detail, detection: KIND[e.event_type] === 'detection' };
    if (opts.includeRefs && (e.event_type === 'file_modified' || e.event_type === 'file_created' || e.event_type === 'file_deleted') && typeof p.path === 'string' && ws) {
      const norm = p.path.replaceAll(String.fromCharCode(92), '/');
      const rel = norm.toLowerCase().startsWith(`${ws.toLowerCase()}/`) ? norm.slice(ws.length + 1) : null;
      const vs = rel ? byPath.get(rel) : undefined;
      if (rel && vs && vs.length > 1) {
        const after = [...vs].reverse().find((v) => v.version > 0 && v.ts <= e.timestamp + 5000) ?? vs.at(-1)!;
        step.content_ref = { path: rel, before: vs[0]!.sha256, after: after.sha256 };
      }
    }
    steps.push(step);
  }
  return { steps, gaps, first_ts: events[0]?.timestamp ?? null, last_ts: events.at(-1)?.timestamp ?? null, detection_indexes: steps.filter((s) => s.detection).map((s) => s.index) };
}
