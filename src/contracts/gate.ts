// Contract 2: ActionRequest and the gate decision API (item 1), plus the SDK guard() shape (item 35).
// The request and result types live in src/gate/; this module freezes them and states the HTTP contract.
import { z } from 'zod';
import { SEVERITIES } from '../core/schema.ts';
import { GATE_MODES } from '../core/config.ts';
import { ACTION_KINDS, actionRequestSchema, type ActionInput } from '../gate/action.ts';
import { GATE_DECISIONS } from '../gate/policy.ts';
import { DECIDED_BY, type GateResult } from '../gate/gate.ts';

export { ACTION_KINDS, READ_ONLY_KINDS, isRisky, actionHash, actionRequestSchema, type ActionKind, type ActionRequest, type ActionInput } from '../gate/action.ts';
export { DECIDED_BY, type DecidedBy, type GateResult } from '../gate/gate.ts';

/** Response body of POST /api/v2/gate/decide. Mirrors GateResult exactly (checked at compile time below). */
export const gateResultSchema = z.strictObject({
  decision_id: z.string().min(1).max(128),
  /** allow | deny; `ask` only for v1 require_approval policies (the agent's own prompt). Held asks resolve to allow or deny. */
  decision: z.enum(GATE_DECISIONS),
  /** what ask_on_risky would have decided; equals `decision` outside observe and dry-run */
  would_decision: z.enum(GATE_DECISIONS),
  decided_by: z.enum(DECIDED_BY),
  mode: z.enum(GATE_MODES),
  severity: z.enum(SEVERITIES),
  risk_score: z.number().min(0).max(100),
  rule_ids: z.array(z.string().max(200)).max(200),
  policy_ids: z.array(z.string().max(64)).max(200),
  reason: z.string().max(1000),
  approval_id: z.string().max(128).nullable(),
  latency_ms: z.number().nonnegative(),
});

type Equal<A, B> = (<T>() => T extends A ? 1 : 2) extends (<T>() => T extends B ? 1 : 2) ? true : false;
const gateResultMatches: Equal<z.infer<typeof gateResultSchema>, GateResult> = true;
void gateResultMatches;

/** Fields an agent may send. Identity and classification are engine-assigned: the engine overwrites whatever is sent. */
export const ENGINE_ASSIGNED_ACTION_FIELDS = ['user_id', 'device_id', 'classification'] as const;

/**
 * HTTP contract of the gate (docs/GATE.md). Agent-facing, so it can only *ask*: answers to held actions come only over
 * Electron IPC (`gate.respond`), never this API (spec item 1 security).
 */
export const GATE_DECIDE_HTTP = {
  method: 'POST',
  path: '/api/v2/gate/decide',
  router: 'ingest',
  auth: 'Authorization: Bearer <ingest token from tokens.json>',
  max_body_bytes: 64 * 1024,
  request: actionRequestSchema,
  /** 200 with a GateResult. A held action long-polls up to gate.timeout_s; closing the connection abandons it (recorded, deny). */
  response: gateResultSchema,
  errors: { 401: 'missing or invalid token', 422: 'body is not an ActionRequest', 429: 'rate limited' },
  /** When the engine is unreachable: risky kinds fail closed, read-only kinds (READ_ONLY_KINDS) fail open; both are logged. */
  unreachable: 'closed_for_risky',
} as const;

// ---------- SDK guard() (item 35) ----------
/** What `client.guard(action)` takes: an ActionRequest without the engine-assigned fields; agent_type defaults to the client's agent. */
export type GuardAction = Omit<ActionInput, (typeof ENGINE_ASSIGNED_ACTION_FIELDS)[number] | 'agent_type'> & { agent_type?: string };

export interface GuardOptions {
  /** Cancel waiting for a held action; the gate records it as abandoned and the guard throws ActionDenied. */
  signal?: AbortSignal;
  /** Default `closed`: a guard that cannot reach Cortextrace denies risky kinds. `open` must be chosen explicitly and is recorded. */
  fail_mode?: 'closed' | 'open';
}

/**
 * The guard maps GateResult onto two outcomes: it resolves with the result on `allow`, and throws ActionDenied on `deny`,
 * on `ask` (an SDK has no prompt of its own, so a v1-style ask is a deny) and on failure when fail_mode is closed.
 */
export interface GuardResult { allowed: true; result: GateResult | null; failed_open: boolean }

export interface ActionDeniedError extends Error {
  readonly name: 'ActionDenied';
  /** null when the engine could not be reached */
  readonly result: GateResult | null;
  readonly reason: string;
}

/** Shape both SDKs implement (Python: `client.guard(action) -> GuardResult`, raises `ActionDenied`). */
export interface GuardClient {
  guard(action: GuardAction, opts?: GuardOptions): Promise<GuardResult>;
}

/** The mapping every SDK must follow, written once so the TypeScript SDK can import it and the Python SDK can mirror it. */
export function guardOutcome(result: GateResult | null, failMode: 'closed' | 'open' = 'closed', risky = true): { allowed: boolean; failed_open: boolean } {
  if (!result) return failMode === 'open' || !risky ? { allowed: true, failed_open: true } : { allowed: false, failed_open: false };
  return { allowed: result.decision === 'allow', failed_open: false };
}
