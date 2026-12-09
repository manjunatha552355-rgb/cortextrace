/**
 * Item 41: token usage, cost, budgets and runaway-loop detection. Usage is metadata only (model, token counts, cost):
 * prompt content is never stored for costing.
 */
import { createHash, randomUUID } from 'node:crypto';
import type { AgentEvent } from '../core/schema.ts';
import type { Store } from '../storage/db.ts';
import type { Config } from '../core/config.ts';

/** USD per million tokens. A tenant edits or extends it with cost.price_table (and offline price-table bundles). */
export const DEFAULT_PRICES: Record<string, { input: number; output: number; cached_input?: number }> = {
  'claude-opus-4': { input: 15, output: 75, cached_input: 1.5 },
  'claude-sonnet-4': { input: 3, output: 15, cached_input: 0.3 },
  'claude-haiku-4': { input: 1, output: 5, cached_input: 0.1 },
  'gpt-5': { input: 1.25, output: 10, cached_input: 0.125 },
  'gpt-5-mini': { input: 0.25, output: 2, cached_input: 0.025 },
  'gpt-4o': { input: 2.5, output: 10, cached_input: 1.25 },
  'gemini-2.5-pro': { input: 1.25, output: 10, cached_input: 0.31 },
  'gemini-2.5-flash': { input: 0.3, output: 2.5, cached_input: 0.075 },
  default: { input: 3, output: 15 },
};

export interface Usage { model: string; input_tokens: number; output_tokens: number; cached_tokens: number; estimated: boolean }

const n = (v: unknown) => (typeof v === 'number' && Number.isFinite(v) && v >= 0 ? Math.round(v) : typeof v === 'string' && /^\d+$/.test(v) ? Number(v) : 0);

/**
 * Usage fields of provider response bodies: OpenAI chat/completions and responses, Azure OpenAI (same shape),
 * Anthropic messages, Gemini generateContent, Bedrock Converse and InvokeModel (Anthropic-on-Bedrock). Returns null
 * when the body has no usage block; callers then estimate from size.
 */
export function parseUsageBody(body: unknown, modelHint = 'unknown'): Usage | null {
  if (!body || typeof body !== 'object') return null;
  const b = body as Record<string, any>;
  const model = String(b.model ?? b.modelVersion ?? modelHint);
  const u = b.usage ?? b.usageMetadata;
  if (!u || typeof u !== 'object') return null;
  // Anthropic (also Bedrock InvokeModel): input_tokens, output_tokens, cache_read_input_tokens
  if ('input_tokens' in u && !('inputTokens' in u)) {
    const details = u.input_tokens_details ?? {};
    return { model, input_tokens: n(u.input_tokens), output_tokens: n(u.output_tokens), cached_tokens: n(u.cache_read_input_tokens) + n(details.cached_tokens), estimated: false };
  }
  // OpenAI / Azure OpenAI chat: prompt_tokens, completion_tokens, prompt_tokens_details.cached_tokens
  if ('prompt_tokens' in u) return { model, input_tokens: n(u.prompt_tokens), output_tokens: n(u.completion_tokens), cached_tokens: n(u.prompt_tokens_details?.cached_tokens), estimated: false };
  // Gemini: promptTokenCount, candidatesTokenCount, cachedContentTokenCount
  if ('promptTokenCount' in u) return { model, input_tokens: n(u.promptTokenCount), output_tokens: n(u.candidatesTokenCount) + n(u.thoughtsTokenCount), cached_tokens: n(u.cachedContentTokenCount), estimated: false };
  // Bedrock Converse: inputTokens, outputTokens, cacheReadInputTokens
  if ('inputTokens' in u) return { model, input_tokens: n(u.inputTokens), output_tokens: n(u.outputTokens), cached_tokens: n(u.cacheReadInputTokens), estimated: false };
  return null;
}

/** ~4 characters per token: used only when a response carries no usage block, and marked as an estimate. */
export const estimateFromBytes = (model: string, requestBytes: number, responseBytes: number): Usage =>
  ({ model, input_tokens: Math.ceil(requestBytes / 4), output_tokens: Math.ceil(responseBytes / 4), cached_tokens: 0, estimated: true });

export function priceFor(model: string, table: Config['cost']['price_table']) {
  const all = { ...DEFAULT_PRICES, ...table };
  const m = model.toLowerCase();
  if (all[m]) return all[m]!;
  // longest prefix wins: "claude-sonnet-4-5-20250929" -> "claude-sonnet-4"
  const key = Object.keys(all).filter((k) => k !== 'default' && m.startsWith(k.toLowerCase())).sort((a, b) => b.length - a.length)[0];
  return all[key ?? 'default']!;
}

export function costOf(u: Usage, table: Config['cost']['price_table']) {
  const p = priceFor(u.model, table);
  const cached = Math.min(u.cached_tokens, u.input_tokens);
  return ((u.input_tokens - cached) * p.input + cached * (p.cached_input ?? p.input) + u.output_tokens * p.output) / 1e6;
}

/** Usage carried by an event: OTLP GenAI attributes, Claude Code / Codex api_request logs, hook or SDK metadata. */
export function usageFromEvent(e: AgentEvent): Usage | null {
  if (e.event_type !== 'response_metadata') return null;
  const p = e.payload as Record<string, any>;
  const inT = n(p.input_tokens), outT = n(p.output_tokens);
  if (!inT && !outT) {
    if (typeof p.response_body === 'object') return parseUsageBody(p.response_body, String(p.model ?? 'unknown'));
    return null;
  }
  return { model: String(p.model ?? 'unknown').slice(0, 100), input_tokens: inT, output_tokens: outT, cached_tokens: n(p.cache_read_tokens) + n(p.cached_tokens), estimated: false };
}

export interface Budget { budget_id: string; scope_type: 'user' | 'agent' | 'team' | 'project'; scope_id: string; period: 'daily' | 'monthly'; limit_usd: number; hard_stop: boolean }

export interface RunawayHit { rule_id: string; name: string; reason: string; pause: boolean }

const DAY = 86400_000;

export class UsageTracker {
  private store: Store;
  private cfg: () => Config;
  private calls = new Map<string, number[]>(); // session|hash -> ts
  private errors = new Map<string, number[]>(); // session|tool -> ts of failures followed by retries
  private lastFailed = new Map<string, string>(); // session -> tool that last failed
  private tokenRate = new Map<string, { minute: number; tokens: number; fired: boolean }>();
  private rateBaseline = new Map<string, { mean: number; n: number }>(); // agent_type -> tokens per active minute
  private lastInput = new Map<string, { input: number; fired: boolean }>(); // session -> last user input
  private budgetFired = new Set<string>();

  constructor(store: Store, cfg: () => Config) { this.store = store; this.cfg = cfg; }

  /** Forgets a session's repeat windows, so a resumed session needs a fresh run of repeats to be paused again. */
  resetSession(sid: string) { for (const k of this.calls.keys()) if (k.startsWith(`${sid}|`)) this.calls.delete(k); }

  record(e: AgentEvent, u: Usage, source: string) {
    const cost = costOf(u, this.cfg().cost.price_table);
    this.store.db.prepare('INSERT INTO usage (ts, session_id, agent_type, user_id, model, input_tokens, output_tokens, cached_tokens, cost, estimated, source) VALUES (?,?,?,?,?,?,?,?,?,?,?)')
      .run(e.timestamp, e.session_id, e.agent_type, e.user_id, u.model, u.input_tokens, u.output_tokens, u.cached_tokens, cost, u.estimated ? 1 : 0, source);
    return cost;
  }

  /**
   * Runaway signals for one event (item 41): the same tool call repeated over the threshold in the window, rapid retries
   * after errors, a session token rate far above the agent's baseline, or a long session with no user input.
   */
  check(e: AgentEvent, tokens: number): RunawayHit[] {
    const c = this.cfg().cost;
    const out: RunawayHit[] = [];
    if (Math.abs(Date.now() - e.timestamp) > 10 * 60_000) return out; // backfilled or imported history is not a live loop
    const sid = e.session_id ?? `agent:${e.agent_id}`;
    const p = e.payload as Record<string, any>;
    const now = e.timestamp;
    if (e.event_type === 'prompt_observed') this.lastInput.set(sid, { input: now, fired: false });
    else if (!this.lastInput.has(sid)) this.lastInput.set(sid, { input: now, fired: false });

    // Watcher-observed file changes are side effects (a build or render writing its output), not calls the agent made.
    const isCall = e.source !== 'filesystem' && ['command_execution', 'tool_call', 'mcp_call', 'file_read', 'file_modified', 'network_connection_metadata'].includes(e.event_type);
    if (isCall) {
      const key = `${sid}|${createHash('sha256').update(`${e.event_type}|${p.tool_name ?? ''}|${p.command ?? p.path ?? p.mcp_tool ?? p.host ?? ''}|${JSON.stringify(p.arguments ?? null)}`).digest('hex').slice(0, 16)}`;
      const win = (this.calls.get(key) ?? []).filter((t) => now - t <= c.loop_window_s * 1000);
      win.push(now);
      this.calls.set(key, win);
      if (this.calls.size > 50_000) this.calls.clear();
      if (win.length === c.loop_repeat_threshold + 1) {
        this.calls.delete(key); // count afresh: a window that dips and refills must not re-pause a session the user just resumed
        out.push({ rule_id: 'runaway.repeated_call', name: 'Runaway loop: the same call repeated', pause: c.pause_on_runaway,
          reason: `The same ${e.event_type.replace(/_/g, ' ')} was made ${win.length} times in ${c.loop_window_s} s (threshold ${c.loop_repeat_threshold}).` });
      }
      const tool = String(p.tool_name ?? e.event_type);
      if (this.lastFailed.get(sid) === tool) {
        const k = `${sid}|${tool}`;
        const errs = (this.errors.get(k) ?? []).filter((t) => now - t <= 120_000);
        errs.push(now);
        this.errors.set(k, errs);
        if (errs.length === c.retry_threshold + 1) out.push({ rule_id: 'runaway.retry_loop', name: 'Runaway loop: rapid retries after errors', pause: c.pause_on_runaway, reason: `${tool} failed and was retried ${errs.length} times within 2 minutes.` });
      }
    }
    if ((e.event_type === 'tool_result' || e.event_type === 'command_execution' || e.event_type === 'error') && (p.success === false || (typeof p.exit_code === 'number' && p.exit_code !== 0) || e.event_type === 'error')) {
      this.lastFailed.set(sid, String(p.tool_name ?? 'command_execution'));
    } else if (e.event_type === 'tool_result' && p.success === true) this.lastFailed.delete(sid);

    if (tokens > 0) {
      const minute = Math.floor(now / 60_000);
      const r = this.tokenRate.get(sid);
      const cur = r && r.minute === minute ? r : { minute, tokens: 0, fired: false };
      if (cur !== r) {
        if (r) { const b = this.rateBaseline.get(e.agent_type) ?? { mean: r.tokens, n: 0 }; b.mean += (r.tokens - b.mean) / Math.min(b.n + 1, 100); b.n++; this.rateBaseline.set(e.agent_type, b); }
        this.tokenRate.set(sid, cur);
      }
      cur.tokens += tokens;
      const b = this.rateBaseline.get(e.agent_type);
      if (b && b.n >= 10 && !cur.fired && cur.tokens > c.token_rate_factor * Math.max(b.mean, 1000)) {
        cur.fired = true;
        out.push({ rule_id: 'runaway.token_rate', name: 'Runaway loop: token rate far above normal', pause: false, reason: `${cur.tokens} tokens this minute; ${e.agent_type} sessions usually use ${Math.round(b.mean)} per active minute (more than ${c.token_rate_factor}x).` });
      }
    }
    const li = this.lastInput.get(sid);
    if (li && !li.fired && now - li.input > c.max_unattended_min * 60_000) {
      li.fired = true;
      out.push({ rule_id: 'runaway.unattended', name: 'Long-running session without user input', pause: false, reason: `This session has run for ${Math.round((now - li.input) / 60_000)} minutes since the last user input (limit ${c.max_unattended_min}).` });
    }
    if (this.lastInput.size > 5000) this.lastInput.clear();
    return out;
  }

  // ---------- budgets ----------
  budgets(): Budget[] {
    return (this.store.db.prepare('SELECT * FROM budgets ORDER BY scope_type, scope_id').all() as any[]).map((r) => ({ ...r, hard_stop: !!r.hard_stop }));
  }

  saveBudget(b: Omit<Budget, 'budget_id'> & { budget_id?: string }, by: string): Budget {
    const id = b.budget_id ?? randomUUID();
    const now = Date.now();
    this.store.db.prepare(`INSERT INTO budgets (budget_id, scope_type, scope_id, period, limit_usd, hard_stop, created_at, updated_at, created_by) VALUES (?,?,?,?,?,?,?,?,?)
      ON CONFLICT(budget_id) DO UPDATE SET scope_type=excluded.scope_type, scope_id=excluded.scope_id, period=excluded.period, limit_usd=excluded.limit_usd, hard_stop=excluded.hard_stop, updated_at=excluded.updated_at`)
      .run(id, b.scope_type, b.scope_id, b.period, b.limit_usd, b.hard_stop ? 1 : 0, now, now, by);
    return { ...b, budget_id: id };
  }

  removeBudget(id: string) { return Number(this.store.db.prepare('DELETE FROM budgets WHERE budget_id = ?').run(id).changes) === 1; }

  private periodStart(period: 'daily' | 'monthly', now: number) {
    if (period === 'daily') return Math.floor(now / DAY) * DAY;
    const d = new Date(now);
    return Date.UTC(d.getUTCFullYear(), d.getUTCMonth(), 1);
  }

  /** Spend against a budget in its current period. team and project budgets match the workspace path prefix. */
  spent(b: Budget, now = Date.now()) {
    const from = this.periodStart(b.period, now);
    const col = b.scope_type === 'user' ? 'user_id' : b.scope_type === 'agent' ? 'agent_type' : null;
    const row = col
      ? this.store.db.prepare(`SELECT COALESCE(SUM(cost), 0) c FROM usage WHERE ts >= ? AND ${col} = ?`).get(from, b.scope_id)
      : this.store.db.prepare(`SELECT COALESCE(SUM(u.cost), 0) c FROM usage u JOIN sessions s ON s.session_id = u.session_id WHERE u.ts >= ? AND s.workspace LIKE ?`).get(from, `${b.scope_id}%`);
    return Number((row as { c: number }).c);
  }

  /** Budgets crossing 80 and 100 percent (once per period each). */
  budgetAlerts(e: AgentEvent, now = Date.now()): { budget: Budget; pct: 80 | 100; spent: number }[] {
    const out: { budget: Budget; pct: 80 | 100; spent: number }[] = [];
    for (const b of this.budgets()) {
      if (!this.applies(b, e)) continue;
      const spent = this.spent(b, now);
      for (const pct of [100, 80] as const) {
        const key = `${b.budget_id}|${pct}|${this.periodStart(b.period, now)}`;
        if (spent >= (b.limit_usd * pct) / 100 && !this.budgetFired.has(key)) { this.budgetFired.add(key); out.push({ budget: b, pct, spent }); break; }
      }
    }
    return out;
  }

  private applies(b: Budget, e: { agent_type: string; user_id: string | null; workspace: string | null }) {
    if (b.scope_type === 'agent') return b.scope_id === e.agent_type;
    if (b.scope_type === 'user') return b.scope_id === e.user_id;
    return !!e.workspace && e.workspace.startsWith(b.scope_id);
  }

  /** Hard stop: an exhausted budget with hard_stop denies new LLM calls for that scope. */
  exhausted(scope: { agent_type: string; user_id: string | null; workspace: string | null }, now = Date.now()): Budget | null {
    return this.budgets().find((b) => b.hard_stop && this.applies(b, scope) && this.spent(b, now) >= b.limit_usd) ?? null;
  }

  summary(q: { group_by: 'user' | 'agent' | 'model' | 'session' | 'day'; from: number; to: number }) {
    const col = { user: 'user_id', agent: 'agent_type', model: 'model', session: 'session_id', day: `CAST(ts / ${DAY} AS INTEGER) * ${DAY}` }[q.group_by];
    return this.store.db.prepare(`SELECT ${col} AS key, SUM(input_tokens) input_tokens, SUM(output_tokens) output_tokens, SUM(cached_tokens) cached_tokens, SUM(cost) cost, SUM(estimated) estimated, COUNT(*) calls
      FROM usage WHERE ts BETWEEN ? AND ? GROUP BY key ORDER BY cost DESC LIMIT 500`).all(q.from, q.to);
  }

  /** Stacked bars: spend per day by agent and model. */
  daily(from: number, to: number) {
    return this.store.db.prepare(`SELECT CAST(ts / ${DAY} AS INTEGER) * ${DAY} AS day, agent_type, model, SUM(cost) cost, SUM(input_tokens + output_tokens) tokens FROM usage WHERE ts BETWEEN ? AND ? GROUP BY day, agent_type, model ORDER BY day`).all(from, to);
  }
}

/** Known LLM API hosts, for the budget hard stop in the egress path. Item 42 (WS-B) owns the full catalogue. */
export const LLM_HOSTS = /(^|\.)(api\.anthropic\.com|api\.openai\.com|generativelanguage\.googleapis\.com|aiplatform\.googleapis\.com|openai\.azure\.com|bedrock-runtime\.[a-z0-9-]+\.amazonaws\.com|api\.mistral\.ai|api\.groq\.com|api\.together\.xyz|openrouter\.ai|api\.deepseek\.com)$/i;
