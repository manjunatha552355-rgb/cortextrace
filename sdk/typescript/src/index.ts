// @cortextrace/sdk: zero-dependency client for the local Cortextrace engine (spec item 35).
// Implements the frozen gate contract (src/contracts/gate.ts, decisions C-5 and C-6) and the event ingest API.
// Node 18+, Deno and Bun. Node built-ins are imported lazily, only for token discovery, so the module itself bundles anywhere.

/** Mirrors ACTION_KINDS in src/gate/action.ts (a conformance test keeps them equal). */
export const ACTION_KINDS = [
  'command', 'file_write', 'file_read', 'file_delete', 'network', 'mcp_call', 'package_install', 'secret_request', 'git_push', 'browser_action',
] as const;
export type ActionKind = (typeof ACTION_KINDS)[number];
/** Read-only kinds fail open when Cortextrace is unreachable; every other kind fails closed. */
export const READ_ONLY_KINDS: readonly ActionKind[] = ['file_read'];

/** The 27 v1 event types an agent may submit. v2 types are engine-assigned and refused by the engine (C-3). */
export const AGENT_EVENT_TYPES = [
  'agent_started', 'agent_stopped', 'session_started', 'session_completed',
  'prompt_observed', 'response_metadata', 'tool_call', 'tool_result',
  'command_execution', 'process_started', 'process_exited',
  'file_created', 'file_modified', 'file_deleted', 'file_read', 'directory_access',
  'network_connection_metadata', 'mcp_call', 'mcp_server_activity',
  'approval_requested', 'approval_granted', 'approval_denied',
  'authentication_event', 'error', 'warning', 'security_detection', 'policy_violation',
] as const;
export type AgentEventType = (typeof AGENT_EVENT_TYPES)[number];

/** Optional envelope fields a client may set. Identity, decision, classification and attack are engine-assigned and never sent. */
const EVENT_EXTRA_KEYS = ['agent_version', 'session_id', 'workspace', 'timestamp', 'duration_ms', 'severity', 'process_id', 'correlation_id', 'trace_id', 'span_id', 'parent_span_id'] as const;
export type EventExtra = Partial<Record<(typeof EVENT_EXTRA_KEYS)[number], string | number>>;

export interface GateResult {
  decision_id: string;
  decision: 'allow' | 'ask' | 'deny';
  would_decision: 'allow' | 'ask' | 'deny';
  decided_by: string;
  mode: string;
  severity: string;
  risk_score: number;
  rule_ids: string[];
  policy_ids: string[];
  reason: string;
  approval_id: string | null;
  latency_ms: number;
}

/** What guard() takes: an ActionRequest without the engine-assigned fields; agent_type defaults to the client's agent. */
export interface GuardAction {
  kind: ActionKind;
  target: string;
  arguments?: Record<string, unknown>;
  agent_type?: string;
  session_id?: string | null;
  workspace?: string | null;
  tool_name?: string | null;
}
export interface GuardOptions { signal?: AbortSignal; fail_mode?: 'closed' | 'open' }
export interface GuardResult { allowed: true; result: GateResult | null; failed_open: boolean }

/** Thrown on deny, on a v1-style ask (an SDK has no prompt of its own) and when Cortextrace is unreachable for a risky kind. */
export class ActionDenied extends Error {
  override readonly name = 'ActionDenied' as const;
  readonly result: GateResult | null;
  readonly reason: string;
  constructor(result: GateResult | null, reason: string) {
    super(reason);
    this.result = result;
    this.reason = reason;
  }
}

/** secret() failed closed (not allowed, unavailable, invalid or unreachable). Never carries a value. */
export class SecretDenied extends Error { override readonly name = 'SecretDenied' as const; }
/** scanUntrusted() could not get a verdict. Treat the content as untrusted. */
export class ScanFailed extends Error { override readonly name = 'ScanFailed' as const; }

/** A short-lived secret. `value` is reachable only explicitly; toString, JSON and console.log show `<hidden>`. */
export class Secret {
  readonly ref: string; readonly lease_id: string; readonly ttl_s: number; readonly expires_at: number;
  readonly #value: string;
  constructor(ref: string, value: string, lease_id: string, ttl_s: number, expires_at: number) { this.ref = ref; this.#value = value; this.lease_id = lease_id; this.ttl_s = ttl_s; this.expires_at = expires_at; }
  get value(): string { return this.#value; }
  toString() { return `Secret(ref=${this.ref}, value=<hidden>)`; }
  toJSON() { return { ref: this.ref, lease_id: this.lease_id, ttl_s: this.ttl_s, expires_at: this.expires_at, value: '<hidden>' }; }
  [Symbol.for('nodejs.util.inspect.custom')]() { return this.toString(); }
}

export interface ScanVerdict {
  verdict: 'clean' | 'suspicious' | 'block'; trust: 'untrusted'; source: string;
  findings: { rule_id: string; name: string; severity: string; confidence: number }[]; score: number; tainted: boolean; sha256: string; length: number;
}

/** Same mapping as guardOutcome() in src/contracts/gate.ts (C-6). */
export function guardOutcome(result: GateResult | null, failMode: 'closed' | 'open' = 'closed', risky = true): { allowed: boolean; failed_open: boolean } {
  if (!result) return failMode === 'open' || !risky ? { allowed: true, failed_open: true } : { allowed: false, failed_open: false };
  return { allowed: result.decision === 'allow', failed_open: false };
}

export interface ClientOptions {
  /** agent type reported for every event and action, e.g. "my-agent" ([a-zA-Z0-9._-], max 64) */
  agent?: string;
  agentVersion?: string;
  sessionId?: string;
  /** default: CORTEXTRACE_URL, else http://127.0.0.1:<api.port from config.json> */
  url?: string;
  /** token file: tokens.json (v1 shape) or ingest.header. Default: CORTEXTRACE_TOKEN_FILE, else <data dir>/tokens.json */
  tokenFile?: string;
  /** data directory; default CORTEXTRACE_HOME, else the per-user Cortextrace directory */
  dataDir?: string;
  /** read the token value from CORTEXTRACE_TOKEN. Off by default: environment variables leak into child processes and crash dumps */
  tokenFromEnv?: boolean;
  /** default `closed`. `open` lets risky actions run when Cortextrace is unreachable; each such call is recorded */
  failMode?: 'closed' | 'open';
  /** how long guard() waits for a held action (default 135 s = gate.timeout_s 120 + 15) */
  guardTimeoutMs?: number;
  requestTimeoutMs?: number;
  /** in-memory event buffer while Cortextrace is absent; oldest events are dropped first (default 10 000) */
  maxBuffer?: number;
  /** automatic flush delay after event(); 0 turns automatic flushing off (call flush()) */
  flushIntervalMs?: number;
  /**
   * Workload identity (items 13.4 and 35). Path of a key file (user-only, 0600). If it does not exist the SDK registers
   * the agent with the engine and stores the key pair there; every event batch is then signed with Ed25519. Once an
   * agent has an identity the engine refuses its unsigned batches. Node only.
   */
  identityFile?: string;
  /** 2 (default) sends v2 events; 1 sends the v1 shape for engines older than v2 */
  eventVersion?: 1 | 2;
  fetch?: typeof fetch;
  /** delivery problems (never contains token values) */
  onError?: (message: string) => void;
}

const AGENT_RE = /^[a-zA-Z0-9._-]{1,64}$/;
const BATCH = 500;

async function nodeDiscovery(dataDir?: string) {
  const fs = await import('node:fs');
  const os = await import('node:os');
  const path = await import('node:path');
  const env = typeof process !== 'undefined' ? process.env : {};
  const dir = dataDir ?? env.CORTEXTRACE_HOME ?? (process.platform === 'win32'
    ? path.join(env.APPDATA ?? path.join(os.homedir(), 'AppData', 'Roaming'), 'Cortextrace')
    : process.platform === 'darwin' ? path.join(os.homedir(), 'Library', 'Application Support', 'Cortextrace')
      : path.join(env.XDG_CONFIG_HOME ?? path.join(os.homedir(), '.config'), 'Cortextrace'));
  let port = 47631;
  try { port = Number(JSON.parse(fs.readFileSync(path.join(dir, 'config.json'), 'utf8'))?.api?.port) || port; } catch { /* default port */ }
  return { dir, port, read: (f: string) => fs.readFileSync(f, 'utf8'), join: path.join };
}

/** Parses tokens.json ({"ingest": "..."}) or ingest.header ("Authorization: Bearer ..."). */
export function parseTokenFile(text: string): string | null {
  const t = text.trim();
  try { const j = JSON.parse(t); if (typeof j?.ingest === 'string' && j.ingest) return j.ingest; } catch { /* not JSON */ }
  const m = /^Authorization:\s*Bearer\s+(\S+)/im.exec(t);
  return m ? m[1]! : null;
}

export class Cortextrace {
  readonly agent: string;
  readonly failMode: 'closed' | 'open';
  private opts: ClientOptions;
  private fetchFn: typeof fetch;
  private conn: { url: string; token: string } | null = null;
  private buffer: Record<string, unknown>[] = [];
  private flushing: Promise<void> | null = null;
  private timer: ReturnType<typeof setTimeout> | null = null;
  /** events dropped because the buffer was full */
  dropped = 0;
  private sess: { id: string; token: string } | null = null;
  private ident: { privateKey: string } | null = null;

  constructor(opts: ClientOptions = {}) {
    const env = typeof process !== 'undefined' ? process.env : ({} as Record<string, string | undefined>);
    this.agent = opts.agent ?? env.CORTEXTRACE_AGENT ?? 'custom-agent';
    if (!AGENT_RE.test(this.agent)) throw new TypeError('agent must match [a-zA-Z0-9._-]{1,64}');
    this.failMode = opts.failMode ?? 'closed';
    this.opts = opts;
    const f = opts.fetch ?? globalThis.fetch;
    if (!f) throw new Error('no fetch available (Node 18+ required)');
    this.fetchFn = f.bind(globalThis);
  }

  private async connection(reload = false): Promise<{ url: string; token: string }> {
    if (this.conn && !reload) return this.conn;
    const env = typeof process !== 'undefined' ? process.env : ({} as Record<string, string | undefined>);
    let url = this.opts.url ?? env.CORTEXTRACE_URL;
    let token = this.opts.tokenFromEnv ? env.CORTEXTRACE_TOKEN ?? null : null;
    if (!url || !token) {
      const d = await nodeDiscovery(this.opts.dataDir);
      url ??= `http://127.0.0.1:${d.port}`;
      if (!token) {
        const file = this.opts.tokenFile ?? env.CORTEXTRACE_TOKEN_FILE ?? d.join(d.dir, 'tokens.json');
        try { token = parseTokenFile(d.read(file)); } catch { token = null; }
        if (!token) throw new Error('no Cortextrace token file found (is Cortextrace running?)');
      }
    }
    this.conn = { url: url.replace(/\/+$/, ''), token };
    return this.conn;
  }

  /** POST with the bearer token; re-reads the token file once on 401 (tokens rotate on every engine launch). */
  private async post(path: string, body: unknown, timeoutMs: number, signal?: AbortSignal): Promise<Response> {
    for (let attempt = 0; ; attempt++) {
      const c = await this.connection(attempt > 0);
      const timeout = AbortSignal.timeout(timeoutMs);
      const res = await this.fetchFn(`${c.url}${path}`, {
        method: 'POST', headers: { 'content-type': 'application/json', authorization: `Bearer ${c.token}` }, body: JSON.stringify(body),
        signal: signal ? anySignal([signal, timeout]) : timeout,
      });
      if (res.status !== 401 || attempt > 0) return res;
    }
  }

  // ---------- events ----------
  /** Buffers one event (v1 agent types only). Never throws for delivery problems; see flush(). */
  event(type: AgentEventType, payload: Record<string, unknown> = {}, extra: EventExtra = {}): void {
    if (!(AGENT_EVENT_TYPES as readonly string[]).includes(type)) throw new TypeError(`${type} is not an agent event type (v2 types are engine-assigned)`);
    const e: Record<string, unknown> = { event_type: type, agent_type: this.agent, timestamp: Date.now(), payload };
    if (this.opts.eventVersion !== 1) e.event_version = 2;
    if (this.opts.agentVersion) e.agent_version = this.opts.agentVersion;
    if (this.opts.sessionId) e.session_id = this.opts.sessionId;
    for (const k of EVENT_EXTRA_KEYS) if (extra[k] !== undefined) e[k] = extra[k];
    this.buffer.push(e);
    const max = this.opts.maxBuffer ?? 10_000;
    if (this.buffer.length > max) { this.dropped += this.buffer.length - max; this.buffer.splice(0, this.buffer.length - max); }
    const delay = this.opts.flushIntervalMs ?? 1000;
    if (delay > 0 && !this.timer) {
      this.timer = setTimeout(() => { this.timer = null; void this.flush(); }, delay);
      (this.timer as { unref?: () => void }).unref?.();
    }
  }

  /** Sends buffered events. Events stay buffered when Cortextrace is unreachable. Call it at the end of a serverless handler. */
  flush(): Promise<void> {
    this.flushing ??= this.drain().finally(() => { this.flushing = null; });
    return this.flushing;
  }

  /** Loads the workload key from identityFile, registering the agent on first use. */
  private async identity(): Promise<{ privateKey: string }> {
    if (this.ident) return this.ident;
    const fs = await import('node:fs');
    const file = this.opts.identityFile!;
    let saved: { agent_type?: string; private_key?: string } | null = null;
    try { saved = JSON.parse(fs.readFileSync(file, 'utf8')); } catch { /* not registered yet */ }
    if (!saved) {
      const res = await this.post('/api/v2/sdk/register', { agent_type: this.agent }, this.opts.requestTimeoutMs ?? 5000);
      if (!res.ok) throw new Error(`workload registration refused: HTTP ${res.status}`);
      const k = (await res.json()) as { public_key: string; private_key: string };
      // 'wx': a second process that registered first wins; this one then fails closed instead of overwriting the key
      fs.writeFileSync(file, JSON.stringify({ agent_type: this.agent, public_key: k.public_key, private_key: k.private_key }), { mode: 0o600, flag: 'wx' });
      saved = { agent_type: this.agent, private_key: k.private_key };
    }
    if (saved.agent_type !== this.agent || !saved.private_key) throw new Error(`identity file does not belong to ${this.agent}`);
    return (this.ident = { privateKey: saved.private_key });
  }

  /** Posts one batch: plain, or signed over the exact text of the events when this agent has a workload identity. */
  private async sendBatch(batch: Record<string, unknown>[]): Promise<Response> {
    const timeout = this.opts.requestTimeoutMs ?? 5000;
    if (!this.opts.identityFile) return this.post('/api/v2/events', batch, timeout);
    const { sign, createPrivateKey } = await import('node:crypto');
    const id = await this.identity();
    const events_json = JSON.stringify(batch);
    const signature = sign(null, Buffer.from(`${this.agent}\n${events_json}`, 'utf8'), createPrivateKey({ key: Buffer.from(id.privateKey, 'base64'), format: 'der', type: 'pkcs8' })).toString('base64');
    return this.post('/api/v2/sdk/events', { agent_type: this.agent, events_json, signature }, timeout);
  }

  private async drain() {
    while (this.buffer.length) {
      // Taken out before sending: event() may append or drop the oldest while the request is in flight.
      const batch = this.buffer.splice(0, BATCH);
      let res: Response;
      try { res = await this.sendBatch(batch); } catch (e) {
        this.buffer.unshift(...batch);
        const max = this.opts.maxBuffer ?? 10_000;
        if (this.buffer.length > max) { this.dropped += this.buffer.length - max; this.buffer.splice(0, this.buffer.length - max); }
        this.opts.onError?.(`events not delivered (${(e as Error).name}); ${this.buffer.length} buffered`);
        return;
      }
      if (!res.ok) this.opts.onError?.(`engine refused ${batch.length} events: HTTP ${res.status}`);
      await res.body?.cancel().catch(() => {});
    }
  }

  get buffered() { return this.buffer.length; }

  // ---------- gate ----------
  /** Resolves only on allow. Throws ActionDenied on deny, v1 ask, cancel, and when unreachable for risky kinds (fail closed). */
  async guard(action: GuardAction, opts: GuardOptions = {}): Promise<GuardResult> {
    if (!(ACTION_KINDS as readonly string[]).includes(action.kind)) throw new TypeError(`unknown action kind ${action.kind}`);
    const failMode = opts.fail_mode ?? this.failMode;
    const risky = !READ_ONLY_KINDS.includes(action.kind);
    const req = {
      kind: action.kind, target: action.target, arguments: action.arguments ?? {}, agent_type: action.agent_type ?? this.agent,
      session_id: action.session_id ?? this.opts.sessionId ?? null, workspace: action.workspace ?? null, tool_name: action.tool_name ?? null,
    };
    let result: GateResult | null = null;
    let why = 'unreachable';
    try {
      const res = await this.post('/api/v2/gate/decide', req, this.opts.guardTimeoutMs ?? 135_000, opts.signal);
      const body = await res.json().catch(() => null) as any;
      if (res.status === 200 && body && ['allow', 'ask', 'deny'].includes(body.decision)) result = body as GateResult;
      else if (res.status === 422) throw new ActionDenied(null, `invalid action: ${body?.error?.message ?? 'refused by the engine'}`);
      else why = `HTTP ${res.status}`;
    } catch (e) {
      if (e instanceof ActionDenied) throw e;
      if (opts.signal?.aborted) throw new ActionDenied(null, 'cancelled while waiting for a decision');
      why = (e as Error).name === 'TimeoutError' ? 'timed out' : 'unreachable';
    }
    const out = guardOutcome(result, failMode, risky);
    if (out.allowed) {
      if (out.failed_open) this.event('warning', { sdk: 'guard_failed_open', kind: action.kind, fail_mode: failMode, cause: why });
      return { allowed: true, result, failed_open: out.failed_open };
    }
    throw new ActionDenied(result, result
      ? (result.decision === 'ask' ? `approval required (${result.reason || 'policy asks'}); an SDK cannot prompt, so this is a deny` : result.reason || `denied by ${result.decided_by}`)
      : `Cortextrace ${why}: risky actions fail closed`);
  }

  // ---------- broker and untrusted content ----------
  /** Egress session rooted at this process: the secrets broker only answers a caller whose pid is in a session's process tree. */
  private async brokerSession(fresh = false): Promise<string> {
    if (this.sess && !fresh) return this.sess.token;
    const res = await this.post('/api/v2/egress/sessions', { agent_type: this.agent, root_pid: process.pid }, this.opts.requestTimeoutMs ?? 5000);
    const body = await res.json().catch(() => null) as any;
    if (res.status !== 200 || typeof body?.token !== 'string') throw new SecretDenied(`no broker session: HTTP ${res.status}`);
    this.sess = { id: String(body.session_id), token: body.token };
    return body.token;
  }

  /**
   * Short-lived lease from the engine's secrets broker (item 5); `ref` is a broker reference id. Gated as a secret_request.
   * Throws SecretDenied on any failure (fail closed); the value is never logged or audited.
   */
  async secret(ref: string, purpose: string): Promise<Secret> {
    let res: Response;
    try {
      for (let attempt = 0; ; attempt++) {
        res = await this.post('/api/v2/broker/request', { session_token: await this.brokerSession(attempt > 0), caller_pid: process.pid, ref_id: ref, purpose, delivery: 'sdk' }, this.opts.guardTimeoutMs ?? 135_000);
        if (res.status !== 401 || attempt > 0) break;
      }
    } catch (e) {
      if (e instanceof SecretDenied) throw e;
      throw new SecretDenied(`secret ${ref} unavailable: Cortextrace ${(e as Error).name === 'TimeoutError' ? 'timed out' : 'unreachable'}`);
    }
    const body = await res.json().catch(() => null) as any;
    if (res.status !== 200 || !body || typeof body.value !== 'string') throw new SecretDenied(`secret ${ref} refused: ${(res.status !== 200 && body?.error?.message) || `HTTP ${res.status}`}`);
    return new Secret(ref, body.value, String(body.token_id), Number(body.ttl_s), Number(body.expires_at));
  }

  /**
   * Scans text as untrusted content with the engine's prompt-injection scanner (item 14) and returns a verdict:
   * block = tainting score or hidden characters, suspicious = any other finding, clean = none. Throws ScanFailed when there is none.
   */
  async scanUntrusted(text: string, source: string): Promise<ScanVerdict> {
    let res: Response;
    try {
      res = await this.post('/api/v2/injection/scan', { text, source_type: 'other', source_ref: source.slice(0, 1024), agent_type: this.agent, ...(this.opts.sessionId ? { session_id: this.opts.sessionId } : {}) }, this.opts.requestTimeoutMs ?? 5000);
    } catch (e) {
      throw new ScanFailed(`scan unavailable: Cortextrace ${(e as Error).name === 'TimeoutError' ? 'timed out' : 'unreachable'}`);
    }
    const body = await res.json().catch(() => null) as any;
    if (res.status !== 200 || !body || typeof body.score !== 'number' || !Array.isArray(body.detectors)) throw new ScanFailed(`scan refused: HTTP ${res.status}`);
    const found = body.detectors.map(String) as string[];
    const block = !!body.tainted || found.some((d) => d.startsWith('invisible:') || d.startsWith('hidden_html:'));
    const { createHash } = await import('node:crypto');
    return {
      verdict: block ? 'block' : found.length || body.score > 0 ? 'suspicious' : 'clean', trust: 'untrusted', source,
      findings: found.map((d) => ({ rule_id: d, name: d, severity: block ? 'HIGH' : 'MEDIUM', confidence: Math.min(1, body.score / 100) })),
      score: body.score, tainted: !!body.tainted, sha256: createHash('sha256').update(text).digest('hex'), length: text.length,
    };
  }

  /** Calling code that proceeds despite a denial must say so: this records the override as a policy_violation event. */
  recordOverride(denied: ActionDenied, reason: string) {
    if (!reason.trim()) throw new TypeError('an override needs a reason');
    this.event('policy_violation', { sdk: 'guard_overridden', decision_id: denied.result?.decision_id ?? null, reason: reason.slice(0, 1000) }, { severity: 'HIGH' });
  }

  /** Wraps a tool function: every call is guarded first and recorded (tool_call, then tool_result). */
  tool<A extends unknown[], R>(name: string, fn: (...args: A) => R | Promise<R>, toAction: (...args: A) => GuardAction, opts: GuardOptions = {}): (...args: A) => Promise<R> {
    return async (...args: A) => {
      const action = { tool_name: name, ...toAction(...args) };
      this.event('tool_call', { tool_name: name, gate_action: action.kind });
      const started = Date.now();
      await this.guard(action, opts);
      try {
        const r = await fn(...args);
        this.event('tool_result', { tool_name: name, success: true }, { duration_ms: Date.now() - started });
        return r;
      } catch (e) {
        this.event('tool_result', { tool_name: name, success: false }, { duration_ms: Date.now() - started });
        throw e;
      }
    };
  }

  // ---------- OpenTelemetry ----------
  /** Sends OTLP/HTTP JSON spans (see genAiSpan) to the engine's authenticated OTLP route. */
  async exportSpans(spans: OtlpSpan[]): Promise<boolean> {
    const body = { resourceSpans: [{ resource: { attributes: [kv('service.name', this.agent)] }, scopeSpans: [{ scope: { name: '@cortextrace/sdk' }, spans }] }] };
    try {
      const res = await this.post('/otlp/v1/traces', body, this.opts.requestTimeoutMs ?? 5000);
      await res.body?.cancel().catch(() => {});
      return res.ok;
    } catch { return false; }
  }

  async close() {
    if (this.timer) { clearTimeout(this.timer); this.timer = null; }
    await this.flush();
    const s = this.sess;
    this.sess = null;
    // ends the broker session: leases issued to this client are revoked (item 5, revocation at session end)
    if (s) await this.post(`/api/v2/egress/sessions/${s.id}/close`, { token: s.token }, this.opts.requestTimeoutMs ?? 5000).then((r) => r.body?.cancel(), () => {});
  }
}

function anySignal(signals: AbortSignal[]): AbortSignal {
  const any = (AbortSignal as unknown as { any?: (s: AbortSignal[]) => AbortSignal }).any;
  if (any) return any(signals);
  const ac = new AbortController(); // Node 18.x before AbortSignal.any
  for (const s of signals) { if (s.aborted) ac.abort(s.reason); else s.addEventListener('abort', () => ac.abort(s.reason), { once: true }); }
  return ac.signal;
}

// ---------- OTLP helpers (OpenTelemetry GenAI semantic conventions) ----------
export interface OtlpSpan { traceId: string; spanId: string; parentSpanId?: string; name: string; kind: number; startTimeUnixNano: string; endTimeUnixNano: string; attributes: unknown[]; status: { code: number } }
const kv = (key: string, v: string | number | boolean) => ({ key, value: typeof v === 'number' ? (Number.isInteger(v) ? { intValue: String(v) } : { doubleValue: v }) : typeof v === 'boolean' ? { boolValue: v } : { stringValue: v } });
const hex = (bytes: number) => Array.from(crypto.getRandomValues(new Uint8Array(bytes)), (b) => b.toString(16).padStart(2, '0')).join('');

export interface GenAiSpanInput {
  operation: 'chat' | 'execute_tool' | 'invoke_agent' | 'embeddings' | string;
  system?: string; model?: string; tool?: string; conversationId?: string; inputTokens?: number; outputTokens?: number;
  start: number; end: number; error?: boolean; traceId?: string; parentSpanId?: string;
}
/** Builds one span with gen_ai.* attributes; the engine maps tool spans to tool events and model spans to response_metadata. */
export function genAiSpan(s: GenAiSpanInput): OtlpSpan {
  const a: unknown[] = [kv('gen_ai.operation.name', s.operation)];
  if (s.system) a.push(kv('gen_ai.system', s.system));
  if (s.model) a.push(kv('gen_ai.request.model', s.model));
  if (s.tool) a.push(kv('gen_ai.tool.name', s.tool));
  if (s.conversationId) a.push(kv('gen_ai.conversation.id', s.conversationId));
  if (s.inputTokens != null) a.push(kv('gen_ai.usage.input_tokens', s.inputTokens));
  if (s.outputTokens != null) a.push(kv('gen_ai.usage.output_tokens', s.outputTokens));
  return {
    traceId: s.traceId ?? hex(16), spanId: hex(8), ...(s.parentSpanId ? { parentSpanId: s.parentSpanId } : {}),
    name: s.tool ? `${s.operation} ${s.tool}` : `${s.operation}${s.model ? ` ${s.model}` : ''}`, kind: 1,
    startTimeUnixNano: `${BigInt(s.start) * 1_000_000n}`, endTimeUnixNano: `${BigInt(s.end) * 1_000_000n}`, attributes: a, status: { code: s.error ? 2 : 0 },
  };
}
/** W3C traceparent header for propagating the trace to downstream calls. */
export const traceparent = (traceId: string, spanId: string) => `00-${traceId}-${spanId}-01`;

export * from './integrations.ts';
