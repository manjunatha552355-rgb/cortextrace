import { createServer, type IncomingMessage, type Server, type ServerResponse } from 'node:http';
import { randomUUID, timingSafeEqual } from 'node:crypto';
import { userInfo } from 'node:os';
import { gunzip, inflate as inflateFn } from 'node:zlib';
import { promisify } from 'node:util';
import { z } from 'zod';
import { HttpError, VERSION, type Engine } from '../core/engine.ts';
import { SEVERITIES, EVENT_TYPES, AGENT_EVENT_TYPES, DATA_CLASSES, DECISIONS, type EventType } from '../core/schema.ts';
import { OPENAPI } from './openapi.ts';
import { ChangeRefused } from '../core/config.ts';
import { issueSecret, scanUntrusted, MAX_SCAN_CHARS } from '../core/sdk-broker.ts';

/**
 * Routers by trust (item 34):
 *  - meta:    health and the OpenAPI document, no auth
 *  - ingest:  hooks, JSON events, OTLP. Ingest token. Can only submit telemetry.
 *  - read:    GET-only views for headless and CLI users. API token. Off with api.read_enabled=false.
 *  - control: state-changing actions. Only on the user-only socket, only in a headless engine, only with the per-run
 *             control token. The desktop app's control path is Electron IPC and never touches HTTP.
 */
type Router = 'meta' | 'ingest' | 'read' | 'control';

interface Route {
  method: 'GET' | 'POST';
  pattern: RegExp;
  router: Router;
  maxBody?: number;
  /** accepts gzip / deflate bodies (OTLP exporters compress) */
  otlp?: boolean;
  /** may return a promise (held gate decisions); `signal` aborts when the client disconnects */
  handler: (ctx: { engine: Engine; params: string[]; query: URLSearchParams; body: unknown; signal: AbortSignal }) => unknown;
}

const MB = 1024 * 1024;
/** Decompressed OTLP bodies are capped separately from the wire size: an 8 MB gzip body can expand far beyond memory (zip bomb). */
export const OTLP_MAX_WIRE = 8 * MB;
export const OTLP_MAX_DECOMPRESSED = 32 * MB;

const intParam = (q: URLSearchParams, k: string) => {
  const v = q.get(k);
  if (v == null || v === '') return undefined;
  const n = Number(v);
  if (!Number.isFinite(n)) throw new HttpError(400, `${k} must be a number`);
  return n;
};

const eventQuery = (q: URLSearchParams) => {
  const sev = q.get('min_severity');
  if (sev && !(SEVERITIES as readonly string[]).includes(sev)) throw new HttpError(400, 'invalid min_severity');
  const types = q.get('types')?.split(',').filter(Boolean);
  if (types?.some((t) => !(EVENT_TYPES as readonly string[]).includes(t))) throw new HttpError(400, 'invalid types');
  return {
    from: intParam(q, 'from'), to: intParam(q, 'to'), agent_id: q.get('agent_id') ?? undefined, session_id: q.get('session_id') ?? undefined,
    types, min_severity: (sev ?? undefined) as any, search: q.get('search')?.slice(0, 200) ?? undefined,
    limit: intParam(q, 'limit'), offset: intParam(q, 'offset'), order: q.get('order') === 'asc' ? 'asc' as const : 'desc' as const,
  };
};

// Accepts v1 and v2 shapes. The v2 identity, decision, classification and attack fields are tolerated so v2 SDKs
// validate, but they are engine-assigned: a client can never claim `decision: allow` or another tenant.
export const apiEventSchema = z.object({
  event_version: z.union([z.literal(1), z.literal(2)]).optional(),
  // v2 event types are engine-assigned (contract C-3): an agent cannot forge a gate decision, consent or device action.
  event_type: z.enum(AGENT_EVENT_TYPES as [EventType, ...EventType[]], { message: 'not an agent event type (v2 types are engine-assigned)' }),
  agent_type: z.string().min(1).max(64).regex(/^[a-zA-Z0-9._-]+$/),
  agent_version: z.string().max(64).optional(),
  session_id: z.string().max(200).optional(),
  workspace: z.string().max(1024).optional(),
  timestamp: z.number().int().positive().optional(),
  duration_ms: z.number().nonnegative().optional(),
  severity: z.enum(SEVERITIES).optional(),
  process_id: z.number().int().optional(),
  correlation_id: z.string().max(200).optional(),
  trace_id: z.string().max(64).optional(),
  span_id: z.string().max(32).optional(),
  parent_span_id: z.string().max(32).optional(),
  source: z.enum(['api', 'synthetic']).optional(),
  payload: z.record(z.string(), z.unknown()).optional(),
  tenant_id: z.string().max(128).nullable().optional(),
  device_id: z.string().max(128).nullable().optional(),
  user_id: z.string().max(200).nullable().optional(),
  classification: z.enum(DATA_CLASSES).nullable().optional(),
  decision: z.enum(DECISIONS).optional(),
  attack: z.array(z.string().max(32)).max(32).optional(),
});

/** A refused weakening change is the caller's problem (403 / 422), never an internal error. Works for sync and async handlers. */
function refusal<T>(fn: () => T): T {
  const map = (e: unknown) => (e instanceof ChangeRefused ? new HttpError(e.code === 'admin_required' ? 403 : 422, e.message) : e);
  try {
    const r = fn();
    return (r instanceof Promise ? r.catch((e) => { throw map(e); }) : r) as T;
  } catch (e) { throw map(e); }
}
const periodQuery = (q: URLSearchParams) => ({ from: intParam(q, 'from'), to: intParam(q, 'to') });
const controlBody = z.object({ reason: z.string().max(2000).optional() }).strict();
function cliActor(reason: string | null) {
  let user = 'local-user';
  try { user = userInfo().username; } catch { /* keep default */ }
  return { actor: { type: 'user' as const, id: user, role: 'admin', via: 'cli' }, reason };
}

/** `/api/v2/<path>` plus the v1 alias kept for 12 months (installed v0.1 hooks and scripts call /v1). */
const both = (path: string) => new RegExp(`^(?:/api/v2|/v1)${path}$`);

export const ROUTES: Route[] = [
  { method: 'GET', pattern: both('/health'), router: 'meta', handler: ({ engine }) => ({ ok: true, version: VERSION, paused: engine.cfg().monitoring.paused }) },
  { method: 'GET', pattern: both('/openapi\\.json'), router: 'meta', handler: () => OPENAPI },
  {
    method: 'POST', pattern: both('/hooks/([a-z0-9._-]{1,80})/([A-Za-z0-9_.-]{1,80})'), router: 'ingest', maxBody: MB,
    handler: async ({ engine, params, body, signal }) => {
      if (!body || typeof body !== 'object' || Array.isArray(body)) throw new HttpError(400, 'hook payload must be a JSON object');
      return (await engine.handleHook(params[0]!, params[1]!, body as Record<string, unknown>, signal)).response ?? undefined;
    },
  },
  {
    method: 'POST', pattern: both('/events'), router: 'ingest', maxBody: MB,
    handler: ({ engine, body }) => {
      const parsed = z.array(apiEventSchema).max(5000).safeParse(Array.isArray(body) ? body : [body]);
      if (!parsed.success) throw new HttpError(422, parsed.error.issues.slice(0, 5).map((i) => `${i.path.join('.')}: ${i.message}`).join('; '));
      return { accepted: engine.ingestApiEvents(parsed.data) };
    },
  },
  ...(['logs', 'traces', 'metrics'] as const).map((kind): Route => ({
    // OTLP keeps an 8 MB wire cap because exporters batch (decided, V2_OPEN_QUESTIONS Q2); 32 MB after decompression.
    method: 'POST', pattern: new RegExp(`^/otlp/v1/${kind}$`), router: 'ingest', maxBody: OTLP_MAX_WIRE, otlp: true,
    handler: ({ engine, body }) => { engine.handleOtlp(kind, body); return { partialSuccess: {} }; },
  })),
  { method: 'GET', pattern: both('/agents'), router: 'read', handler: ({ engine }) => engine.store.listAgents() },
  { method: 'GET', pattern: both('/sessions'), router: 'read', handler: ({ engine, query }) => engine.store.listSessions({ agent_id: query.get('agent_id') ?? undefined, active_since: intParam(query, 'active_since'), limit: intParam(query, 'limit') }) },
  {
    method: 'GET', pattern: both('/sessions/([^/]{1,200})'), router: 'read',
    handler: ({ engine, params }) => {
      const id = decodeURIComponent(params[0]!);
      const s = engine.store.getSession(id);
      if (!s) throw new HttpError(404, 'session not found', 'session_not_found');
      return { session: s, detections: engine.store.queryDetections({ session_id: id }) };
    },
  },
  { method: 'GET', pattern: both('/events'), router: 'read', handler: ({ engine, query }) => engine.store.queryEvents(eventQuery(query)) },
  { method: 'GET', pattern: both('/detections'), router: 'read', handler: ({ engine, query }) => engine.store.queryDetections({ from: intParam(query, 'from'), session_id: query.get('session_id') ?? undefined, agent_id: query.get('agent_id') ?? undefined, limit: intParam(query, 'limit') }) },
  { method: 'GET', pattern: both('/alerts'), router: 'read', handler: ({ engine, query }) => engine.store.listAlerts({ status: query.get('status') ?? undefined, from: intParam(query, 'from'), limit: intParam(query, 'limit') }) },
  { method: 'GET', pattern: both('/overview'), router: 'read', handler: ({ engine, query }) => { const to = intParam(query, 'to') ?? Date.now(); return engine.overview(intParam(query, 'from') ?? to - 3600_000, to); } },
  { method: 'GET', pattern: both('/system'), router: 'read', handler: ({ engine }) => engine.systemHealth() },
  // ---- gate (item 1): agents submit actions; they can never answer a held one (answers come only over IPC) ----
  {
    method: 'POST', pattern: /^\/api\/v2\/gate\/decide$/, router: 'ingest', maxBody: 64 * 1024,
    handler: async ({ engine, body, signal }) => engine.decideAction(body, signal),
  },
  // ---- SDK helpers (item 35): short-lived secret from the local broker (fails closed), untrusted-content scan ----
  { method: 'POST', pattern: /^\/api\/v2\/sdk\/secret$/, router: 'ingest', maxBody: 4096, handler: ({ engine, body }) => issueSecret(engine, body) },
  { method: 'POST', pattern: /^\/api\/v2\/sdk\/scan-untrusted$/, router: 'ingest', maxBody: MAX_SCAN_CHARS * 4 + 4096, handler: ({ engine, body }) => scanUntrusted(engine, body) },
  { method: 'GET', pattern: /^\/api\/v2\/gate\/decisions$/, router: 'read', handler: ({ engine, query }) => engine.gate.decisions({ cursor: intParam(query, 'cursor'), limit: intParam(query, 'limit'), session_id: query.get('session_id') ?? undefined, decision: query.get('decision') ?? undefined }) },
  { method: 'GET', pattern: /^\/api\/v2\/policies$/, router: 'read', handler: ({ engine }) => engine.policies.list() },
  // ---- egress (item 15): `cortextrace run` opens a proxy session for the child it launches ----
  {
    method: 'POST', pattern: /^\/api\/v2\/egress\/sessions$/, router: 'ingest', maxBody: 4096,
    handler: ({ engine, body }) => {
      const b = z.object({ agent_type: z.string().min(1).max(64) }).strict().safeParse(body ?? {});
      if (!b.success) throw new HttpError(422, 'body must be {"agent_type": "..."}');
      return engine.openProxySession(b.data.agent_type);
    },
  },
  {
    method: 'POST', pattern: /^\/api\/v2\/egress\/sessions\/([^/]{1,200})\/close$/, router: 'ingest', maxBody: 4096,
    handler: ({ engine, params, body }) => {
      const b = z.object({ token: z.string().min(32).max(128) }).strict().safeParse(body ?? {});
      if (!b.success) throw new HttpError(422, 'body must be {"token": "..."}');
      return engine.closeProxySession(decodeURIComponent(params[0]!), b.data.token);
    },
  },
  { method: 'GET', pattern: /^\/api\/v2\/egress\/learned$/, router: 'read', handler: ({ engine, query }) => engine.egress.learned(query.get('agent') ?? undefined) },
  // ---- compliance evidence (item 29) and rule marketplace (item 36): read views here; generating packs, installing and promoting are control actions ----
  { method: 'GET', pattern: /^\/api\/v2\/compliance\/frameworks$/, router: 'read', handler: ({ engine }) => ({ items: engine.compliance.frameworks(), tasks: engine.compliance.tasks() }) },
  { method: 'GET', pattern: /^\/api\/v2\/compliance\/packs$/, router: 'read', handler: ({ engine, query }) => ({ items: engine.compliance.packs(query.get('framework') ?? undefined) }) },
  { method: 'GET', pattern: /^\/api\/v2\/compliance\/packs\/(ep-[0-9a-f-]{36})$/, router: 'read', handler: ({ engine, params }) => { const p = engine.compliance.pack(params[0]!); return { ...p, verification: p.status === 'ready' ? engine.compliance.verify(p.pack_id) : null }; } },
  { method: 'GET', pattern: /^\/api\/v2\/compliance\/packs\/(ep-[0-9a-f-]{36})\/download$/, router: 'read', handler: ({ engine, params }) => engine.compliance.bundle(params[0]!) },
  { method: 'GET', pattern: /^\/api\/v2\/compliance\/([a-z0-9_]{2,32})\/status$/, router: 'read', handler: async ({ engine, params, query }) => { const p = periodQuery(query); return { ...(await engine.compliance.status(params[0]!, p.from, p.to)), trend: engine.compliance.trend(params[0]!, 30) }; } },
  { method: 'GET', pattern: /^\/api\/v2\/marketplace\/items$/, router: 'read', handler: ({ engine, query }) => ({ ...engine.marketplace.catalog({ search: query.get('search') ?? undefined, type: query.get('type') ?? undefined }), installed: engine.marketplace.items(), trusted_keys: engine.marketplace.trustedKeys().map((k) => ({ key_id: k.key_id, label: k.label, pinned: k.pinned })) }) },
  { method: 'GET', pattern: /^\/api\/v2\/marketplace\/items\/([a-z0-9._-]{1,120})$/, router: 'read', handler: ({ engine, params }) => engine.marketplace.item(params[0]!) },
  // ---- control router (headless socket only): kill and policy apply ----
  {
    method: 'POST', pattern: /^\/api\/v2\/control\/compliance\/([a-z0-9_]{2,32})\/packs$/, router: 'control', maxBody: 16 * 1024,
    handler: ({ engine, params, body }) => {
      const b = z.object({ from: z.number().int().positive(), to: z.number().int().positive(), mode: z.enum(['summary', 'full']).default('summary'), identify_users: z.boolean().optional(), reason: z.string().max(2000).optional() }).strict().safeParse(body ?? {});
      if (!b.success) throw new HttpError(422, 'body must be {"from": ms, "to": ms, "mode"?: "summary"|"full", "identify_users"?: boolean, "reason"?: string}');
      return refusal(() => engine.compliance.generate(params[0]!, { from: b.data.from, to: b.data.to, mode: b.data.mode, identify_users: b.data.identify_users }, cliActor(b.data.reason ?? null)));
    },
  },
  {
    method: 'POST', pattern: /^\/api\/v2\/control\/marketplace\/refresh$/, router: 'control', maxBody: 4096,
    handler: ({ engine }) => engine.marketplace.refresh(),
  },
  {
    // spec: POST /v2/marketplace/items/{id}/install; it is a control action, so it lives on the control router
    method: 'POST', pattern: /^\/api\/v2\/control\/marketplace\/items\/([a-z0-9-]{2,24})\/install$/, router: 'control', maxBody: 3 * MB,
    handler: ({ engine, params, body }) => {
      const b = z.object({ pack_file: z.string().max(2 * MB).optional(), reason: z.string().max(2000).optional() }).strict().safeParse(body ?? {});
      if (!b.success) throw new HttpError(422, 'body must be {"pack_file"?: "<signed pack file text>", "reason"?: string}');
      const ctx = cliActor(b.data.reason ?? null);
      const file = b.data.pack_file;
      return refusal(() => (file ? engine.marketplace.install(file, ctx) : engine.marketplace.installFromIndex(params[0]!, ctx)));
    },
  },
  {
    method: 'POST', pattern: /^\/api\/v2\/control\/marketplace\/items\/([a-z0-9._-]{1,120})\/(promote|uninstall)$/, router: 'control', maxBody: 16 * 1024,
    handler: ({ engine, params, body }) => {
      const b = controlBody.safeParse(body ?? {});
      if (!b.success) throw new HttpError(422, 'body must be {"reason"?: string}');
      const ctx = cliActor(b.data.reason ?? null);
      return refusal(() => (params[1] === 'promote' ? engine.marketplace.promote(params[0]!, ctx) : engine.marketplace.uninstall(params[0]!, ctx)));
    },
  },
  {
    method: 'POST', pattern: /^\/api\/v2\/control\/sessions\/([^/]{1,200})\/kill$/, router: 'control', maxBody: 16 * 1024,
    handler: async ({ engine, params, body }) => {
      const b = z.object({ reason: z.string().min(1).max(2000) }).strict().safeParse(body ?? {});
      if (!b.success) throw new HttpError(422, 'body must be {"reason": "..."} (a reason is required)');
      return engine.killSession(decodeURIComponent(params[0]!), cliActor(b.data.reason));
    },
  },
  {
    method: 'POST', pattern: /^\/api\/v2\/control\/policies\/apply$/, router: 'control', maxBody: 256 * 1024,
    handler: ({ engine, body }) => {
      const b = z.object({ yaml: z.string().min(1).max(256 * 1024), comment: z.string().min(1).max(2000), reason: z.string().max(2000).optional() }).strict().safeParse(body ?? {});
      if (!b.success) throw new HttpError(422, 'body must be {"yaml": "...", "comment": "...", "reason"?: "..."}');
      return engine.savePolicies(b.data.yaml, b.data.comment, cliActor(b.data.reason ?? null));
    },
  },
  {
    method: 'POST', pattern: /^\/api\/v2\/control\/alerts\/([0-9a-f-]{36})\/(acknowledge|reopen)$/, router: 'control', maxBody: 16 * 1024,
    handler: ({ engine, params, body }) => {
      const b = controlBody.safeParse(body ?? {});
      if (!b.success) throw new HttpError(422, 'body must be {"reason"?: string}');
      let user = 'local-user';
      try { user = userInfo().username; } catch { /* keep default */ }
      engine.setAlertStatus(params[0]!, params[1] === 'acknowledge' ? 'acknowledged' : 'open', {
        actor: { type: 'user', id: user, role: 'admin', via: 'cli' }, reason: b.data.reason ?? null,
      });
      return { ok: true };
    },
  },
];

/** v0.1 control routes. Removed from HTTP; kept as 410 so old scripts get a clear answer. */
const GONE = /^\/v1\/alerts\/[^/]+\/(acknowledge|reopen)$/;

export class RateLimiter {
  private buckets = new Map<string, { tokens: number; at: number }>();
  private perSec: () => number;
  constructor(perSec: () => number) { this.perSec = perSec; }
  take(key: string) {
    const now = Date.now();
    const rate = this.perSec();
    const b = this.buckets.get(key) ?? { tokens: rate * 2, at: now };
    b.tokens = Math.min(rate * 2, b.tokens + ((now - b.at) / 1000) * rate);
    b.at = now;
    if (b.tokens < 1) { this.buckets.set(key, b); return false; }
    b.tokens -= 1;
    this.buckets.set(key, b);
    return true;
  }
}

const safeEq = (a: string, b: string) => {
  const x = Buffer.from(a);
  const y = Buffer.from(b);
  return x.length === y.length && timingSafeEqual(x, y);
};

function send(res: ServerResponse, status: number, body?: unknown) {
  if (body === undefined) {
    res.writeHead(status === 200 ? 204 : status, { 'cache-control': 'no-store' });
    res.end();
    return;
  }
  const text = JSON.stringify(body);
  res.writeHead(status, { 'content-type': 'application/json; charset=utf-8', 'cache-control': 'no-store', 'x-content-type-options': 'nosniff' });
  res.end(text);
}

const inflate = { gzip: promisify(gunzip), deflate: promisify(inflateFn) } as const;

/**
 * Reads a JSON body. `max` caps the bytes on the wire. Content-Encoding is accepted only when `decompress` is given
 * (OTLP); its output is capped at `decompress.max`, and anything beyond either cap is a 413.
 */
function readBody(req: IncomingMessage, max: number, decompress?: { max: number }): Promise<unknown> {
  const encoding = String(req.headers['content-encoding'] ?? 'identity').trim().toLowerCase();
  if (encoding !== 'identity' && (!decompress || !(encoding in inflate))) {
    return Promise.reject(new HttpError(415, decompress ? 'content-encoding must be gzip, deflate or identity' : 'compressed bodies are only accepted on OTLP routes'));
  }
  return new Promise((resolve, reject) => {
    const chunks: Buffer[] = [];
    let size = 0;
    req.on('data', (c: Buffer) => {
      size += c.length;
      if (size > max) { reject(new HttpError(413, 'payload too large')); req.destroy(); return; }
      chunks.push(c);
    });
    req.on('end', async () => {
      if (!size) return resolve(undefined);
      let raw = Buffer.concat(chunks);
      if (encoding !== 'identity') {
        try {
          raw = await inflate[encoding as keyof typeof inflate](raw, { maxOutputLength: decompress!.max });
        } catch (e) {
          // zlib throws ERR_BUFFER_TOO_LARGE (RangeError) the moment output passes maxOutputLength; nothing larger is allocated.
          return reject((e as NodeJS.ErrnoException).code === 'ERR_BUFFER_TOO_LARGE' || e instanceof RangeError
            ? new HttpError(413, `decompressed body exceeds ${decompress!.max / MB} MB`)
            : new HttpError(400, `invalid ${encoding} body`));
        }
      }
      try { resolve(JSON.parse(raw.toString('utf8'))); } catch { reject(new HttpError(400, 'invalid JSON')); }
    });
    req.on('error', reject);
  });
}

const CODES: Record<number, string> = {
  400: 'bad_request', 401: 'unauthorized', 403: 'forbidden', 404: 'not_found', 410: 'gone', 413: 'payload_too_large',
  415: 'unsupported_media_type', 421: 'misdirected_request', 422: 'validation_failed', 429: 'rate_limited', 500: 'internal_error',
};
/** Rejections worth showing in Settings › Security: auth, origin, host and interface refusals. */
const SECURITY_STATUSES = new Set([401, 403, 410, 421, 429]);

export interface ListenOptions {
  /** TCP port for host-header checks; absent for the socket listener */
  port?: number;
  via?: 'tcp' | 'socket';
  /** When true, OTLP paths at the root (/v1/logs etc.) are accepted without a token: used for the dedicated OTLP port. */
  otlpOpen?: boolean;
  /** per-run control token; only passed for the socket listener of a headless engine */
  controlToken?: string | null;
}

/**
 * Security model:
 *  - TCP binds to 127.0.0.1 only; the socket / named pipe lives where only this user can reach it (and still needs a token)
 *  - rejects any request carrying an Origin header, and on TCP a foreign Host header (blocks browser CSRF and DNS rebinding)
 *  - requires application/json for all bodies (forces CORS preflight, which is never granted)
 *  - bearer tokens compared in constant time: ingest (write-only), api (read), control (socket, headless only)
 *  - per-client token-bucket rate limiting and body size caps
 */
export function createApiServer(engine: Engine, opts: ListenOptions): Server {
  const limiter = new RateLimiter(() => engine.cfg().api.rate_limit_per_sec);
  const via = opts.via ?? 'tcp';
  return createServer(async (req, res) => {
    const started = performance.now();
    const requestId = randomUUID();
    const url = new URL(req.url ?? '/', 'http://127.0.0.1');
    const v2 = url.pathname.startsWith('/api/v2/');
    try {
      if (via === 'tcp') {
        const host = req.headers.host ?? '';
        if (!new RegExp(`^(127\\.0\\.0\\.1|localhost|\\[::1\\]):${opts.port}$`).test(host)) throw new HttpError(421, 'invalid host');
      }
      if (req.headers.origin || req.headers['sec-fetch-site'] === 'cross-site') throw new HttpError(403, 'browser origins are not allowed');

      if (opts.otlpOpen) {
        const m = /^\/v1\/(logs|traces|metrics)$/.exec(url.pathname);
        if (req.method !== 'POST' || !m) throw new HttpError(404, 'OTLP receiver accepts POST /v1/logs, /v1/traces, /v1/metrics');
        if (!String(req.headers['content-type']).startsWith('application/json')) throw new HttpError(415, 'only OTLP/HTTP JSON is supported; set protocol to http/json');
        if (!limiter.take('otlp')) throw new HttpError(429, 'rate limited');
        const body = await readBody(req, OTLP_MAX_WIRE, { max: OTLP_MAX_DECOMPRESSED });
        engine.handleOtlp(m[1] as 'logs' | 'traces' | 'metrics', body);
        engine.metrics.inc('api.otlp_requests');
        return send(res, 200, { partialSuccess: {} });
      }

      if (req.method === 'POST' && GONE.test(url.pathname)) {
        throw new HttpError(410, 'alert actions are not available over HTTP; use the desktop app, or "cortextrace alerts ack <id>" with a headless engine', 'control_not_over_http');
      }
      const route = ROUTES.find((r) => r.method === req.method && r.pattern.test(url.pathname));
      if (!route) throw new HttpError(404, 'not found');
      const params = route.pattern.exec(url.pathname)!.slice(1);

      if (route.router === 'control' && (via !== 'socket' || !opts.controlToken)) {
        throw new HttpError(403, via === 'tcp' ? 'the control API is never served over TCP' : 'the control API is only available while a headless engine runs', 'control_not_available');
      }
      if (route.router === 'read' && !engine.cfg().api.read_enabled) throw new HttpError(403, 'the read API is disabled (api.read_enabled=false)', 'read_api_disabled');

      let clientKey = 'anonymous';
      if (route.router !== 'meta') {
        const auth = req.headers.authorization ?? '';
        const token = auth.startsWith('Bearer ') ? auth.slice(7).trim() : '';
        const ok = !!token && (
          route.router === 'control' ? safeEq(token, opts.controlToken!)
            : route.router === 'read' ? safeEq(token, engine.tokens.api)
              : safeEq(token, engine.tokens.ingest) || safeEq(token, engine.tokens.api)
        );
        if (!ok) throw new HttpError(401, 'missing or invalid bearer token');
        clientKey = route.router;
      }
      if (!limiter.take(`${via}:${clientKey}`)) throw new HttpError(429, 'rate limited');

      let body: unknown;
      if (req.method === 'POST') {
        const ct = String(req.headers['content-type'] ?? '');
        if (!ct.startsWith('application/json')) throw new HttpError(415, 'content-type must be application/json');
        body = await readBody(req, route.maxBody ?? 64 * 1024, route.otlp ? { max: OTLP_MAX_DECOMPRESSED } : undefined);
      }
      // A client that disconnects while its gate decision is held (agent killed, hook timed out) aborts the hold.
      const ac = new AbortController();
      res.once('close', () => { if (!res.writableFinished) ac.abort(); });
      const result = await route.handler({ engine, params, query: url.searchParams, body, signal: ac.signal });
      engine.metrics.inc('api.requests');
      send(res, 200, result);
    } catch (e) {
      const status = e instanceof HttpError ? e.status : 500;
      const message = status === 500 ? 'internal error' : (e as Error).message;
      if (status === 500) engine.log.error('api', 'handler error', { error: (e as Error).message, request_id: requestId });
      if (SECURITY_STATUSES.has(status)) engine.noteRejected({ ts: Date.now(), via, method: req.method ?? '?', path: url.pathname.slice(0, 200), status, reason: message });
      engine.metrics.inc(`api.status_${status}`);
      const code = (e instanceof HttpError && e.code) || CODES[status] || 'error';
      if (!res.headersSent) send(res, status, v2 ? { error: { code, message, request_id: requestId } } : { error: message });
    } finally {
      engine.metrics.time('api.request', performance.now() - started);
    }
  });
}

export function listen(server: Server, port: number): Promise<void> {
  return new Promise((resolve, reject) => {
    server.once('error', reject);
    server.listen(port, '127.0.0.1', () => { server.off('error', reject); resolve(); });
  });
}

export function listenPath(server: Server, path: string): Promise<void> {
  return new Promise((resolve, reject) => {
    server.once('error', reject);
    server.listen(path, () => { server.off('error', reject); resolve(); });
  });
}
