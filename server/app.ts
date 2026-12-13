// Fleet server request pipeline (C-13 to C-19). Transport-agnostic: `handle()` takes a parsed request and returns a
// response, so the TLS listener (listen.ts) and the in-process simulator share exactly the same rules.
//
// Order: route match -> authentication (device mTLS / session token / API key) -> RBAC from the route table ->
// query + body validation (zod) -> idempotency -> handler inside one tenant transaction (RLS) -> response validation.
import { verifyIngestToken } from '../src/integrations/ci.ts';
import { randomUUID } from 'node:crypto';
import { gunzipSync, zstdDecompressSync } from 'node:zlib';
import { z } from 'zod';
import { FLEET_ROUTES, IDEMPOTENCY_KEY, INGEST_LIMITS, ROLES, API_KEY_SCOPES, type FleetRoute, type Role } from '../src/contracts/fleet.ts';
import type { AuditInput } from '../src/core/schema.ts';
import type { ConfigStore } from '../src/contracts/storage.ts';
import { Db, type Q } from './db.ts';
import { pgConfigStore } from './storage/pg-config-store.ts';
import { argon2idVerify, sha256 } from './crypto.ts';
import type { ServerConfig } from './config.ts';
import { ScimService, handleScim, scimError } from './scim.ts';
import { serveConsole } from './console-static.ts';
import { ClockSkewTracker, DuplicateCertDetector, hostOf, quarantineDevice } from './fleet-health.ts';

export interface Alert { severity: 'INFO' | 'MEDIUM' | 'HIGH' | 'CRITICAL'; title: string; detail: string; tenant_id?: string }

export class ApiError extends Error {
  readonly status: number;
  readonly code: string;
  constructor(status: number, code: string, message: string) { super(message); this.status = status; this.code = code; }
}
export const notFound = (what = 'not found') => new ApiError(404, 'not_found', what);

export interface Req { method: string; url: string; headers: Record<string, string | undefined>; body: Buffer; client_cert_fingerprint: string | null; client_cert_authorized: boolean; remote: string }
/** `stream`: a live response (SSE). The listener writes the headers, calls it with `push` and `end`, and runs the returned function when the client goes away. */
export type LiveStream = (push: (chunk: string) => void, end: () => void) => () => void;
export interface Res { status: number; headers: Record<string, string>; body: string; stream?: LiveStream }

export type Principal =
  | { kind: 'device'; tenant_id: string; device_id: string; fingerprint: string; id: string }
  | { kind: 'user'; tenant_id: string; user_id: string; roles: Role[]; groups: string[]; step_up_at: number | null; session_hash: string; id: string;
      /** null: every device; else only devices in these groups (device_group-scoped bindings) */
      device_groups: string[] | null; own_devices_only: boolean;
      /** custom-role permissions (route ops) added to the built-in roles, and ops removed by an explicit deny role */
      custom_ops: string[]; denied_ops: string[] }
  | { kind: 'api_key'; tenant_id: string; key_id: string; scopes: string[]; id: string; /** a CI job or pod (item 22): recorded as the user of its events */ workload?: string }
  | { kind: 'none'; tenant_id: ''; id: 'anonymous' };

export interface Ctx {
  route: FleetRoute; params: Record<string, string>; query: any; body: any; principal: Principal; request_id: string; req: Req;
  /** tenant-scoped query function (RLS) for the principal's tenant; '' for unauthenticated routes */
  q: Q; store: ConfigStore; app: FleetApp;
  audit(input: Omit<AuditInput, 'actor'> & { actor?: AuditInput['actor'] }): Promise<void>;
  /** for unauthenticated routes that discover their tenant (enrolment) */
  tx<T>(tenantId: string, fn: (q: Q, store: ConfigStore) => Promise<T>): Promise<T>;
  /** set by handlers that return a non-JSON body (ndjson, redirect) */
  raw?: { status: number; headers: Record<string, string>; body: string; stream?: LiveStream };
  /** run once the request's transaction has committed (live-feed publishes; never on rollback or idempotent replay) */
  afterCommit(fn: () => void): void;
}
const REPLY = Symbol('reply');
/** A handler result with an explicit status (otherwise the route's status applies). */
export const reply = (status: number, body: unknown) => ({ [REPLY]: true, status, body });
export type HandlerResult = unknown;
export type Handler = (ctx: Ctx) => Promise<HandlerResult>;

const compiled = FLEET_ROUTES.map((r) => ({
  r, re: new RegExp(`^${r.path.replace(/\{(\w+)\}/g, '(?<$1>[^/]+)')}$`),
}));
export function matchRoute(method: string, path: string) {
  let pathOnly = false;
  for (const c of compiled) {
    const m = c.re.exec(path);
    if (!m) continue;
    if (c.r.method !== method.toLowerCase()) { pathOnly = true; continue; }
    return { route: c.r, params: Object.fromEntries(Object.entries(m.groups ?? {}).map(([k, v]) => [k, decodeURIComponent(v)])) };
  }
  return pathOnly ? 'method' as const : null;
}

/** Which API key scope a route needs (API keys carry scopes, people carry roles). */
export function scopeFor(r: FleetRoute): (typeof API_KEY_SCOPES)[number] {
  if (r.op === 'ingestEvents') return 'ingest';
  if (r.op === 'exportAudit') return 'export';
  if (r.tag === 'policies' || r.tag === 'bundles') return r.method === 'get' ? 'read' : 'policies';
  if (r.tag === 'commands') return r.method === 'get' ? 'read' : 'commands';
  if (r.tag === 'approvals') return r.method === 'get' ? 'approvals' : 'admin';
  if (r.method === 'get' || ['query', 'verifyAudit'].includes(r.op)) return 'read';
  return 'admin';
}

const json = (status: number, body: unknown, rid: string, extra: Record<string, string> = {}): Res => ({
  status, body: body === null ? '' : JSON.stringify(body), headers: { 'content-type': 'application/json', 'x-request-id': rid, ...extra },
});
const errorRes = (e: ApiError, rid: string) => json(e.status, { error: { code: e.code, message: e.message.slice(0, 2000), request_id: rid } }, rid);

export interface AppOptions { db: Db; config: ServerConfig; now?: () => number; log?: (level: 'info' | 'warn' | 'error', msg: string, data?: Record<string, unknown>) => void }

export class FleetApp {
  readonly db: Db;
  readonly config: ServerConfig;
  readonly handlers: Partial<Record<string, Handler>> = {};
  /** extra state handlers share (CA, signing, watchers) */
  readonly services: Record<string, any> = {};
  /** run after authentication and validation but before the request's transaction opens (long-poll waits must not hold a connection) */
  readonly preflight: Record<string, (a: { principal: Principal; query: any }) => Promise<void>> = {};
  now: () => number;
  log: NonNullable<AppOptions['log']>;
  private deviceCache = new Map<string, { at: number; p: Principal | null; reason: string }>();
  private rate = new Map<string, { n: number; reset: number }>();
  /** alert sinks (email, chat, SIEM) register here; every alert is also a structured log line */
  readonly alertSinks: ((a: Alert) => void)[] = [];
  private dup = new DuplicateCertDetector();
  private skew = new ClockSkewTracker();
  alert(a: Alert) { this.log('warn', `alert: ${a.title}`, { severity: a.severity, detail: a.detail, tenant_id: a.tenant_id }); for (const s of this.alertSinks) { try { s(a); } catch { /* a broken sink must not break requests */ } } }
  metrics = { requests: 0, errors: 0, ingested: 0, by_op: new Map<string, number>() };

  constructor(o: AppOptions) {
    this.db = o.db;
    this.config = o.config;
    this.now = o.now ?? Date.now;
    this.log = o.log ?? ((level, msg, data) => { if (level !== 'info') process.stderr.write(`${JSON.stringify({ ts: new Date().toISOString(), level, msg, ...data })}\n`); });
  }

  register(handlers: Partial<Record<string, Handler>>) { Object.assign(this.handlers, handlers); }

  /** Device revocation must bite within 60 s on every node: auth lookups are cached for at most limits.device_auth_cache_s. */
  invalidateDevice(fingerprint?: string) { if (fingerprint) this.deviceCache.delete(fingerprint); else this.deviceCache.clear(); }

  rateLimit(key: string, perMinute: number) {
    const now = this.now();
    const b = this.rate.get(key);
    if (!b || b.reset <= now) { this.rate.set(key, { n: 1, reset: now + 60_000 }); return; }
    if (++b.n > perMinute) throw new ApiError(429, 'rate_limited', 'too many requests; retry later');
  }

  async handle(req: Req): Promise<Res> {
    const rid = randomUUID();
    this.metrics.requests++;
    try {
      const url = new URL(req.url, 'https://fleet.invalid');
      const page = serveConsole(this.config.console, req.method, url.pathname);
      if (page) return { ...page, headers: { 'x-request-id': rid, ...page.headers } };
      if (url.pathname.startsWith('/scim/v2/')) return await this.scim(req, url, rid);
      const m =matchRoute(req.method, url.pathname);
      if (m === 'method') throw new ApiError(405, 'bad_request', 'method not allowed');
      if (!m) throw notFound('no such route');
      const { route, params } = m;
      this.metrics.by_op.set(route.op, (this.metrics.by_op.get(route.op) ?? 0) + 1);
      const principal = await this.authenticate(req, route);
      this.authorize(route, principal);
      if (principal.kind === 'device') {
        const t = Number(req.headers['x-ct-time']);
        if (Number.isFinite(t) && t > 0) await this.skew.note(this.db, principal.tenant_id, principal.device_id, t, this.now(), this.config.limits.clock_skew_ms, (a) => this.alert({ ...a, severity: a.severity as Alert['severity'], tenant_id: principal.tenant_id })).catch(() => {});
      }
      const query = route.query ? parse(route.query, Object.fromEntries(url.searchParams)) : {};
      let body: unknown = undefined;
      const raw = route.method === 'get' || route.method === 'delete' ? Buffer.alloc(0) : decodeBody(req, route.op === 'ingestEvents');
      if (route.body) {
        let parsed: unknown;
        if (route.auth.includes('signed_callback')) parsed = {}; // a signature covers the bytes as sent (Slack sends a form): the handler passes them on unread
        else if (route.form) {
          if (!/^application\/x-www-form-urlencoded/i.test(req.headers['content-type'] ?? '')) throw new ApiError(415, 'unsupported_encoding', 'Content-Type must be application/x-www-form-urlencoded');
          parsed = Object.fromEntries(new URLSearchParams(raw.toString('utf8')));
        } else {
          try { parsed = raw.length ? JSON.parse(raw.toString('utf8')) : {}; } catch { throw new ApiError(400, 'bad_request', 'body is not valid JSON'); }
        }
        body = parse(route.body, parsed);
      }
      const key = req.headers['idempotency-key'];
      if (key !== undefined && !IDEMPOTENCY_KEY.test(key)) throw new ApiError(400, 'bad_request', 'Idempotency-Key must be 16..128 characters of [A-Za-z0-9_-]');
      if (route.idempotency === 'required' && !key) throw new ApiError(400, 'bad_request', 'Idempotency-Key header is required on this route');
      if (route.op === 'ingestEvents' && key !== (body as { batch_id: string }).batch_id) throw new ApiError(400, 'bad_request', 'Idempotency-Key must equal batch_id');
      const handler = this.handlers[route.op];
      if (!handler) throw new ApiError(503, 'unavailable', `${route.op} is not available in this build`);

      await this.preflight[route.op]?.({ principal, query });
      const committed: (() => void)[] = [];
      const run = (q: Q, tenant: string) => {
        const store = pgConfigStore(q, tenant);
        const ctx: Ctx = {
          route, params, query, body, principal, request_id: rid, req, q, store, app: this, afterCommit: (fn) => { committed.push(fn); },
          audit: async (i) => { await store.appendAudit({ actor: i.actor ?? actorOf(principal), request_id: rid, tenant_id: tenant, ...i }); },
          tx: (t, fn) => this.db.tx(t, (qq) => fn(qq, pgConfigStore(qq, t))),
        };
        return { ctx, go: () => handler(ctx) };
      };
      const tenant = principal.tenant_id;
      const out = await this.db.tx(tenant, async (q) => {
        const bodyHash = sha256(raw);
        if (key) {
          const prev = await q<{ body_sha256: string; status: number; response: unknown }>('SELECT body_sha256, status, response FROM idempotency WHERE principal = $1 AND key = $2 AND created_at > $3',
            [principal.id, key, this.now() - this.config.retention.idempotency_hours * 3600_000]);
          if (prev[0]) {
            if (prev[0].body_sha256 !== bodyHash) throw new ApiError(409, 'idempotency_conflict', 'this Idempotency-Key was used with a different body');
            return { status: prev[0].status, body: prev[0].response, replay: true, raw: undefined };
          }
        }
        const { ctx, go } = run(q, tenant);
        const r = await go();
        const shaped = r && typeof r === 'object' && REPLY in r ? { status: (r as unknown as { status: number }).status, body: (r as unknown as { body: unknown }).body } : { status: route.status ?? (route.response === null ? 204 : 200), body: r };
        if (route.response && typeof route.response === 'object' && shaped.status < 300) {
          const v = (route.response as z.ZodType).safeParse(shaped.body);
          if (!v.success) { this.log('error', 'response failed its schema', { op: route.op, issue: v.error.issues[0]?.message, path: v.error.issues[0]?.path.join('.') }); throw new ApiError(500, 'internal', 'internal error'); }
          shaped.body = v.data;
        }
        if (key && shaped.status < 300) {
          await q(`INSERT INTO idempotency (principal, key, body_sha256, status, response, created_at) VALUES ($1,$2,$3,$4,$5,$6)
            ON CONFLICT (tenant_id, principal, key) DO UPDATE SET body_sha256 = EXCLUDED.body_sha256, status = EXCLUDED.status, response = EXCLUDED.response, created_at = EXCLUDED.created_at`,
            [principal.id, key, bodyHash, shaped.status, shaped.body ?? null, this.now()]);
        }
        return { ...shaped, replay: false, raw: ctx.raw };
      });
      for (const fn of committed) { try { fn(); } catch { /* a broken subscriber must not fail a committed request */ } }
      if (out.raw) return { ...out.raw, headers: { 'x-request-id': rid, ...out.raw.headers } };
      return json(out.status, out.status === 204 ? null : out.body, rid, out.replay ? { 'idempotent-replay': 'true' } : {});
    } catch (e) {
      if (e instanceof ApiError) { if (e.status >= 500) this.metrics.errors++; return errorRes(e, rid); }
      if (e instanceof z.ZodError) return errorRes(new ApiError(422, 'validation_failed', e.issues.slice(0, 5).map((i) => `${i.path.join('.') || 'body'}: ${i.message}`).join('; ')), rid);
      const pgCode = (e as { code?: string }).code;
      if (pgCode === '23505') return errorRes(new ApiError(409, 'conflict', 'conflicting write; retry'), rid);
      this.metrics.errors++;
      // never echo internals (could carry values); the request id links the log line
      this.log('error', 'request failed', { request_id: rid, error: (e as Error).message.slice(0, 300) });
      return errorRes(new ApiError(500, 'internal', 'internal error'), rid);
    }
  }

  /** item 19: the identity provider's user and group sync. SCIM decides who is in which group, so only an owner's key may call it. */
  private async scim(req: Req, url: URL, rid: string): Promise<Res> {
    const r = await (async () => {
      const bearer = /^Bearer (ctk_\S+)$/.exec(req.headers.authorization ?? '')?.[1];
      if (!bearer) throw new ApiError(401, 'unauthenticated', 'an API key is required');
      const p = await this.authApiKey(bearer) as Extract<Principal, { kind: 'api_key' }>;
      if (!p.scopes.includes('admin')) throw new ApiError(403, 'forbidden', 'this API key needs the admin scope');
      const owner = await this.db.tx(p.tenant_id, async (q) => {
        const by = (await q<{ created_by: string; disabled: boolean | null }>('SELECT k.created_by, (SELECT disabled FROM users WHERE user_id = k.created_by) FROM api_keys k WHERE k.key_id = $1', [p.key_id]))[0];
        return by?.created_by === 'bootstrap' || (by?.disabled === false && (await bindingsFor(q, by.created_by, [])).roles.includes('owner'));
      });
      if (!owner) throw new ApiError(403, 'forbidden', 'the API key for SCIM must be created by an owner');
      let body: Record<string, unknown> = {};
      const raw = decodeBody(req, false);
      if (raw.length) try { body = JSON.parse(raw.toString('utf8')); } catch { throw new ApiError(400, 'bad_request', 'body is not valid JSON'); }
      return handleScim(new ScimService(this.db, p.tenant_id, p.key_id, this.now), req.method, url.pathname.slice('/scim/v2'.length), Object.fromEntries(url.searchParams), body);
    })().catch(scimError);
    return { status: r.status, headers: { 'content-type': 'application/scim+json', 'cache-control': 'no-store', 'x-request-id': rid }, body: r.body == null ? '' : JSON.stringify(r.body) };
  }

  private async authenticate(req: Req, route: FleetRoute): Promise<Principal> {
    const auth = route.auth;
    if (auth.includes('none') || auth.includes('signed_callback')) return { kind: 'none', tenant_id: '', id: 'anonymous' };
    const bearer = /^Bearer (\S+)$/.exec(req.headers.authorization ?? '')?.[1];
    if (auth.includes('device') && req.client_cert_fingerprint && !bearer) return this.authDevice(req);
    if (bearer?.startsWith('cts_') && auth.includes('user')) return this.authSession(bearer);
    if (bearer?.startsWith('ctk_') && auth.includes('api_key')) return this.authApiKey(bearer);
    if (bearer?.startsWith('ct1.') && route.op === 'ingestEvents') return this.authWorkload(bearer);
    if (bearer?.startsWith('ctk_') && auth.includes('user')) throw new ApiError(403, 'forbidden', 'this route needs a signed-in person; API keys are not accepted');
    throw new ApiError(401, 'unauthenticated', auth.includes('device') && !auth.includes('user') ? 'a device certificate is required' : 'sign in required');
  }

  private async authDevice(req: Req): Promise<Principal> {
    if (!req.client_cert_authorized) throw new ApiError(401, 'unauthenticated', 'client certificate not issued by this server');
    const fp = req.client_cert_fingerprint!;
    const now = this.now();
    const c = this.deviceCache.get(fp);
    let hit = c && now - c.at < this.config.limits.device_auth_cache_s * 1000 ? c : null;
    if (!hit) {
      const r = (await this.db.tx('', (q) => q('SELECT * FROM ct_auth_device($1)', [fp])))[0];
      let reason = 'unknown certificate';
      let p: Principal | null = null;
      if (r && !r.revoked && r.device_status !== 'revoked' && r.device_status !== 'retired' && r.device_status !== 'quarantined' && Number(r.not_after) > now) {
        p = { kind: 'device', tenant_id: r.tenant_id, device_id: r.device_id, fingerprint: fp, id: `device:${r.device_id}` };
      } else if (r) reason = r.device_status === 'quarantined' ? 'device quarantined: certificate used from two hosts' : 'certificate revoked or expired';
      hit = { at: now, p, reason };
      this.deviceCache.set(fp, hit);
      if (this.deviceCache.size > 200_000) this.deviceCache.clear();
    }
    if (!hit.p) throw new ApiError(401, 'certificate_revoked', hit.reason);
    if (this.dup.observe(fp, hostOf(req.headers, req.remote), now, this.config.limits.duplicate_cert_window_s * 1000)) {
      const p = hit.p;
      await quarantineDevice(this.db, p.tenant_id, (p as { device_id: string }).device_id, 'the same certificate was used from two hosts at once (cloned VM or stolen key)', now, (a) => this.alert({ ...a, severity: a.severity as Alert['severity'], tenant_id: p.tenant_id }));
      this.invalidateDevice(fp);
      this.dup.forget(fp);
      throw new ApiError(403, 'device_quarantined', 'this certificate is quarantined: it was used from two hosts at once');
    }
    return hit.p;
  }

  private async authSession(token: string): Promise<Principal> {
    const h = sha256(token);
    const now = this.now();
    const s = (await this.db.tx('', (q) => q('SELECT * FROM ct_auth_session($1)', [h])))[0];
    if (!s || s.revoked_at || Number(s.expires_at) <= now || now - Number(s.last_seen) > this.config.session.idle_s * 1000) throw new ApiError(401, 'unauthenticated', 'session expired; sign in again');
    return this.db.tx(s.tenant_id, async (q) => {
      await q('UPDATE console_sessions SET last_seen = $2 WHERE token_hash = $1', [h, now]);
      const user = (await q('SELECT disabled FROM users WHERE user_id = $1', [s.user_id]))[0];
      if (!user || user.disabled) throw new ApiError(401, 'unauthenticated', 'user disabled');
      const groups: string[] = s.groups ?? [];
      const b = await bindingsFor(q, s.user_id, groups);
      return { kind: 'user', tenant_id: s.tenant_id, user_id: s.user_id, ...b, groups, step_up_at: s.step_up_at == null ? null : Number(s.step_up_at), session_hash: h, id: `user:${s.user_id}` } as Principal;
    });
  }

  /** item 22: a CI job or pod with the short-lived credential from /v2/ci/token-exchange; it can ingest and nothing else */
  private async authWorkload(token: string): Promise<Principal> {
    const w = verifyIngestToken(this.services.ciSecret as Buffer, token, this.now());
    const known = w?.tenant_id && (await this.db.tx('', (q) => q<{ ok: boolean }>('SELECT ct_tenant_exists($1) AS ok', [w.tenant_id])))[0]?.ok;
    if (!w || !known) throw new ApiError(401, 'unauthenticated', 'invalid or expired ingest credential');
    const workload = `ci:${w.provider}:${w.repo}`;
    const id = `${workload}:${w.run_id ?? ''}`;
    return { kind: 'api_key', tenant_id: w.tenant_id!, key_id: id, scopes: ['ingest'], id: `api_key:${id}`, workload };
  }

  private async authApiKey(secret: string): Promise<Principal> {
    const m = /^(ctk_[A-Za-z0-9]{8})_[A-Za-z0-9_-]{32,}$/.exec(secret);
    if (!m) throw new ApiError(401, 'unauthenticated', 'invalid API key');
    const k = (await this.db.tx('', (q) => q('SELECT * FROM ct_auth_api_key($1)', [m[1]])))[0];
    const now = this.now();
    if (!k || k.revoked_at || (k.expires_at != null && Number(k.expires_at) <= now) || !(await argon2idVerify(secret, k.secret_hash))) throw new ApiError(401, 'unauthenticated', 'invalid API key');
    await this.db.tx(k.tenant_id, (q) => q('UPDATE api_keys SET last_used_at = $2 WHERE key_id = $1', [k.key_id, now]));
    return { kind: 'api_key', tenant_id: k.tenant_id, key_id: k.key_id, scopes: k.scopes, id: `api_key:${k.key_id}` };
  }

  private authorize(route: FleetRoute, p: Principal) {
    if (p.kind === 'none') return;
    if (p.kind === 'device') { if (!route.auth.includes('device')) throw new ApiError(403, 'forbidden', 'devices cannot call this route'); return; }
    if (p.kind === 'api_key') {
      const need = scopeFor(route);
      if (!p.scopes.includes(need) && !(p.scopes.includes('admin') && need !== 'ingest')) throw new ApiError(403, 'forbidden', `this API key needs the ${need} scope`);
      if (route.step_up) throw new ApiError(403, 'forbidden', 'this action needs a signed-in person with recent re-authentication; API keys cannot do it');
      return;
    }
    // explicit deny roles win over everything else a person has
    if (p.denied_ops.includes(route.op)) throw new ApiError(403, 'forbidden', 'a role you hold denies this action');
    // routes open to every role (me, switch-tenant) are open to any signed-in person, including one who only holds custom roles
    const anySignedIn = route.roles.length === ROLES.length;
    if (!anySignedIn && !p.roles.some((r) => route.roles.includes(r)) && !(route.auth.includes('user') && p.custom_ops.includes(route.op))) throw new ApiError(403, 'forbidden', `needs one of the roles: ${route.roles.join(', ')}`);
    if (route.step_up && (p.step_up_at == null || this.now() - p.step_up_at > this.config.session.step_up_s * 1000)) {
      throw new ApiError(401, 'step_up_required', 'sign in again to confirm this action');
    }
  }
}

function parse<T extends z.ZodType>(s: T, v: unknown): z.infer<T> {
  const r = s.safeParse(v);
  if (!r.success) throw new ApiError(422, 'validation_failed', r.error.issues.slice(0, 5).map((i) => `${i.path.join('.') || 'body'}: ${i.message}`).join('; '));
  return r.data;
}

/** C-16: gzip or zstd; 1 MB on the wire and 8 MB decoded for ingest, 1 MB for every other body. */
export function decodeBody(req: Req, ingest: boolean): Buffer {
  const enc = (req.headers['content-encoding'] ?? 'identity').toLowerCase();
  const wireMax = INGEST_LIMITS.max_wire_bytes;
  if (req.body.length > wireMax) throw new ApiError(413, 'payload_too_large', `body larger than ${wireMax} bytes`);
  if (enc === 'identity') return req.body;
  if (!ingest || !(INGEST_LIMITS.encodings as readonly string[]).includes(enc)) throw new ApiError(415, 'unsupported_encoding', 'Content-Encoding must be gzip or zstd (ingest only)');
  try {
    const opts = { maxOutputLength: INGEST_LIMITS.max_decoded_bytes };
    return enc === 'gzip' ? gunzipSync(req.body, opts) : zstdDecompressSync(req.body, opts);
  } catch (e) {
    if ((e as { code?: string }).code === 'ERR_BUFFER_TOO_LARGE' || /larger than|maxOutputLength|buffer/i.test((e as Error).message)) throw new ApiError(413, 'payload_too_large', `decoded body larger than ${INGEST_LIMITS.max_decoded_bytes} bytes`);
    throw new ApiError(400, 'bad_request', `body is not valid ${enc}`);
  }
}

export const actorOf = (p: Principal): AuditInput['actor'] =>
  p.kind === 'user' ? { type: 'user', id: p.user_id, role: p.roles[0] ?? null, via: 'fleet' }
  : p.kind === 'device' ? { type: 'device', id: p.device_id, role: null, via: 'fleet' }
  : p.kind === 'api_key' ? { type: 'system', id: `api_key:${p.key_id}`, role: null, via: 'fleet' }
  : { type: 'system', id: 'fleet', role: null, via: 'fleet' };

/**
 * Union of the roles bound to the user and to their IdP groups (spec item 19 edge case). Bindings scoped to a device
 * group limit device access to that group; a developer-only user sees their own devices only.
 */
export async function bindingsFor(q: Q, userId: string, groups: string[]): Promise<{ roles: Role[]; device_groups: string[] | null; own_devices_only: boolean; custom_ops: string[]; denied_ops: string[] }> {
  // IdP groups from the session plus SCIM group memberships (provisioned by the IdP, evaluated on every request)
  const scim = (await q<{ display_name: string }>('SELECT g.display_name FROM scim_group_members m JOIN scim_groups g ON g.group_id = m.group_id WHERE m.user_id = $1', [userId])).map((r) => r.display_name);
  const subjects = [`user:${userId}`, ...[...new Set([...groups, ...scim])].map((g) => `group:${g}`)];
  const all = await q<{ role: string; scope_type: string; scope_id: string | null }>('SELECT role, scope_type, scope_id FROM role_bindings WHERE subject = ANY($1)', [subjects]);
  const customIds = [...new Set(all.filter((r) => r.role.startsWith('custom:')).map((r) => r.role.slice(7)))];
  const customs = customIds.length ? await q<{ role_id: string; effect: string; permissions: string[] }>('SELECT role_id, effect, permissions FROM custom_roles WHERE role_id = ANY($1) AND deleted_at IS NULL', [customIds]) : [];
  const live = new Set(customs.map((c) => c.role_id));
  const rows = all.filter((r) => (ROLES as readonly string[]).includes(r.role) || (r.role.startsWith('custom:') && live.has(r.role.slice(7))));
  const roles = [...new Set(rows.filter((r) => !r.role.startsWith('custom:')).map((r) => r.role as Role))];
  const wide = rows.some((r) => r.scope_type !== 'device_group' && r.role !== 'developer');
  return {
    roles,
    device_groups: wide ? null : [...new Set(rows.filter((r) => r.scope_type === 'device_group' && r.scope_id).map((r) => r.scope_id!))],
    own_devices_only: !wide && rows.some((r) => r.role === 'developer'),
    custom_ops: [...new Set(customs.filter((c) => c.effect === 'allow').flatMap((c) => c.permissions))],
    denied_ops: [...new Set(customs.filter((c) => c.effect === 'deny').flatMap((c) => c.permissions))],
  };
}

/** SQL condition limiting devices to what the principal may see (table alias `a`). Appends its parameters to `params`. */
export function deviceVisibility(p: Principal, params: unknown[], a = 'd'): string {
  if (p.kind !== 'user' || p.device_groups === null) return 'true';
  const parts: string[] = [];
  if (p.device_groups.length) { params.push(p.device_groups); parts.push(`${a}.groups ?| $${params.length}`); }
  if (p.own_devices_only) { params.push(p.user_id); parts.push(`${a}.owner_user_id = $${params.length}`); }
  return parts.length ? `(${parts.join(' OR ')})` : 'false';
}

export const isAdminRole = (p: Principal) => p.kind === 'user' && p.roles.some((r) => r === 'owner' || r === 'admin');
/** ChangeContext for checkChange(): owners and admins act as the 'admin' role it expects. */
export const changeCtx = (p: Principal, reason?: string | null) => ({ actor: { ...actorOf(p), via: 'fleet', role: isAdminRole(p) ? 'admin' : (actorOf(p).role ?? null) }, reason: reason ?? null });
