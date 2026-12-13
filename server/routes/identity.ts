// Identity: health, OIDC sign-in (authorization code + PKCE), sessions, API keys, role bindings, tenants (items 19, 20).
// SAML is in saml.ts, SCIM in scim.ts; both end in finishSignIn() below.
import { createHash, createPublicKey, randomBytes, verify as edVerify, constants } from 'node:crypto';
import { z } from 'zod';
import { FLEET_ROUTES, type Role } from '../../src/contracts/fleet.ts';
import { ApiError, notFound, reply, type Ctx, type Handler } from '../app.ts';
import { bindCustomRole, holdsOp } from '../custom-roles.ts';
import { argon2idHash, randomId, randomToken, sha256 } from '../crypto.ts';
import type { Tenancy } from '../tenancy.ts';
import type { Q } from '../db.ts';

/** Creates a console session; the token is shown to the caller once and stored as SHA-256. */
export async function createSession(q: Q, s: { user_id: string; groups: string[]; now: number; lifetime_s: number; step_up?: boolean }) {
  const token = randomToken('cts_');
  await q('INSERT INTO console_sessions (token_hash, user_id, groups, created_at, last_seen, expires_at, step_up_at) VALUES ($1,$2,$3,$4,$4,$5,$6)',
    [sha256(token), s.user_id, JSON.stringify(s.groups), s.now, s.now + s.lifetime_s * 1000, s.step_up ? s.now : null]);
  return { token, expires_in: s.lifetime_s };
}

const apiKeyView = (r: Record<string, any>) => ({
  key_id: r.key_id, name: r.name, scopes: r.scopes, prefix: r.prefix, created_by: r.created_by, created_at: Number(r.created_at),
  expires_at: r.expires_at == null ? null : Number(r.expires_at), last_used_at: r.last_used_at == null ? null : Number(r.last_used_at), revoked_at: r.revoked_at == null ? null : Number(r.revoked_at),
});
const bindingView = (r: Record<string, any>) => ({ binding_id: r.binding_id, subject: r.subject, role: r.role, scope: { type: r.scope_type, id: r.scope_id }, created_by: r.created_by, created_at: Number(r.created_at) });
const tenantView = (r: Record<string, any>) => ({ tenant_id: r.tenant_id, name: r.name, region: r.region, parent_tenant_id: r.parent_tenant_id, quotas: r.quotas, plan: r.plan, kms_key_id: r.kms_key_id, created_at: Number(r.created_at) });

const user = (ctx: Ctx) => {
  if (ctx.principal.kind !== 'user') throw new ApiError(403, 'forbidden', 'this route needs a signed-in person');
  return ctx.principal;
};

// ---- OIDC (no implicit flow; PKCE S256; state, nonce; exact redirect URI; ID token verified against the IdP's JWKS) ----
const b64u = (b: Buffer) => b.toString('base64url');
interface Discovery { authorization_endpoint: string; token_endpoint: string; jwks_uri: string; issuer: string }
const disc = new Map<string, { at: number; d: Discovery }>();
async function discovery(issuer: string): Promise<Discovery> {
  const c = disc.get(issuer);
  if (c && Date.now() - c.at < 3600_000) return c.d;
  const r = await fetch(`${issuer.replace(/\/$/, '')}/.well-known/openid-configuration`, { signal: AbortSignal.timeout(10_000) });
  if (!r.ok) throw new ApiError(503, 'unavailable', 'identity provider is unreachable; use the break-glass account');
  const d = (await r.json()) as Discovery;
  if (d.issuer.replace(/\/$/, '') !== issuer.replace(/\/$/, '')) throw new ApiError(503, 'unavailable', 'identity provider issuer mismatch');
  disc.set(issuer, { at: Date.now(), d });
  return d;
}

/** Signing keys of an OIDC issuer, through its discovery document. */
export async function jwks(issuer: string): Promise<{ keys: Record<string, any>[] }> {
  const r = await fetch((await discovery(issuer)).jwks_uri, { signal: AbortSignal.timeout(10_000) }).catch(() => null);
  if (!r?.ok) throw new ApiError(503, 'unavailable', 'the identity provider did not return its signing keys');
  return await r.json() as { keys: Record<string, any>[] };
}

export function verifyIdToken(token: string, jwks: { keys: Record<string, any>[] }, o: { issuer: string; audience: string; nonce: string; now: number }): Record<string, any> {
  const [h, p, s] = token.split('.');
  if (!h || !p || !s) throw new ApiError(401, 'unauthenticated', 'malformed ID token');
  const head = JSON.parse(Buffer.from(h, 'base64url').toString());
  const jwk = jwks.keys.find((k) => k.kid === head.kid && (!k.use || k.use === 'sig'));
  if (!jwk || !['RS256', 'ES256', 'EdDSA'].includes(head.alg)) throw new ApiError(401, 'unauthenticated', 'ID token signature algorithm not accepted');
  const key = createPublicKey({ key: jwk, format: 'jwk' });
  const data = Buffer.from(`${h}.${p}`);
  const sig = Buffer.from(s, 'base64url');
  const ok = head.alg === 'RS256' ? edVerify('sha256', data, { key, padding: constants.RSA_PKCS1_PADDING }, sig)
    : head.alg === 'ES256' ? edVerify('sha256', data, { key, dsaEncoding: 'ieee-p1363' }, sig) : edVerify(null, data, key, sig);
  if (!ok) throw new ApiError(401, 'unauthenticated', 'ID token signature invalid');
  const c = JSON.parse(Buffer.from(p, 'base64url').toString());
  const aud: string[] = Array.isArray(c.aud) ? c.aud : [c.aud];
  if (c.iss?.replace(/\/$/, '') !== o.issuer.replace(/\/$/, '') || !aud.includes(o.audience) || typeof c.exp !== 'number' || c.exp * 1000 < o.now - 60_000 || c.nonce !== o.nonce)
    throw new ApiError(401, 'unauthenticated', 'ID token claims invalid');
  return c;
}

/**
 * Shared tail of every single sign-on flow (OIDC, SAML): find the account, bind IdP groups to roles from the config
 * (idempotent), open a session and hand the token to the console in the URL fragment (never sent to servers, never logged).
 */
export async function finishSignIn(ctx: Ctx, o: { issuer: string; subject: string; email: string; groups: string[]; group_roles: Record<string, Role>; tenant: string | null; return_to: string; via: string }) {
  const now = ctx.app.now();
  const found = await ctx.q<{ tenant_id: string; user_id: string }>('SELECT * FROM ct_user_tenants($1,$2,$3)', [o.issuer, o.subject, o.email]);
  const hit = (o.tenant ? found.find((f) => f.tenant_id === o.tenant) : found[0]);
  if (!hit) throw new ApiError(403, 'forbidden', 'no account for this identity; ask an owner to add you');
  const token = await ctx.tx(hit.tenant_id, async (q, store) => {
    await q('UPDATE users SET idp_issuer = $2, idp_subject = $3, updated_at = $4 WHERE user_id = $1 AND idp_subject IS NULL', [hit.user_id, o.issuer, o.subject, now]);
    // group -> role mapping from config becomes group bindings (idempotent)
    for (const g of o.groups) {
      const role = o.group_roles[g];
      if (!role) continue;
      const ex = await q('SELECT 1 FROM role_bindings WHERE subject = $1 AND role = $2 AND scope_type = $3', [`group:${g}`, role, 'tenant']);
      if (!ex.length) await q('INSERT INTO role_bindings (binding_id, subject, role, scope_type, scope_id, created_by, created_at) VALUES ($1,$2,$3,$4,NULL,$5,$6)', [randomId('rb_'), `group:${g}`, role, 'tenant', `${o.via}_group_mapping`, now]);
    }
    const s = await createSession(q, { user_id: hit.user_id, groups: o.groups, now, lifetime_s: ctx.app.config.session.lifetime_s, step_up: true });
    await store.appendAudit({ actor: { type: 'user', id: hit.user_id, role: null, via: o.via }, action: 'auth.signed_in', category: 'identity', target: hit.user_id, subject: hit.user_id, request_id: ctx.request_id, tenant_id: hit.tenant_id, after: { groups: o.groups } });
    return s.token;
  });
  ctx.raw = { status: 302, headers: { location: `${ctx.app.config.public_url}${o.return_to}#token=${token}`, 'cache-control': 'no-store' }, body: '' };
  return null;
}

/**
 * A role for `user:<email>` invites that person: the account is made here and bound to the identity provider at the first
 * sign-in. Runs in the request's transaction, so a refused binding leaves no account behind.
 */
async function subjectOf(ctx: Ctx, subject: string, by: string): Promise<string> {
  const email = /^user:([^@\s]+@[^@\s]+)$/.exec(subject)?.[1]?.toLowerCase();
  if (!email) return subject;
  if (!z.email().safeParse(email).success) throw new ApiError(422, 'validation_failed', 'that is not a valid email address');
  const ex = (await ctx.q<{ user_id: string }>('SELECT user_id FROM users WHERE lower(email) = $1', [email]))[0];
  if (ex) return `user:${ex.user_id}`;
  const id = email.replace('@', '_at_').replace(/[^a-z0-9._-]/g, '-').slice(0, 128), now = ctx.app.now();
  await ctx.q('INSERT INTO users (user_id, email, created_at, updated_at, created_by) VALUES ($1,$2,$3,$3,$4)', [id, email, now, by]);
  await ctx.audit({ action: 'user.invited', category: 'identity', target: id, subject: id });
  return `user:${id}`;
}

export function identityHandlers(d: { tenancy: Tenancy; ready: () => Promise<Record<string, boolean>> }): Record<string, Handler> {
  return {
    async healthz() { return { ok: true }; },
    async readyz() {
      const checks = await d.ready();
      const ok = Object.values(checks).every(Boolean);
      return ok ? { ok, checks } : reply(503, { ok, checks });
    },

    async oidcLogin(ctx) {
      const cfg = ctx.app.config.oidc;
      if (!cfg) throw new ApiError(503, 'unavailable', 'single sign-on is not configured');
      const dsc = await discovery(cfg.issuer);
      const state = b64u(randomBytes(24)), nonce = b64u(randomBytes(24)), verifier = b64u(randomBytes(48));
      // return_to must be a path on this server: no open redirect
      const rt = ctx.query.return_to;
      const returnTo = rt && /^\/[A-Za-z0-9\-._~/?=&%#]*$/.test(rt) && !rt.startsWith('//') ? rt : '/';
      await ctx.q('INSERT INTO auth_states (state, data, created_at) VALUES ($1,$2,$3)', [sha256(state), { nonce, verifier, tenant: ctx.query.tenant ?? null, return_to: returnTo }, ctx.app.now()]);
      const u = new URL(dsc.authorization_endpoint);
      u.search = new URLSearchParams({
        response_type: 'code', client_id: cfg.client_id, redirect_uri: `${ctx.app.config.public_url}/v2/auth/oidc/callback`, scope: cfg.scopes.join(' '),
        state, nonce, code_challenge: b64u(createHash('sha256').update(verifier).digest()), code_challenge_method: 'S256',
      }).toString();
      ctx.raw = { status: 302, headers: { location: u.toString(), 'cache-control': 'no-store' }, body: '' };
      return null;
    },

    async oidcCallback(ctx) {
      const cfg = ctx.app.config.oidc;
      if (!cfg) throw new ApiError(503, 'unavailable', 'single sign-on is not configured');
      const now = ctx.app.now();
      const st = (await ctx.q<{ data: any; created_at: number }>('DELETE FROM auth_states WHERE state = $1 RETURNING data, created_at', [sha256(ctx.query.state)]))[0];
      if (!st || now - Number(st.created_at) > 600_000) throw new ApiError(400, 'bad_request', 'sign-in expired or replayed; start again');
      // the IdP refused the person (access_denied, login_required, ...): the state is already spent, so this login cannot be retried
      if (ctx.query.error) throw new ApiError(401, 'unauthenticated', `identity provider refused the sign-in (${/^[a-z_]{1,40}$/.test(ctx.query.error) ? ctx.query.error : 'error'})`);
      if (!ctx.query.code) throw new ApiError(400, 'bad_request', 'the identity provider returned no authorization code');
      // RFC 9207: when the IdP names itself in the redirect it must be the issuer we started the login with (mix-up attack)
      if (ctx.query.iss !== undefined && ctx.query.iss.replace(/\/$/, '') !== cfg.issuer.replace(/\/$/, '')) throw new ApiError(401, 'unauthenticated', 'authorization response came from a different issuer');
      const dsc = await discovery(cfg.issuer);
      const secret = cfg.client_secret_env ? process.env[cfg.client_secret_env] : undefined;
      const tr = await fetch(dsc.token_endpoint, {
        method: 'POST', headers: { 'content-type': 'application/x-www-form-urlencoded' }, signal: AbortSignal.timeout(10_000),
        body: new URLSearchParams({ grant_type: 'authorization_code', code: ctx.query.code, redirect_uri: `${ctx.app.config.public_url}/v2/auth/oidc/callback`, client_id: cfg.client_id, code_verifier: st.data.verifier, ...(secret ? { client_secret: secret } : {}) }),
      });
      if (!tr.ok) throw new ApiError(401, 'unauthenticated', 'identity provider refused the sign-in');
      const idToken = ((await tr.json()) as { id_token?: string }).id_token;
      if (!idToken) throw new ApiError(401, 'unauthenticated', 'identity provider returned no ID token');
      const claims = verifyIdToken(idToken, await jwks(cfg.issuer), { issuer: cfg.issuer, audience: cfg.client_id, nonce: st.data.nonce, now });
      const email = String(claims.email ?? '').toLowerCase();
      if (!email || claims.email_verified === false) throw new ApiError(403, 'forbidden', 'the identity provider did not give a verified email');
      const groups: string[] = Array.isArray(claims[cfg.groups_claim]) ? claims[cfg.groups_claim].map(String).slice(0, 200) : [];
      return finishSignIn(ctx, { issuer: cfg.issuer, subject: String(claims.sub), email, groups, group_roles: cfg.group_roles, tenant: st.data.tenant, return_to: st.data.return_to, via: 'oidc' });
    },

    async getMe(ctx) {
      const p = user(ctx);
      const me = (await ctx.q('SELECT email FROM users WHERE user_id = $1', [p.user_id]))[0];
      const tenants = await ctx.q<{ tenant_id: string; user_id: string }>('SELECT * FROM ct_user_tenants($1, $2, $3)', [
        (await ctx.q('SELECT idp_issuer FROM users WHERE user_id = $1', [p.user_id]))[0]?.idp_issuer ?? '', (await ctx.q('SELECT idp_subject FROM users WHERE user_id = $1', [p.user_id]))[0]?.idp_subject ?? '', me?.email ?? '']);
      const names = await ctx.q<{ tenant_id: string; name: string }>('SELECT * FROM ct_child_tenants()');
      const nameOf = new Map(names.map((n) => [n.tenant_id, n.name]));
      const own = (await ctx.q('SELECT name FROM tenants'))[0]?.name ?? p.tenant_id;
      const perms = [...new Set(FLEET_ROUTES.filter((r) => r.auth.includes('user') && (r.roles.some((x) => p.roles.includes(x)) || p.custom_ops.includes(r.op)) && !p.denied_ops.includes(r.op)).map((r) => r.op))].sort();
      const defaultView = p.roles.length && p.roles.every((r) => r === 'executive') ? 'executive' : p.roles.length && p.roles.every((r) => r === 'developer') ? 'developer' : 'analyst';
      return {
        user_id: p.user_id, email: me?.email ?? 'unknown@invalid.example', tenant_id: p.tenant_id,
        tenants: [{ tenant_id: p.tenant_id, name: own }, ...tenants.filter((t) => t.tenant_id !== p.tenant_id).map((t) => ({ tenant_id: t.tenant_id, name: nameOf.get(t.tenant_id) ?? t.tenant_id }))],
        roles: p.roles, permissions: perms, default_view: defaultView,
      };
    },

    async listApiKeys(ctx) {
      const limit = ctx.query.limit ?? 100;
      const rows = await ctx.q('SELECT * FROM api_keys WHERE key_id > $1 ORDER BY key_id LIMIT $2', [ctx.query.cursor ?? '', limit + 1]);
      return { items: rows.slice(0, limit).map(apiKeyView), next_cursor: rows.length > limit ? rows[limit - 1]!.key_id : null };
    },
    async createApiKey(ctx) {
      const p = user(ctx);
      const b = ctx.body;
      if (b.expires_at != null && b.expires_at <= ctx.app.now()) throw new ApiError(422, 'validation_failed', 'expires_at must be in the future');
      const prefixId = randomBytes(6).toString('base64url').replace(/[^A-Za-z0-9]/g, 'x').slice(0, 8);
      const secret = `ctk_${prefixId}_${randomBytes(32).toString('base64url')}`;
      const keyId = randomId('ak_');
      const now = ctx.app.now();
      await ctx.q('INSERT INTO api_keys (key_id, name, prefix, secret_hash, scopes, created_by, created_at, expires_at) VALUES ($1,$2,$3,$4,$5,$6,$7,$8)',
        [keyId, b.name, `ctk_${prefixId}`, await argon2idHash(secret), JSON.stringify(b.scopes), p.user_id, now, b.expires_at]);
      await ctx.audit({ action: 'api_key.created', category: 'identity', target: keyId, subject: keyId, after: { name: b.name, scopes: b.scopes, expires_at: b.expires_at } });
      const row = (await ctx.q('SELECT * FROM api_keys WHERE key_id = $1', [keyId]))[0]!;
      return { ...apiKeyView(row), secret };
    },
    async revokeApiKey(ctx) {
      const r = await ctx.q('UPDATE api_keys SET revoked_at = COALESCE(revoked_at, $2) WHERE key_id = $1 RETURNING *', [ctx.params.id, ctx.app.now()]);
      if (!r[0]) throw notFound('API key not found');
      await ctx.audit({ action: 'api_key.revoked', category: 'identity', target: ctx.params.id!, subject: ctx.params.id!, reason: ctx.body.reason });
      return apiKeyView(r[0]);
    },

    async listRoleBindings(ctx) {
      const limit = ctx.query.limit ?? 100;
      const rows = await ctx.q('SELECT * FROM role_bindings WHERE binding_id > $1 ORDER BY binding_id LIMIT $2', [ctx.query.cursor ?? '', limit + 1]);
      return { items: rows.slice(0, limit).map(bindingView), next_cursor: rows.length > limit ? rows[limit - 1]!.binding_id : null };
    },
    async createRoleBinding(ctx) {
      const p = user(ctx);
      const b = { ...ctx.body, subject: await subjectOf(ctx, ctx.body.subject, p.user_id) };
      // only an owner may hand out owner or admin (no privilege escalation by an admin)
      if (b.role.startsWith('custom:')) {
        // WSC-29: custom roles bind through the same route, tenant-scoped (RLS hides another tenant's role: 404), audited, and never beyond what the caller holds
        const cr = (await ctx.q<{ effect: string; permissions: string[] }>('SELECT effect, permissions FROM custom_roles WHERE role_id = $1 AND deleted_at IS NULL', [b.role.slice(7)]))[0];
        if (!cr) throw notFound('role not found');
        const beyond = cr.effect === 'allow' ? cr.permissions.filter((op) => !holdsOp(p, op)) : [];
        if (beyond.length) throw new ApiError(403, 'forbidden', `you cannot grant operations you do not hold: ${beyond.slice(0, 5).join(', ')}`);
        const bid = await bindCustomRole(ctx.app.db, p.tenant_id, p.user_id, b.role.slice(7), b.subject, b.scope, ctx.app.now());
        return bindingView((await ctx.q('SELECT * FROM role_bindings WHERE binding_id = $1', [bid]))[0]!);
      }
      if ((b.role === 'owner' || b.role === 'admin') && !p.roles.includes('owner')) throw new ApiError(403, 'forbidden', 'only an owner can grant the owner or admin role');
      if (b.scope.type !== 'tenant' && !b.scope.id) throw new ApiError(422, 'validation_failed', 'scope.id is required for a group or business unit scope');
      const row = { binding_id: randomId('rb_'), subject: b.subject, role: b.role, scope_type: b.scope.type, scope_id: b.scope.type === 'tenant' ? null : b.scope.id, created_by: p.user_id, created_at: ctx.app.now() };
      await ctx.q('INSERT INTO role_bindings (binding_id, subject, role, scope_type, scope_id, created_by, created_at) VALUES ($1,$2,$3,$4,$5,$6,$7)', Object.values(row));
      await ctx.audit({ action: 'role_binding.created', category: 'identity', target: row.binding_id, subject: row.subject, after: { role: row.role, scope: b.scope } });
      return bindingView(row);
    },
    async deleteRoleBinding(ctx) {
      const p = user(ctx);
      const cur = (await ctx.q('SELECT * FROM role_bindings WHERE binding_id = $1', [ctx.params.id]))[0];
      if (!cur) throw notFound('role binding not found');
      if ((cur.role === 'owner' || cur.role === 'admin') && !p.roles.includes('owner')) throw new ApiError(403, 'forbidden', 'only an owner can remove the owner or admin role');
      if (cur.role === 'owner') {
        const owners = await ctx.q('SELECT 1 FROM role_bindings WHERE role = $1 AND binding_id <> $2', ['owner', cur.binding_id]);
        if (!owners.length) throw new ApiError(409, 'conflict', 'the last owner binding cannot be removed');
      }
      await ctx.q('DELETE FROM role_bindings WHERE binding_id = $1', [cur.binding_id]);
      await ctx.audit({ action: 'role_binding.deleted', category: 'identity', target: cur.binding_id, subject: cur.subject, before: { role: cur.role, scope_type: cur.scope_type, scope_id: cur.scope_id } });
      return null;
    },

    async listTenants(ctx) {
      const limit = ctx.query.limit ?? 100;
      const rows = await ctx.q('SELECT * FROM ct_child_tenants() WHERE tenant_id > $1 ORDER BY tenant_id LIMIT $2', [ctx.query.cursor ?? '', limit + 1]);
      return { items: rows.slice(0, limit).map(tenantView), next_cursor: rows.length > limit ? rows[limit - 1]!.tenant_id : null };
    },
    async createTenant(ctx) {
      const p = user(ctx);
      if (ctx.app.config.tenancy.mode !== 'multi') throw new ApiError(403, 'forbidden', 'this server runs in single-tenant mode (tenancy.mode)');
      const b = ctx.body;
      // MSP: a parent can only be the caller's own tenant
      if (b.parent_tenant_id && b.parent_tenant_id !== p.tenant_id) throw new ApiError(403, 'forbidden', 'a tenant can only be created under your own tenant');
      const me = (await ctx.q('SELECT email, name FROM users WHERE user_id = $1', [p.user_id]))[0];
      const id = await d.tenancy.create(ctx.app.db, b, p.user_id);
      // explicit delegation: the creator becomes owner of the child (a user row there), audited in both tenants
      await ctx.tx(id, async (q, store) => {
        await q('INSERT INTO users (user_id, email, name, created_at, updated_at, created_by) VALUES ($1,$2,$3,$4,$4,$5)', [p.user_id, me?.email ?? `${p.user_id}@invalid.example`, me?.name ?? null, ctx.app.now(), `msp:${p.tenant_id}`]);
        await q(`INSERT INTO role_bindings (binding_id, subject, role, scope_type, created_by, created_at) VALUES ($1,$2,'owner','tenant',$3,$4)`, [randomId('rb_'), `user:${p.user_id}`, `msp:${p.tenant_id}`, ctx.app.now()]);
        await store.appendAudit({ actor: { type: 'user', id: p.user_id, role: 'owner', via: `msp:${p.tenant_id}` }, action: 'tenant.delegated_owner', category: 'identity', target: id, subject: p.user_id, tenant_id: id, request_id: ctx.request_id });
      });
      await ctx.audit({ action: 'tenant.created', category: 'identity', target: id, subject: id, after: { name: b.name, region: b.region, parent: b.parent_tenant_id } });
      return tenantView((await ctx.q('SELECT * FROM ct_child_tenants() WHERE tenant_id = $1', [id]))[0]!);
    },

    async switchTenant(ctx) {
      const p = user(ctx);
      const target = ctx.body.tenant_id;
      const u = (await ctx.q('SELECT email, idp_issuer, idp_subject FROM users WHERE user_id = $1', [p.user_id]))[0];
      const found = await ctx.q<{ tenant_id: string; user_id: string }>('SELECT * FROM ct_user_tenants($1,$2,$3)', [u?.idp_issuer ?? '', u?.idp_subject ?? '', u?.email ?? '']);
      const hit = found.find((f) => f.tenant_id === target);
      // 404 for both "no such tenant" and "not yours": no probing
      if (!hit || target === p.tenant_id) throw notFound('tenant not found');
      const s = await ctx.tx(target, async (q, store) => {
        const out = await createSession(q, { user_id: hit.user_id, groups: p.groups, now: ctx.app.now(), lifetime_s: ctx.app.config.session.lifetime_s, step_up: false });
        await store.appendAudit({ actor: { type: 'user', id: hit.user_id, role: null, via: 'switch-tenant' }, action: 'tenant.switched_in', category: 'identity', target, subject: hit.user_id, tenant_id: target, request_id: ctx.request_id, links: {}, after: { from: p.tenant_id } });
        return out;
      });
      await ctx.audit({ action: 'tenant.switched_out', category: 'identity', target, subject: p.user_id });
      return { access_token: s.token, token_type: 'Bearer' as const, expires_in: s.expires_in };
    },

    async logout(ctx) {
      const p = user(ctx);
      await ctx.q('UPDATE console_sessions SET revoked_at = $2 WHERE token_hash = $1', [p.session_hash, ctx.app.now()]);
      await ctx.audit({ action: 'auth.signed_out', category: 'identity', target: p.user_id, subject: p.user_id });
      return null;
    },
  };
}
