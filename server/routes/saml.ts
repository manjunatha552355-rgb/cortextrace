// SAML 2.0 service provider (item 19, decision WSC-20): SP-initiated, assertions arrive by HTTP-POST binding.
// The XML signature work is @node-saml/node-saml (MIT, wraps xml-crypto); this file only configures it strictly and
// keeps its one-time state in the database so any node can finish a login another node started:
//   - the assertion must be signed (an unsigned or tampered one, or a signature that covers a different element than
//     the one read, is refused by the library; tests cover wrapping),
//   - Audience, Issuer, NotBefore/NotOnOrAfter and SubjectConfirmation are checked,
//   - InResponseTo must name an AuthnRequest this server sent and is consumed on first use, so there is no IdP-initiated
//     login and a captured response cannot be replayed,
//   - every assertion id is remembered until it expires (saml_replay), a second belt for the same rule.
import { randomBytes } from 'node:crypto';
import { SAML, ValidateInResponseTo, type CacheProvider, type Profile } from '@node-saml/node-saml';
import { ApiError, type Ctx, type Handler } from '../app.ts';
import { sha256 } from '../crypto.ts';
import type { Q } from '../db.ts';
import { finishSignIn } from './identity.ts';
import type { ServerConfig } from '../config.ts';

const REQUEST_TTL_MS = 600_000;
const b64u = (b: Buffer) => b.toString('base64url');

/** One-time state in `auth_states` (no tenant data, purged after 10 minutes) and replay ids in `saml_replay`. */
function dbCache(q: Q, now: () => number): CacheProvider {
  const k = (key: string) => `saml-req:${key}`;
  const take = async (key: string | null) => {
    if (!key) return null;
    const r = (await q<{ data: { value: string }; created_at: number }>('DELETE FROM auth_states WHERE state = $1 RETURNING data, created_at', [k(key)]))[0];
    return r && now() - Number(r.created_at) <= REQUEST_TTL_MS ? r.data.value : null;
  };
  return {
    async saveAsync(key, value) {
      await q('INSERT INTO auth_states (state, data, created_at) VALUES ($1,$2,$3) ON CONFLICT (state) DO NOTHING', [k(key), JSON.stringify({ value }), now()]);
      return { value, createdAt: now() };
    },
    async getAsync(key) {
      const r = (await q<{ data: { value: string }; created_at: number }>('SELECT data, created_at FROM auth_states WHERE state = $1', [k(key)]))[0];
      return r && now() - Number(r.created_at) <= REQUEST_TTL_MS ? r.data.value : null;
    },
    removeAsync: take,
    consumeAsync: take,
    async saveIfAbsentAsync(key, _value, expiresAtMs) {
      return (await q('INSERT INTO saml_replay (assertion_id, expires_at) VALUES ($1,$2) ON CONFLICT (assertion_id) DO NOTHING RETURNING 1', [sha256(key), expiresAtMs])).length === 1;
    },
  };
}

export function samlFor(cfg: NonNullable<ServerConfig['saml']>, publicUrl: string, q: Q, now: () => number) {
  return new SAML({
    callbackUrl: `${publicUrl}/v2/auth/saml/acs`, entryPoint: cfg.idp_sso_url, issuer: cfg.sp_entity_id, audience: cfg.sp_entity_id,
    idpCert: cfg.idp_cert_pem, idpIssuer: cfg.idp_entity_id,
    wantAssertionsSigned: true, wantAuthnResponseSigned: false,
    validateInResponseTo: ValidateInResponseTo.always, requestIdExpirationPeriodMs: REQUEST_TTL_MS, cacheProvider: dbCache(q, now),
    rejectReplayedAssertions: true, acceptedClockSkewMs: 60_000, maxAssertionAgeMs: REQUEST_TTL_MS,
    signatureAlgorithm: 'sha256', digestAlgorithm: 'sha256', identifierFormat: null, disableRequestedAuthnContext: true,
  });
}

const EMAIL_ATTRS = ['email', 'mail', 'emailAddress', 'urn:oid:0.9.2342.19200300.100.1.3', 'http://schemas.xmlsoap.org/ws/2005/05/identity/claims/emailaddress'];
const asList = (v: unknown): string[] => (Array.isArray(v) ? v : v == null ? [] : [v]).map(String);
export function emailOf(p: Profile): string {
  for (const a of EMAIL_ATTRS) { const v = asList(p[a])[0]; if (v?.includes('@')) return v.toLowerCase(); }
  return p.nameID.includes('@') ? p.nameID.toLowerCase() : '';
}

export function samlHandlers(): Record<string, Handler> {
  const cfgOf = (ctx: Ctx) => {
    const c = ctx.app.config.saml;
    if (!c) throw new ApiError(503, 'unavailable', 'single sign-on is not configured');
    return c;
  };
  return {
    async samlLogin(ctx) {
      const cfg = cfgOf(ctx);
      const relay = b64u(randomBytes(24));
      // return_to must be a path on this server: no open redirect
      const rt = ctx.query.return_to;
      const returnTo = rt && /^\/[A-Za-z0-9\-._~/?=&%#]*$/.test(rt) && !rt.startsWith('//') ? rt : '/';
      await ctx.q('INSERT INTO auth_states (state, data, created_at) VALUES ($1,$2,$3)', [sha256(`saml-relay:${relay}`), { tenant: ctx.query.tenant ?? null, return_to: returnTo }, ctx.app.now()]);
      const url = await samlFor(cfg, ctx.app.config.public_url, ctx.q, ctx.app.now).getAuthorizeUrlAsync(relay, undefined, {});
      ctx.raw = { status: 302, headers: { location: url, 'cache-control': 'no-store' }, body: '' };
      return null;
    },

    async samlAcs(ctx) {
      const cfg = cfgOf(ctx);
      ctx.app.rateLimit(`saml:${ctx.req.remote}`, ctx.app.config.limits.enrol_per_minute);
      const now = ctx.app.now();
      const relay = ctx.body.RelayState;
      const st = relay ? (await ctx.q<{ data: { tenant: string | null; return_to: string }; created_at: number }>('DELETE FROM auth_states WHERE state = $1 RETURNING data, created_at', [sha256(`saml-relay:${relay}`)]))[0] : undefined;
      if (!st || now - Number(st.created_at) > REQUEST_TTL_MS) throw new ApiError(400, 'bad_request', 'sign-in expired, replayed or not started here; start again');
      let profile: Profile | null;
      try { profile = (await samlFor(cfg, ctx.app.config.public_url, ctx.q, ctx.app.now).validatePostResponseAsync({ SAMLResponse: ctx.body.SAMLResponse, RelayState: relay! })).profile; }
      catch (e) {
        ctx.app.log('warn', 'SAML response refused', { reason: (e as Error).message.slice(0, 200), remote: ctx.req.remote });
        throw new ApiError(401, 'unauthenticated', 'the identity provider response was refused');
      }
      if (!profile?.nameID) throw new ApiError(401, 'unauthenticated', 'the identity provider response carried no subject');
      const email = emailOf(profile);
      if (!email) throw new ApiError(403, 'forbidden', 'the identity provider did not give an email address');
      const groups = asList(profile[cfg.groups_attribute]).slice(0, 200);
      return finishSignIn(ctx, { issuer: cfg.idp_entity_id, subject: profile.nameID, email, groups, group_roles: cfg.group_roles, tenant: st.data.tenant, return_to: st.data.return_to, via: 'saml' });
    },
  };
}
