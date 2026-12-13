// A local fake OIDC identity provider for tests (item 19): discovery, JWKS, authorization endpoint (code + PKCE S256, state, nonce)
// and token endpoint. It is installed as globalThis.fetch for its own https origin, so the fleet server's real OIDC code runs
// unchanged and no socket or certificate is needed. The RSA key is made in this process and never leaves it.
import { createHash, generateKeyPairSync, randomBytes, sign, constants, type KeyObject } from 'node:crypto';

const b64 = (x: object | Buffer) => (Buffer.isBuffer(x) ? x : Buffer.from(JSON.stringify(x))).toString('base64url');
export interface Login { email: string; sub?: string; groups?: string[]; email_verified?: boolean }
interface Code { challenge: string; nonce: string; redirect_uri: string; client_id: string; login: Login; used: boolean }
export interface TokenTweaks { claims?: Record<string, unknown>; signWith?: KeyObject; alg?: string; kid?: string; omitIdToken?: boolean; status?: number; tamper?: boolean }

export class FakeIdp {
  readonly codes = new Map<string, Code>();
  readonly requests: { path: string; body: Record<string, string> }[] = [];
  key = generateKeyPairSync('rsa', { modulusLength: 2048 });
  kid = 'k1';
  tweaks: TokenTweaks = {};
  discoveryIssuer: string;
  issuer: string;
  clientId: string;
  constructor(issuer = 'https://idp.test/realms/cortex', clientId = 'cortextrace-console') { this.issuer = issuer; this.clientId = clientId; this.discoveryIssuer = issuer; }
  get origin() { return new URL(this.issuer).origin; }
  jwks() { return { keys: [{ ...this.key.publicKey.export({ format: 'jwk' }), kid: this.kid, use: 'sig', alg: 'RS256' }] }; }

  /** What the browser does after the user logs in: validates the authorization request and returns the redirect parameters. */
  authorize(authUrl: string, login: Login): { code: string; state: string; redirect: string } {
    const u = new URL(authUrl);
    const q = u.searchParams;
    if (u.origin + u.pathname !== `${this.issuer}/protocol/openid-connect/auth`) throw new Error(`unexpected authorization endpoint ${u.origin}${u.pathname}`);
    if (q.get('response_type') !== 'code') throw new Error('only the authorization code flow is allowed');
    if (q.get('client_id') !== this.clientId) throw new Error('unknown client');
    if (q.get('code_challenge_method') !== 'S256' || !q.get('code_challenge')) throw new Error('PKCE S256 is required');
    if (!q.get('scope')?.split(' ').includes('openid')) throw new Error('scope openid is required');
    const state = q.get('state'), nonce = q.get('nonce');
    if (!state || !nonce) throw new Error('state and nonce are required');
    const code = randomBytes(16).toString('hex');
    this.codes.set(code, { challenge: q.get('code_challenge')!, nonce, redirect_uri: q.get('redirect_uri')!, client_id: this.clientId, login, used: false });
    return { code, state, redirect: `${q.get('redirect_uri')}?code=${code}&state=${encodeURIComponent(state)}` };
  }

  private idToken(c: Code): string {
    const t = this.tweaks;
    const now = Math.floor(Date.now() / 1000);
    const head = b64({ alg: t.alg ?? 'RS256', kid: t.kid ?? this.kid, typ: 'JWT' });
    const body = b64({ iss: this.issuer, aud: this.clientId, sub: c.login.sub ?? `sub-${c.login.email}`, iat: now, exp: now + 300, nonce: c.nonce, email: c.login.email, email_verified: c.login.email_verified ?? true, groups: c.login.groups ?? [], ...t.claims });
    const sig = sign('sha256', Buffer.from(`${head}.${body}`), { key: (t.signWith ?? this.key.privateKey), padding: constants.RSA_PKCS1_PADDING });
    if (t.tamper) sig[0]! ^= 1;
    return `${head}.${body}.${sig.toString('base64url')}`;
  }

  private json = (status: number, o: unknown) => new Response(JSON.stringify(o), { status, headers: { 'content-type': 'application/json' } });

  fetch = async (input: string | URL | Request, init: RequestInit = {}): Promise<Response> => {
    const u = new URL(typeof input === 'string' || input instanceof URL ? input : input.url);
    const body = init.body instanceof URLSearchParams ? Object.fromEntries(init.body) : {};
    this.requests.push({ path: u.pathname, body });
    const base = new URL(this.issuer).pathname;
    if (u.pathname === `${base}/.well-known/openid-configuration`) {
      return this.json(200, { issuer: this.discoveryIssuer, authorization_endpoint: `${this.issuer}/protocol/openid-connect/auth`, token_endpoint: `${this.issuer}/protocol/openid-connect/token`, jwks_uri: `${this.issuer}/protocol/openid-connect/certs` });
    }
    if (u.pathname === `${base}/protocol/openid-connect/certs`) return this.json(200, this.jwks());
    if (u.pathname === `${base}/protocol/openid-connect/token` && init.method === 'POST') {
      if (this.tweaks.status) return this.json(this.tweaks.status, { error: 'server_error' });
      const c = this.codes.get(body.code ?? '');
      if (body.grant_type !== 'authorization_code' || !c) return this.json(400, { error: 'invalid_grant' });
      if (c.used) { return this.json(400, { error: 'invalid_grant', error_description: 'code already used' }); }
      c.used = true;
      if (body.redirect_uri !== c.redirect_uri || body.client_id !== c.client_id) return this.json(400, { error: 'invalid_grant', error_description: 'redirect_uri or client mismatch' });
      if (!body.code_verifier || createHash('sha256').update(body.code_verifier).digest('base64url') !== c.challenge) return this.json(400, { error: 'invalid_grant', error_description: 'PKCE verification failed' });
      return this.json(200, { access_token: 'at', token_type: 'Bearer', expires_in: 300, ...(this.tweaks.omitIdToken ? {} : { id_token: this.idToken(c) }) });
    }
    return this.json(404, { error: 'not_found' });
  };
}

/** Routes the fake IdP's origin to it; everything else goes to the real fetch. Returns the restore function. */
export function installFetch(idps: FakeIdp[]): () => void {
  const real = globalThis.fetch;
  globalThis.fetch = ((input: string | URL | Request, init?: RequestInit) => {
    const url = new URL(typeof input === 'string' || input instanceof URL ? input : input.url);
    const idp = idps.find((i) => i.origin === url.origin);
    return idp ? idp.fetch(input, init) : real(input, init);
  }) as typeof fetch;
  return () => { globalThis.fetch = real; };
}
