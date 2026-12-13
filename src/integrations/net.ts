// Shared plumbing for WS-E connectors: thin fetch calls (no vendor SDKs), credential references, JWT and HMAC helpers.
// Connector configs hold only `credential_ref`s (C-20); the value is resolved at call time and never logged.
import { createHash, createHmac, createPrivateKey, createPublicKey, createSign, createVerify, timingSafeEqual, type JsonWebKey } from 'node:crypto';
import type { TestResult } from '../contracts/connectors.ts';

export type Fetch = (url: string, init?: RequestInit) => Promise<Response>;

/** Resolves a credential_ref (`env:NAME`, `keychain:...`, `kms:...`) to its value. The value never leaves memory. */
export type CredentialResolver = (ref: string) => Promise<string>;

/**
 * Default resolver: `env:` only. `keychain:` and `kms:` are resolved by the secrets broker (WS-A) or the fleet server's
 * envelope-encrypted store, which the runtime injects (WSE-3). Errors name the ref, never a value.
 */
export const envCredentials: CredentialResolver = async (ref) => {
  const m = /^env:([A-Za-z0-9._/-]+)$/.exec(ref);
  if (!m) throw new ConnectorError(`credential ${ref} needs the secrets broker (keychain/kms), which is not configured here`, false);
  const v = process.env[m[1]!];
  if (!v) throw new ConnectorError(`credential ${ref} is not set`, false);
  return v;
};

export class ConnectorError extends Error {
  readonly retryable: boolean;
  readonly status: number | null;
  constructor(message: string, retryable: boolean, status: number | null = null) {
    super(message);
    this.retryable = retryable;
    this.status = status;
  }
}

/** Fingerprint for logs and UI: the first 8 hex characters of a SHA-256 (never the value). */
export const fingerprint = (v: string | Buffer) => createHash('sha256').update(v).digest('hex').slice(0, 8);
export const sha256hex = (v: string | Buffer) => createHash('sha256').update(v).digest('hex');

export function assertHttps(url: string) {
  if (!/^https:\/\//i.test(url)) throw new ConnectorError(`refusing ${url.replace(/[?#].*$/, '')}: connectors use HTTPS only`, false);
}

const retryableStatus = (s: number) => s === 408 || s === 429 || s >= 500;

/**
 * One HTTPS request with a timeout. Throws ConnectorError (retryable for 408, 429, 5xx and network errors) with the
 * vendor's error text trimmed; response bodies are never echoed in full (they may contain data).
 */
export async function request(fetchFn: Fetch, url: string, init: RequestInit & { timeoutMs?: number } = {}): Promise<Response> {
  assertHttps(url);
  let res: Response;
  try {
    res = await fetchFn(url, { ...init, redirect: 'error', signal: AbortSignal.timeout(init.timeoutMs ?? 15_000) });
  } catch (e) {
    throw new ConnectorError(`${new URL(url).host}: ${(e as Error).message}`, true);
  }
  if (!res.ok) {
    const text = (await res.text().catch(() => '')).slice(0, 300).replace(/\s+/g, ' ');
    throw new ConnectorError(`${new URL(url).host} answered ${res.status}${text ? `: ${text}` : ''}`, retryableStatus(res.status), res.status);
  }
  return res;
}

export async function json<T = any>(fetchFn: Fetch, url: string, init: RequestInit & { timeoutMs?: number } = {}): Promise<T> {
  const res = await request(fetchFn, url, init);
  if (res.status === 204) return {} as T;
  const text = await res.text();
  try { return (text ? JSON.parse(text) : {}) as T; } catch { throw new ConnectorError(`${new URL(url).host}: response is not JSON`, false, res.status); }
}

/** test() helper: maps an exception to ok=false with a fix hint by HTTP status (never throws). */
export async function probe(fn: () => Promise<string>): Promise<TestResult> {
  try {
    return { ok: true, detail: await fn() };
  } catch (e) {
    const err = e as ConnectorError;
    const hint = err.status === 401 ? ' (check the credential: expired or wrong)'
      : err.status === 403 ? ' (the credential lacks a required scope or permission)'
      : err.status === 404 ? ' (check the URL, tenant or resource id)'
      : '';
    return { ok: false, detail: `${err.message}${hint}` };
  }
}

// ---------- base64url, JWT ----------
export const b64url = (b: Buffer | string) => Buffer.from(b).toString('base64url');

/** RS256 JWT (OAuth client assertions, Google service accounts). */
export function signJwtRS256(claims: Record<string, unknown>, privateKeyPem: string, kid?: string): string {
  const head = b64url(JSON.stringify({ alg: 'RS256', typ: 'JWT', ...(kid ? { kid } : {}) }));
  const body = b64url(JSON.stringify(claims));
  const sig = createSign('RSA-SHA256').update(`${head}.${body}`).sign(createPrivateKey(privateKeyPem));
  return `${head}.${body}.${b64url(sig)}`;
}

export interface JwtCheck { issuers: string[]; audience: string; now?: number; skewS?: number }

/**
 * Verifies an RS256 JWT against a JWKS: signature, kid, issuer, audience, exp and nbf (with clock skew).
 * Returns the claims, or null on any failure.
 */
export function verifyJwtRS256(token: string, jwks: { keys: (JsonWebKey & { kid?: string })[] }, c: JwtCheck): Record<string, any> | null {
  const parts = token.split('.');
  if (parts.length !== 3) return null;
  try {
    const head = JSON.parse(Buffer.from(parts[0]!, 'base64url').toString('utf8'));
    if (head.alg !== 'RS256') return null;
    const jwk = jwks.keys.find((k) => k.kid === head.kid && (k.kty === 'RSA'));
    if (!jwk) return null;
    const ok = createVerify('RSA-SHA256').update(`${parts[0]}.${parts[1]}`).verify(createPublicKey({ key: jwk, format: 'jwk' }), Buffer.from(parts[2]!, 'base64url'));
    if (!ok) return null;
    const claims = JSON.parse(Buffer.from(parts[1]!, 'base64url').toString('utf8'));
    const now = Math.floor((c.now ?? Date.now()) / 1000);
    const skew = c.skewS ?? 300;
    if (!c.issuers.includes(claims.iss)) return null;
    const aud = Array.isArray(claims.aud) ? claims.aud : [claims.aud];
    if (!aud.includes(c.audience)) return null;
    if (typeof claims.exp !== 'number' || claims.exp + skew < now) return null;
    if (typeof claims.nbf === 'number' && claims.nbf - skew > now) return null;
    return claims;
  } catch {
    return null;
  }
}

// ---------- HMAC ----------
export const hmacHex = (secret: string | Buffer, msg: string | Buffer) => createHmac('sha256', secret).update(msg).digest('hex');
/** Constant-time comparison of two strings (false on length mismatch). */
export function safeEqual(a: string, b: string) {
  const x = Buffer.from(a), y = Buffer.from(b);
  return x.length === y.length && timingSafeEqual(x, y);
}

/** Cached OAuth2 client-credentials token (Entra ID, Bot Framework). */
export class TokenCache {
  private value: { token: string; until: number } | null = null;
  private fetchToken: () => Promise<{ access_token: string; expires_in?: number }>;
  constructor(fetchToken: () => Promise<{ access_token: string; expires_in?: number }>) { this.fetchToken = fetchToken; }
  async get(): Promise<string> {
    if (this.value && this.value.until > Date.now()) return this.value.token;
    const t = await this.fetchToken();
    if (!t.access_token) throw new ConnectorError('token endpoint returned no access_token', false);
    this.value = { token: t.access_token, until: Date.now() + Math.max(30, (t.expires_in ?? 3600) - 60) * 1000 };
    return t.access_token;
  }
}

/** OAuth2 client credentials against Microsoft identity platform (Graph, Monitor, Bot Framework). */
export function entraToken(fetchFn: Fetch, tenant: string, clientId: string, secret: () => Promise<string>, scope: string) {
  return new TokenCache(async () => json(fetchFn, `https://login.microsoftonline.com/${encodeURIComponent(tenant)}/oauth2/v2.0/token`, {
    method: 'POST', headers: { 'content-type': 'application/x-www-form-urlencoded' },
    body: new URLSearchParams({ grant_type: 'client_credentials', client_id: clientId, client_secret: await secret(), scope }).toString(),
  }));
}

/** Google service account (JSON key) with optional domain-wide delegation subject. */
export function googleToken(fetchFn: Fetch, keyJson: () => Promise<string>, scopes: string[], subject?: string) {
  return new TokenCache(async () => {
    const key = JSON.parse(await keyJson()) as { client_email: string; private_key: string; private_key_id?: string };
    const now = Math.floor(Date.now() / 1000);
    const assertion = signJwtRS256({ iss: key.client_email, scope: scopes.join(' '), aud: 'https://oauth2.googleapis.com/token', iat: now, exp: now + 3600, ...(subject ? { sub: subject } : {}) }, key.private_key, key.private_key_id);
    return json(fetchFn, 'https://oauth2.googleapis.com/token', {
      method: 'POST', headers: { 'content-type': 'application/x-www-form-urlencoded' },
      body: new URLSearchParams({ grant_type: 'urn:ietf:params:oauth:grant-type:jwt-bearer', assertion }).toString(),
    });
  });
}
