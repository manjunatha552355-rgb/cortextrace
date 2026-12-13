// Fleet API client. Bearer session token from the OIDC/SAML sign-in, an Idempotency-Key on every write, errors as
// ApiFailure carrying the request id (the support log ID). Same origin only (CSP connect-src 'self').
import { ApiFailure } from './vm/errors.ts';
import { ct } from './strings.ts';
import type { Page } from './types.ts';

const KEY = 'ct_console_token';
let token: string | null = null;
try { token = sessionStorage.getItem(KEY); } catch { /* storage blocked: the session lives in memory only */ }

export const sync = { lastSync: null as number | null, failing: false };
const subs = new Set<() => void>();
export const subscribeSync = (f: () => void) => { subs.add(f); return () => { subs.delete(f); }; };
const emit = () => subs.forEach((f) => f());
const authSubs = new Set<() => void>();
export const subscribeAuth = (f: () => void) => { authSubs.add(f); return () => { authSubs.delete(f); }; };

export const getToken = () => token;
/** true when the last sign-out was a refused session (not a click on Sign out): the sign-in screen says so */
export const authState = { expired: false };
export function setToken(t: string | null) {
  token = t;
  if (t) authState.expired = false;
  try { if (t) sessionStorage.setItem(KEY, t); else sessionStorage.removeItem(KEY); } catch { /* memory only */ }
  authSubs.forEach((f) => f());
}

/** Ends a session on the server. Best effort: if it cannot be reached, the session still ends by its idle and lifetime limits. */
const endSession = (t: string) => {
  fetch('/v2/auth/logout', { method: 'POST', headers: { authorization: `Bearer ${t}`, 'idempotency-key': crypto.randomUUID() }, credentials: 'omit', cache: 'no-store', referrerPolicy: 'no-referrer', keepalive: true }).catch(() => {});
};
/** Replaces the current session (tenant switch), or ends it (sign out), and revokes the old one on the server. */
export function replaceSession(next: string | null) {
  const old = token;
  setToken(next);
  if (old) endSession(old);
}

type Query = Record<string, string | number | boolean | null | undefined>;
export interface CallOptions { body?: unknown; query?: Query; signal?: AbortSignal }

async function call(method: string, path: string, o: CallOptions): Promise<Response> {
  const qs = o.query ? Object.entries(o.query).filter(([, v]) => v !== undefined && v !== null && v !== '').map(([k, v]) => `${encodeURIComponent(k)}=${encodeURIComponent(String(v))}`).join('&') : '';
  const headers: Record<string, string> = { accept: 'application/json' };
  const used = token;
  if (used) headers.authorization = `Bearer ${used}`;
  if (method !== 'GET') headers['idempotency-key'] = crypto.randomUUID();
  if (o.body !== undefined) headers['content-type'] = 'application/json';
  let res: Response;
  try {
    res = await fetch(qs ? `${path}?${qs}` : path, { method, headers, body: o.body === undefined ? undefined : JSON.stringify(o.body), signal: o.signal, credentials: 'omit', cache: 'no-store', referrerPolicy: 'no-referrer' });
  } catch (e) {
    if ((e as Error).name === 'AbortError') throw e;
    sync.failing = true; emit();
    throw new ApiFailure(0, 'network', ct('err.network'), '-');
  }
  sync.failing = false;
  if (res.ok) { sync.lastSync = Date.now(); emit(); return res; }
  emit();
  let rid = res.headers.get('x-request-id') ?? '-';
  let code = 'internal', message = ct('err.generic');
  try {
    const j = (await res.json()) as { error?: { code?: string; message?: string; request_id?: string } };
    code = j.error?.code ?? code; message = j.error?.message ?? message;
    rid = j.error?.request_id ?? rid;
  } catch { /* not JSON */ }
  throw fail(res.status, code, message, rid, used);
}
function fail(status: number, code: string, message: string, rid: string, used: string | null) {
  const f = new ApiFailure(status, code, message, rid);
  // a dead session returns to the sign-in screen; a step-up request does not end the session, and neither does a late
  // answer for a session that was already replaced
  if (status === 401 && used === token && code !== 'step_up_required') { authState.expired = true; setToken(null); }
  return f;
}

export async function api<T>(method: 'GET' | 'POST' | 'PUT' | 'DELETE', path: string, o: CallOptions = {}): Promise<T> {
  const res = await call(method, path, o);
  return (res.status === 204 ? null : await res.json()) as T;
}
export async function apiText(path: string, query?: Query): Promise<string> { return (await call('GET', path, { query })).text(); }
export const get = <T>(path: string, query?: Query, signal?: AbortSignal) => api<T>('GET', path, { query, signal });
export const post = <T>(path: string, body: unknown = {}) => api<T>('POST', path, { body });

/** Follow next_cursor until the end (or `cap` pages): used by exports and by tiles that need every row. */
export async function allPages<T>(load: (cursor: string | null) => Promise<Page<T>>, cap = 200): Promise<T[]> {
  const out: T[] = [];
  let cursor: string | null = null;
  for (let i = 0; i < cap; i++) {
    const p: Page<T> = await load(cursor);
    out.push(...p.items);
    if (!p.next_cursor) break;
    cursor = p.next_cursor;
  }
  return out;
}
export const pageOf = <T>(path: string, query: Query = {}) => (cursor: string | null) => get<Page<T>>(path, { limit: 500, ...query, cursor });
