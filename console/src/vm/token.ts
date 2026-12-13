// Console session token handling. The OIDC and SAML flows end with a redirect to `<return_to>#token=cts_...`; the
// fragment is never sent to a server. The token is kept in sessionStorage (this tab only) and sent as a Bearer header,
// so the console has no cookie and a cross-site page cannot ride the session (no CSRF surface).
export const TOKEN_RE = /^cts_[A-Za-z0-9_-]{16,256}$/;
export function tokenFromHash(hash: string): string | null {
  const m = /^#(?:.*&)?token=([^&]+)/.exec(hash);
  if (!m) return null;
  let v: string;
  try { v = decodeURIComponent(m[1]!); } catch { return null; }
  return TOKEN_RE.test(v) ? v : null;
}
/** Where the identity provider should send the person back to: a path under /console/, no open redirect. */
export function safeReturn(path: string): string {
  return /^\/console\/[A-Za-z0-9\-._~/?=&%]*$/.test(path) && !path.includes('//') ? path : '/console/';
}
export const loginUrl = (kind: 'oidc' | 'saml', returnTo: string, tenant?: string | null) =>
  `/v2/auth/${kind}/login?return_to=${encodeURIComponent(safeReturn(returnTo))}${tenant ? `&tenant=${encodeURIComponent(tenant)}` : ''}`;
