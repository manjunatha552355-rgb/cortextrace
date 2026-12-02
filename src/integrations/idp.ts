// Item 25: identity provider connectors (Okta, Microsoft Entra ID via Graph, Google Workspace Admin SDK).
// Read-only scopes by default; revokeSessions exists only when the connector config has write_scopes (the caller adds
// step-up, role and audit). Thin fetch calls shaped after the vendors' documented REST APIs; no vendor SDKs.
import { idpConfigSchema, type IdentitySignal, type IdpConfig, type IdpConnector, type IdpGroup, type IdpUser, type TestResult } from '../contracts/connectors.ts';
import type { Page } from '../contracts/storage.ts';
import { ConnectorError, entraToken, googleToken, json, probe, request, type CredentialResolver, type Fetch } from './net.ts';

export interface IdpDeps { fetch: Fetch; credentials: CredentialResolver }

const RISK = ['none', 'low', 'medium', 'high'] as const;
type Risk = (typeof RISK)[number];
const risk = (v: unknown): Risk => { const s = String(v ?? '').toLowerCase(); return (RISK as readonly string[]).includes(s) ? (s as Risk) : s === 'atrisk' ? 'medium' : 'none'; };
/** Shared and service accounts are excluded from manager escalation (spec edge case). */
export function accountKind(email: string, hint?: string): IdpUser['account_kind'] {
  const local = email.split('@')[0]!.toLowerCase();
  if (hint === 'service' || /^(svc|service|bot|noreply|no-reply|automation)([._-]|$)/.test(local)) return 'service';
  if (hint === 'shared' || /^(shared|team|info|admin|support|helpdesk|ops)([._-]|$)/.test(local)) return 'shared';
  return 'person';
}
const epoch = (v: unknown) => { const t = Date.parse(String(v ?? '')); return Number.isFinite(t) ? t : 0; };
const nextLink = (res: Response) => /<([^>]+)>;\s*rel="next"/.exec(res.headers.get('link') ?? '')?.[1] ?? null;

// ---------- Okta ----------
class Okta implements IdpConnector {
  readonly type = 'okta' as const;
  private c: Extract<IdpConfig, { type: 'okta' }>; private d: IdpDeps;
  constructor(c: Extract<IdpConfig, { type: 'okta' }>, d: IdpDeps) { this.c = c; this.d = d; }
  private async headers() { return { authorization: `SSWS ${await this.d.credentials(this.c.credential_ref)}`, accept: 'application/json' }; }
  private abs(path: string) { return new URL(path, this.c.org_url).toString(); }
  test(): Promise<TestResult> {
    return probe(async () => { await json(this.d.fetch, this.abs('/api/v1/users?limit=1'), { headers: await this.headers() }); return 'Okta API reachable; users readable'; });
  }
  async listUsers(cursor?: string | null): Promise<Page<IdpUser>> {
    const res = await request(this.d.fetch, cursor ?? this.abs('/api/v1/users?limit=200&filter=' + encodeURIComponent('status eq "ACTIVE" or status eq "SUSPENDED" or status eq "DEPROVISIONED"')), { headers: await this.headers() });
    const rows = (await res.json()) as any[];
    const items: IdpUser[] = [];
    for (const u of rows) {
      const email = String(u.profile?.email ?? u.profile?.login ?? '').toLowerCase();
      if (!email.includes('@')) continue;
      let groups: string[] = [];
      try { groups = ((await json<any[]>(this.d.fetch, this.abs(`/api/v1/users/${encodeURIComponent(u.id)}/groups`), { headers: await this.headers() })) ?? []).map((g) => String(g.profile?.name ?? g.id)).slice(0, 1000); } catch { /* groups are optional */ }
      items.push({ idp_id: String(u.id), email, display_name: String(u.profile?.displayName ?? `${u.profile?.firstName ?? ''} ${u.profile?.lastName ?? ''}`.trim() ?? email).slice(0, 200), manager_id: u.profile?.managerId ? String(u.profile.managerId) : null, groups, active: u.status === 'ACTIVE', account_kind: accountKind(email, u.profile?.userType), risk_level: null, updated_at: epoch(u.lastUpdated) });
    }
    return { items, next_cursor: nextLink(res) };
  }
  async listGroups(cursor?: string | null): Promise<Page<IdpGroup>> {
    const res = await request(this.d.fetch, cursor ?? this.abs('/api/v1/groups?limit=200'), { headers: await this.headers() });
    const rows = (await res.json()) as any[];
    return { items: rows.map((g) => ({ idp_id: String(g.id), name: String(g.profile?.name ?? g.id).slice(0, 200), member_count: null })), next_cursor: nextLink(res) };
  }
  async signals(since: number, cursor?: string | null): Promise<Page<IdentitySignal>> {
    const types = ['user.session.start', 'user.authentication.auth_via_mfa', 'security.threat.detected', 'user.session.clear', 'user.account.update_password', 'user.lifecycle.deactivate', 'security.request.blocked'];
    const filter = types.map((t) => `eventType eq "${t}"`).join(' or ');
    const res = await request(this.d.fetch, cursor ?? this.abs(`/api/v1/logs?limit=200&sortOrder=ASCENDING&since=${encodeURIComponent(new Date(since).toISOString())}&filter=${encodeURIComponent(filter)}`), { headers: await this.headers() });
    const rows = (await res.json()) as any[];
    const items: IdentitySignal[] = [];
    for (const l of rows) {
      const t = String(l.eventType); const ok = l.outcome?.result === 'SUCCESS';
      const kind: IdentitySignal['kind'] | null = t === 'user.session.start' ? 'sign_in' : t === 'user.authentication.auth_via_mfa' ? (ok ? 'sign_in' : 'mfa_failure') : t === 'security.threat.detected' || t === 'security.request.blocked' ? 'risky_user'
        : t === 'user.session.clear' ? 'token_revoked' : t === 'user.account.update_password' ? 'password_reset' : t === 'user.lifecycle.deactivate' ? 'account_disabled' : null;
      if (!kind) continue;
      const threat = String(l.debugContext?.debugData?.threatSuspected ?? '') === 'true' || kind === 'risky_user';
      items.push({
        signal_id: String(l.uuid), idp_user_id: String(l.actor?.id ?? ''), kind, outcome: ok ? 'success' : l.outcome?.result === 'FAILURE' ? 'failure' : 'unknown',
        risk_level: threat ? 'high' : kind === 'mfa_failure' ? 'medium' : 'none', ip: l.client?.ipAddress ?? null, country: typeof l.client?.geographicalContext?.country === 'string' && l.client.geographicalContext.country.length === 2 ? l.client.geographicalContext.country : null,
        app: l.target?.find?.((x: any) => x.type === 'AppInstance')?.displayName ?? null, at: epoch(l.published),
      });
    }
    return { items, next_cursor: nextLink(res) };
  }
  async revokeSessions(idpUserId: string) {
    if (!this.c.write_scopes) throw new ConnectorError('this connector is read-only (write_scopes is off)', false);
    await request(this.d.fetch, this.abs(`/api/v1/users/${encodeURIComponent(idpUserId)}/sessions`), { method: 'DELETE', headers: await this.headers() });
  }
}

// ---------- Entra ID (Microsoft Graph) ----------
const GRAPH = 'https://graph.microsoft.com/v1.0';
class Entra implements IdpConnector {
  readonly type = 'entra_id' as const;
  private c: Extract<IdpConfig, { type: 'entra_id' }>; private d: IdpDeps; private token;
  constructor(c: Extract<IdpConfig, { type: 'entra_id' }>, d: IdpDeps) {
    this.c = c; this.d = d;
    this.token = entraToken(d.fetch, c.tenant_id, c.client_id, () => d.credentials(c.credential_ref), 'https://graph.microsoft.com/.default');
  }
  private async get<T = any>(url: string): Promise<T> { return json<T>(this.d.fetch, url, { headers: { authorization: `Bearer ${await this.token.get()}` } }); }
  test() { return probe(async () => { await this.get(`${GRAPH}/users?$top=1&$select=id`); return 'Microsoft Graph reachable; users readable'; }); }
  async listUsers(cursor?: string | null): Promise<Page<IdpUser>> {
    const page = await this.get(cursor ?? `${GRAPH}/users?$top=200&$select=id,mail,userPrincipalName,displayName,accountEnabled,userType,employeeType,onPremisesExtensionAttributes&$expand=manager($select=id)`);
    let risks = new Map<string, Risk>();
    if (!cursor) { try { for (const r of (await this.get(`${GRAPH}/identityProtection/riskyUsers?$top=500&$filter=riskState eq 'atRisk'`)).value ?? []) risks.set(String(r.id), risk(r.riskLevel)); } catch { risks = new Map(); } }
    const items: IdpUser[] = [];
    for (const u of page.value ?? []) {
      const email = String(u.mail ?? u.userPrincipalName ?? '').toLowerCase();
      if (!email.includes('@')) continue;
      let groups: string[] = [];
      try { groups = ((await this.get(`${GRAPH}/users/${encodeURIComponent(u.id)}/memberOf?$select=displayName&$top=200`)).value ?? []).map((g: any) => String(g.displayName ?? g.id)).slice(0, 1000); } catch { /* optional */ }
      items.push({ idp_id: String(u.id), email, display_name: String(u.displayName ?? email).slice(0, 200), manager_id: u.manager?.id ? String(u.manager.id) : null, groups, active: u.accountEnabled !== false, account_kind: accountKind(email, u.employeeType === 'Service' ? 'service' : undefined), risk_level: risks.get(String(u.id)) ?? 'none', updated_at: Date.now() });
    }
    return { items, next_cursor: page['@odata.nextLink'] ?? null };
  }
  async listGroups(cursor?: string | null): Promise<Page<IdpGroup>> {
    const page = await this.get(cursor ?? `${GRAPH}/groups?$top=200&$select=id,displayName`);
    return { items: (page.value ?? []).map((g: any) => ({ idp_id: String(g.id), name: String(g.displayName ?? g.id).slice(0, 200), member_count: null })), next_cursor: page['@odata.nextLink'] ?? null };
  }
  async signals(since: number, cursor?: string | null): Promise<Page<IdentitySignal>> {
    const page = await this.get(cursor ?? `${GRAPH}/auditLogs/signIns?$top=200&$filter=${encodeURIComponent(`createdDateTime ge ${new Date(since).toISOString()}`)}`);
    const items: IdentitySignal[] = [];
    for (const s of page.value ?? []) {
      const code = Number(s.status?.errorCode ?? 0);
      const mfaFail = [50074, 50076, 500121].includes(code);
      const lvl = risk(s.riskLevelAggregated === 'none' ? s.riskLevelDuringSignIn : s.riskLevelAggregated);
      const travel = Array.isArray(s.riskEventTypes_v2) && s.riskEventTypes_v2.includes('unfamiliarFeatures') === false && s.riskEventTypes_v2.includes('impossibleTravel');
      const kind: IdentitySignal['kind'] = travel ? 'impossible_travel' : mfaFail ? 'mfa_failure' : lvl === 'high' || lvl === 'medium' ? 'risky_user' : 'sign_in';
      items.push({ signal_id: String(s.id), idp_user_id: String(s.userId ?? ''), kind, outcome: code === 0 ? 'success' : 'failure', risk_level: lvl, ip: s.ipAddress ?? null, country: typeof s.location?.countryOrRegion === 'string' && s.location.countryOrRegion.length === 2 ? s.location.countryOrRegion : null, app: s.appDisplayName ?? null, at: epoch(s.createdDateTime) });
    }
    return { items, next_cursor: page['@odata.nextLink'] ?? null };
  }
  async revokeSessions(idpUserId: string) {
    if (!this.c.write_scopes) throw new ConnectorError('this connector is read-only (write_scopes is off)', false);
    await request(this.d.fetch, `${GRAPH}/users/${encodeURIComponent(idpUserId)}/revokeSignInSessions`, { method: 'POST', headers: { authorization: `Bearer ${await this.token.get()}` } });
  }
}

// ---------- Google Workspace (Admin SDK Directory and Reports) ----------
const ADMIN = 'https://admin.googleapis.com/admin';
class GoogleWorkspace implements IdpConnector {
  readonly type = 'google_workspace' as const;
  private c: Extract<IdpConfig, { type: 'google_workspace' }>; private d: IdpDeps; private token;
  constructor(c: Extract<IdpConfig, { type: 'google_workspace' }>, d: IdpDeps) {
    this.c = c; this.d = d;
    const scopes = ['https://www.googleapis.com/auth/admin.directory.user.readonly', 'https://www.googleapis.com/auth/admin.directory.group.readonly', 'https://www.googleapis.com/auth/admin.reports.audit.readonly', ...(c.write_scopes ? ['https://www.googleapis.com/auth/admin.directory.user.security'] : [])];
    this.token = googleToken(d.fetch, () => d.credentials(c.credential_ref), scopes, c.admin_email);
  }
  private async get<T = any>(url: string): Promise<T> { return json<T>(this.d.fetch, url, { headers: { authorization: `Bearer ${await this.token.get()}` } }); }
  test() { return probe(async () => { await this.get(`${ADMIN}/directory/v1/users?customer=${encodeURIComponent(this.c.customer_id)}&maxResults=1`); return 'Admin SDK reachable; users readable'; }); }
  async listUsers(cursor?: string | null): Promise<Page<IdpUser>> {
    const page = await this.get(`${ADMIN}/directory/v1/users?customer=${encodeURIComponent(this.c.customer_id)}&maxResults=200&projection=full${cursor ? `&pageToken=${encodeURIComponent(cursor)}` : ''}`);
    const items: IdpUser[] = (page.users ?? []).map((u: any) => {
      const email = String(u.primaryEmail ?? '').toLowerCase();
      const mgr = (u.relations ?? []).find((r: any) => r.type === 'manager')?.value;
      return { idp_id: String(u.id), email, display_name: String(u.name?.fullName ?? email).slice(0, 200), manager_id: mgr ? String(mgr).toLowerCase() : null, groups: [] as string[], active: !u.suspended, account_kind: accountKind(email), risk_level: null, updated_at: epoch(u.lastLoginTime) || Date.now() } satisfies IdpUser;
    }).filter((u: IdpUser) => u.email.includes('@'));
    return { items, next_cursor: page.nextPageToken ?? null };
  }
  async listGroups(cursor?: string | null): Promise<Page<IdpGroup>> {
    const page = await this.get(`${ADMIN}/directory/v1/groups?customer=${encodeURIComponent(this.c.customer_id)}&maxResults=200${cursor ? `&pageToken=${encodeURIComponent(cursor)}` : ''}`);
    return { items: (page.groups ?? []).map((g: any) => ({ idp_id: String(g.id), name: String(g.name ?? g.email).slice(0, 200), member_count: Number.isFinite(Number(g.directMembersCount)) ? Number(g.directMembersCount) : null })), next_cursor: page.nextPageToken ?? null };
  }
  async signals(since: number, cursor?: string | null): Promise<Page<IdentitySignal>> {
    const page = await this.get(`${ADMIN}/reports/v1/activity/users/all/applications/login?maxResults=200&startTime=${encodeURIComponent(new Date(since).toISOString())}${cursor ? `&pageToken=${encodeURIComponent(cursor)}` : ''}`);
    const items: IdentitySignal[] = [];
    for (const a of page.items ?? []) {
      for (const ev of a.events ?? []) {
        const n = String(ev.name);
        const kind: IdentitySignal['kind'] | null = n === 'login_success' ? 'sign_in' : n === 'login_failure' ? 'sign_in' : n === 'login_challenge' ? 'mfa_failure' : n === 'suspicious_login' || n === 'suspicious_login_less_secure_app' ? 'risky_user' : n === 'account_disabled_spam_attempt' ? 'account_disabled' : null;
        if (!kind) continue;
        items.push({ signal_id: `${a.id?.uniqueQualifier}:${n}`, idp_user_id: String(a.actor?.profileId ?? ''), kind, outcome: n === 'login_failure' || kind === 'mfa_failure' ? 'failure' : 'success', risk_level: kind === 'risky_user' ? 'high' : n === 'login_failure' ? 'low' : 'none', ip: a.ipAddress ?? null, country: null, app: 'Google Workspace', at: epoch(a.id?.time) });
      }
    }
    return { items, next_cursor: page.nextPageToken ?? null };
  }
  async revokeSessions(idpUserId: string) {
    if (!this.c.write_scopes) throw new ConnectorError('this connector is read-only (write_scopes is off)', false);
    await request(this.d.fetch, `${ADMIN}/directory/v1/users/${encodeURIComponent(idpUserId)}/signOut`, { method: 'POST', headers: { authorization: `Bearer ${await this.token.get()}` } });
  }
}

export function createIdp(config: unknown, d: IdpDeps): IdpConnector {
  const c = idpConfigSchema.parse(config);
  switch (c.type) {
    case 'okta': return new Okta(c, d);
    case 'entra_id': return new Entra(c, d);
    case 'google_workspace': return new GoogleWorkspace(c, d);
  }
}
