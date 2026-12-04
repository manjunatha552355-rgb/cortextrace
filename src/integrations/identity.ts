// Item 25: identity correlation. Syncs users, groups, managers and risk from the IdPs, ingests sign-in signals, ties
// agent sessions to people, raises the gate's risk for a high-risk user's sessions, and creates one detection when an
// agent session uses a cloud token right after a suspicious sign-in. Response actions (revoke sessions) are opt-in
// (connector write_scopes), need the responder or admin role and step-up authentication, and are audited.
import type { DatabaseSync } from 'node:sqlite';
import { idpConfigSchema, type IdentitySignal, type IdpConnector, type IdpUser, type TestResult } from '../contracts/connectors.ts';
import type { ChangeContext } from '../core/config.ts';
import type { AuditInput } from '../core/schema/audit.ts';
import type { AgentEvent } from '../core/schema.ts';
import type { DetectorExtension } from '../detection/detector.ts';
import type { ConnectorRow, ConnectorStore } from './connectors.ts';
import { createIdp, type IdpDeps } from './idp.ts';

export type Risk = 'none' | 'low' | 'medium' | 'high';
const RANK: Record<Risk, number> = { none: 0, low: 1, medium: 2, high: 3 };
const MAX_PAGES = 200;
/** Hosts and CLIs that mean "an agent is using a cloud credential" for the correlation. */
const CLOUD_HOST = /(?:^|\.)(?:amazonaws\.com|azure\.com|windows\.net|microsoftonline\.com|graph\.microsoft\.com|googleapis\.com|cloud\.google\.com|okta\.com|oktapreview\.com|digitaloceanspaces\.com)$/i;
const CLOUD_CLI = /^\s*(?:aws|az|gcloud|gsutil|kubectl|terraform|pulumi|okta)\s/;

export interface IdentityHost {
  db: () => DatabaseSync; store: ConnectorStore; deps: () => IdpDeps; audit: (a: AuditInput) => unknown; now: () => number;
  windowS: () => number; stopped: () => boolean;
}
export interface IdentityUserRow { provider_id: string; idp_id: string; email: string; display_name: string; manager_id: string | null; groups: string[]; active: boolean; account_kind: string; risk_level: Risk | null; last_sync: number }

export class IdentityService {
  private h: IdentityHost;
  private clients = new Map<string, { key: string; c: IdpConnector }>();
  private syncing = new Map<string, Promise<unknown>>();
  constructor(h: IdentityHost) { this.h = h; }

  private client(row: ConnectorRow): IdpConnector {
    const key = JSON.stringify(row.config);
    const hit = this.clients.get(row.id);
    if (hit?.key === key) return hit.c;
    const c = createIdp(idpConfigSchema.parse(row.config), this.h.deps());
    this.clients.set(row.id, { key, c });
    return c;
  }

  providers() { return this.h.store.list('idp'); }

  async test(id: string): Promise<TestResult> {
    const row = this.h.store.get(id);
    if (!row || row.kind !== 'idp') return { ok: false, detail: 'identity provider not found' };
    try { return await this.client(row).test(); } catch (e) { return { ok: false, detail: (e as Error).message }; }
  }

  /** Users, groups and signals from one provider. Never throws: a failing provider is marked and retried at the next tick. */
  sync(id: string, mode: 'full' | 'signals' = 'full'): Promise<{ users: number; signals: number; error: string | null }> {
    const running = this.syncing.get(id);
    if (running) return running as Promise<{ users: number; signals: number; error: string | null }>;
    const p = this.doSync(id, mode).finally(() => this.syncing.delete(id));
    this.syncing.set(id, p);
    return p;
  }

  private async doSync(id: string, mode: 'full' | 'signals'): Promise<{ users: number; signals: number; error: string | null }> {
    const row = this.h.store.get(id);
    if (!row || row.kind !== 'idp' || !row.enabled) return { users: 0, signals: 0, error: 'not enabled' };
    let users = 0, signals = 0;
    try {
      const c = this.client(row);
      const now = this.h.now();
      const db = this.h.db();
      const up = db.prepare(`INSERT INTO wse_identity_users (provider_id,idp_id,email,display_name,manager_id,groups,active,account_kind,risk_level,last_sync) VALUES (?,?,?,?,?,?,?,?,?,?)
        ON CONFLICT(provider_id, idp_id) DO UPDATE SET email=excluded.email, display_name=excluded.display_name, manager_id=excluded.manager_id, groups=excluded.groups, active=excluded.active, account_kind=excluded.account_kind, risk_level=COALESCE(excluded.risk_level, wse_identity_users.risk_level), last_sync=excluded.last_sync`);
      let cursor: string | null = null;
      for (let i = 0; mode === 'full' && i < MAX_PAGES && !this.h.stopped(); i++) {
        const page = await c.listUsers(cursor);
        for (const u of page.items) { up.run(id, u.idp_id, u.email.toLowerCase(), u.display_name, u.manager_id, JSON.stringify(u.groups), u.active ? 1 : 0, u.account_kind, u.risk_level, now); users++; }
        cursor = page.next_cursor;
        if (!cursor) break;
      }
      const since = row.cursor ? Number(row.cursor) : now - 24 * 3600_000;
      let latest = since; cursor = null;
      const ins = db.prepare('INSERT OR IGNORE INTO wse_identity_signals (signal_id,provider_id,idp_user_id,email,kind,outcome,risk_level,ip,country,app,at) VALUES (?,?,?,?,?,?,?,?,?,?,?)');
      for (let i = 0; i < MAX_PAGES && !this.h.stopped(); i++) {
        const page = await c.signals(since, cursor);
        for (const s of page.items) {
          const email = (db.prepare('SELECT email FROM wse_identity_users WHERE provider_id = ? AND idp_id = ?').get(id, s.idp_user_id) as { email: string } | undefined)?.email ?? null;
          const r = ins.run(`${id}:${s.signal_id}`, id, s.idp_user_id, email, s.kind, s.outcome, s.risk_level, s.ip, s.country, s.app, s.at);
          if (Number(r.changes)) signals++;
          // a risky signal raises the stored risk of the user until the next sync says otherwise
          if (email && RANK[s.risk_level] > 0) {
            const cur = (db.prepare('SELECT risk_level FROM wse_identity_users WHERE provider_id = ? AND idp_id = ?').get(id, s.idp_user_id) as { risk_level: Risk | null } | undefined)?.risk_level ?? 'none';
            if (RANK[s.risk_level] > RANK[cur]) db.prepare('UPDATE wse_identity_users SET risk_level = ? WHERE provider_id = ? AND idp_id = ?').run(s.risk_level, id, s.idp_user_id);
          }
          latest = Math.max(latest, s.at);
        }
        cursor = page.next_cursor;
        if (!cursor) break;
      }
      this.h.store.setStatus(id, 'ok', null, { at: now, cursor: String(latest) });
      return { users, signals, error: null };
    } catch (e) {
      const msg = (e as Error).message;
      this.h.store.setStatus(id, 'failing', msg);
      return { users, signals, error: msg };
    }
  }

  async syncAll(mode: 'full' | 'signals' = 'full') { for (const p of this.providers()) { if (this.h.stopped()) return; if (p.enabled) await this.sync(p.id, mode); } }

  // ---------- reads ----------
  private rows(where = '', ...args: (string | number)[]): IdentityUserRow[] {
    return (this.h.db().prepare(`SELECT * FROM wse_identity_users ${where} ORDER BY email LIMIT 5000`).all(...args) as any[]).map((r) => ({ ...r, groups: JSON.parse(r.groups), active: !!r.active }));
  }
  users(q: { search?: string; risk?: Risk } = {}) {
    let rs = q.search ? this.rows(`WHERE email LIKE ? OR display_name LIKE ?`, `%${q.search.replace(/[%_]/g, '')}%`, `%${q.search.replace(/[%_]/g, '')}%`) : this.rows();
    if (q.risk) rs = rs.filter((r) => r.risk_level === q.risk);
    return rs;
  }
  /** Looks a user up by IdP id or email (users on several IdPs are linked by email). */
  find(key: string): IdentityUserRow[] {
    return this.rows(`WHERE idp_id = ? OR email = ?`, key, key.toLowerCase());
  }
  riskOf(key: string | null): Risk {
    if (!key) return 'none';
    let best: Risk = 'none';
    for (const u of this.find(key)) if (u.active && u.risk_level && RANK[u.risk_level] > RANK[best]) best = u.risk_level;
    return best;
  }
  /** Manager of a user (for consent escalation, item 79); service and shared accounts return null. */
  managerOf(key: string): IdentityUserRow | null {
    const u = this.find(key)[0];
    if (!u || u.account_kind !== 'person' || !u.manager_id) return null;
    return this.find(u.manager_id)[0] ?? null;
  }
  groupsOf(key: string | null): string[] {
    if (!key) return [];
    return [...new Set(this.find(key).flatMap((u) => u.groups))];
  }
  signalsFor(email: string, since = 0, limit = 100): (IdentitySignal & { provider_id: string })[] {
    return (this.h.db().prepare('SELECT * FROM wse_identity_signals WHERE email = ? AND at >= ? ORDER BY at DESC LIMIT ?').all(email.toLowerCase(), since, limit) as any[]);
  }
  /** One view of a person: identity risk, signals, sessions, incidents (alerts of their sessions), devices. */
  detail(key: string) {
    const users = this.find(key);
    if (!users.length) return null;
    const emails = [...new Set(users.map((u) => u.email))];
    const ids = [...new Set([...users.map((u) => u.idp_id), ...emails])];
    const db = this.h.db();
    const ph = ids.map(() => '?').join(',');
    const sessions = db.prepare(`SELECT session_id, agent_type, started_at, last_activity, agent_account, account_type FROM sessions WHERE user_id IN (${ph}) ORDER BY last_activity DESC LIMIT 100`).all(...ids) as any[];
    const sids = sessions.map((s) => s.session_id);
    const incidents = sids.length ? db.prepare(`SELECT alert_id, title, severity, status, last_ts FROM alerts WHERE session_id IN (${sids.map(() => '?').join(',')}) ORDER BY last_ts DESC LIMIT 50`).all(...sids) : [];
    return { users, risk: this.riskOf(key), groups: this.groupsOf(key), manager: this.managerOf(key)?.email ?? null, signals: emails.flatMap((e) => this.signalsFor(e, 0, 50)).sort((a, b) => b.at - a.at).slice(0, 50), sessions, incidents };
  }

  // ---------- correlation ----------
  private suspicious(email: string, until: number): (IdentitySignal & { provider_id: string }) | null {
    const from = until - this.h.windowS() * 1000;
    return this.signalsFor(email, from, 50).find((s) => s.at <= until + 60_000 && (s.kind === 'impossible_travel' || s.kind === 'risky_user' || s.kind === 'mfa_failure' || (s.kind === 'sign_in' && RANK[s.risk_level] >= RANK.high))) ?? null;
  }
  private cloudUse(e: AgentEvent): string | null {
    const p = e.payload as Record<string, unknown>;
    if (e.event_type === 'secret_issued') return 'credential issued to the agent';
    const host = typeof p.host === 'string' ? p.host : typeof p.url === 'string' ? (() => { try { return new URL(p.url as string).hostname; } catch { return ''; } })() : '';
    if (host && CLOUD_HOST.test(host) && ['network_connection_metadata', 'mcp_call', 'redaction_applied', 'browser_action'].includes(e.event_type)) return `cloud API ${host}`;
    if (e.event_type === 'command_execution' && typeof p.command === 'string' && CLOUD_CLI.test(p.command)) return `cloud CLI ${p.command.trim().split(/\s+/)[0]}`;
    return null;
  }

  readonly extension: DetectorExtension = (e, push) => {
    const key = e.user_id;
    if (!key || key.startsWith('os:')) return;
    const users = this.find(key);
    if (!users.length) return;
    const email = users[0]!.email;
    const risk = this.riskOf(key);
    const use = this.cloudUse(e);
    const sig = use ? this.suspicious(email, e.timestamp) : null;
    if (use && sig) {
      push({
        rule_id: 'identity.risky_signin_token_use', rule_name: 'Cloud credential used right after a suspicious sign-in', severity: 'HIGH', dimension: 'credential', classification: 'suspicious_indicator',
        reason: `An agent session of ${email} used a ${use} within ${Math.round(this.h.windowS() / 60)} minutes of a ${sig.kind.replace('_', ' ')} (${sig.risk_level} risk) from the identity provider.`,
        recommended_action: 'Check with the user, revoke their identity provider sessions, and review what the agent session did with the credential.',
        attack: ['T1078.004', 'T1528'], detection_type: 'rule', details: { rule_id: 'identity.risky_signin_token_use', attack_ids: ['T1078.004', 'T1528'] },
        evidence: [`signal ${sig.kind} at ${new Date(sig.at).toISOString()} via ${sig.app ?? 'unknown app'}`, use], related_event_ids: [e.event_id],
      });
      return;
    }
    // A HIGH identity risk raises the gate's risk for this user's sessions: actions the gate treats as risky are held for review.
    if (risk === 'high' && (e.event_type === 'command_execution' || e.event_type === 'mcp_call' || e.event_type === 'file_modified')) {
      push({
        rule_id: 'identity.high_risk_user_action', rule_name: 'Agent action by a high-risk identity', severity: 'HIGH', dimension: 'policy', classification: 'suspicious_indicator',
        reason: `The identity provider flags ${email} as high risk, so this agent action is treated as higher risk.`,
        recommended_action: 'Confirm the account is not compromised before approving; ask the user to re-authenticate.', attack: ['T1078'], evidence: [`identity risk: high`],
      });
    }
  };

  // ---------- response actions ----------
  /** Revokes a user's IdP sessions. Step-up, role and write scopes are all required; the attempt and the result are audited. */
  async revokeSessions(connectorId: string, idpUserId: string, ctx: ChangeContext & { stepUp?: boolean }) {
    const row = this.h.store.get(connectorId);
    if (!row || row.kind !== 'idp') throw new Error('identity provider not found');
    const audit = (action: string, extra: object) => this.h.audit({ actor: ctx.actor, action, category: 'identity', target: `${row.type}:${idpUserId}`, subject: idpUserId, reason: ctx.reason ?? null, after: extra });
    if (ctx.actor.role !== 'responder' && ctx.actor.role !== 'admin') { audit('identity.revoke_refused', { why: 'role' }); throw new Error('responder_required: only a responder or admin can revoke identity provider sessions'); }
    if (!ctx.reason?.trim()) throw new Error('reason_required: a reason is required to revoke identity provider sessions');
    if (!ctx.stepUp) { audit('identity.revoke_refused', { why: 'step_up' }); throw new Error('step_up_required: confirm with step-up authentication to revoke sessions'); }
    if (!(row.config as { write_scopes?: boolean }).write_scopes) { audit('identity.revoke_refused', { why: 'write_scopes_off' }); throw new Error('write_scopes_off: this connector is read-only; enable write scopes first'); }
    const c = this.client(row);
    if (!c.revokeSessions) throw new Error('this provider does not support revoking sessions');
    audit('identity.revoke_requested', {});
    await c.revokeSessions(idpUserId);
    audit('identity.sessions_revoked', { ok: true });
    return { ok: true };
  }
}

export type { IdpUser };
