// Item 51: account-based policies. Binds every session to a person (OS user -> IdP user), records which account the agent
// is signed in with (domain plus hash only) and whether it is a company or personal account, and feeds policy scopes
// (`group:<name>`, `account:<type>` in a policy's `users` scope), the gate and the personal-account-in-company-repo finding.
import { createHash } from 'node:crypto';
import { existsSync, readFileSync } from 'node:fs';
import { join } from 'node:path';
import { userInfo } from 'node:os';
import type { DatabaseSync } from 'node:sqlite';
import type { Config } from '../core/config.ts';
import type { AgentEvent, Severity } from '../core/schema.ts';
import type { DetectorExtension } from '../detection/detector.ts';
import type { ActionRequest } from '../gate/action.ts';
import type { IdentityService } from './identity.ts';

export type AccountType = 'company' | 'personal' | 'unknown';
export interface SessionBinding { user_id: string; account_type: AccountType; agent_account: string | null; git_email: string | null; company_repo: boolean; os_user: string }
export interface GateHit { rule_id: string; name: string; severity: Severity; reason: string }

export interface AccountsHost { db: () => DatabaseSync; cfg: () => Config; identity: IdentityService; home: string; now: () => number; osUser?: () => string }

const domainOf = (email: string) => email.slice(email.lastIndexOf('@') + 1).toLowerCase();
/** Stored form of an account email: the domain, and a hash so the same account can be matched without keeping the address. */
export const accountRef = (email: string) => `${domainOf(email)}:${createHash('sha256').update(email.toLowerCase()).digest('hex').slice(0, 16)}`;

/** The account an agent is signed in with, where its own config shows it (no tokens are read). Null when unreadable. */
export function readAgentAccount(agentType: string, home: string): string | null {
  try {
    if (agentType === 'claude-code') {
      const f = join(home, '.claude.json');
      if (existsSync(f)) { const e = JSON.parse(readFileSync(f, 'utf8'))?.oauthAccount?.emailAddress; if (typeof e === 'string' && e.includes('@')) return e.toLowerCase(); }
    }
    if (agentType === 'codex' || agentType === 'codex-cli') {
      const f = join(home, '.codex', 'auth.json');
      if (existsSync(f)) { const t = JSON.parse(readFileSync(f, 'utf8'))?.email; if (typeof t === 'string' && t.includes('@')) return t.toLowerCase(); }
    }
  } catch { /* unreadable: unknown */ }
  return null;
}

const gitFile = (f: string) => { try { return existsSync(f) ? readFileSync(f, 'utf8') : ''; } catch { return ''; } };
export function gitEmail(workspace: string | null, home: string): string | null {
  for (const f of [...(workspace ? [join(workspace, '.git', 'config')] : []), join(home, '.gitconfig')]) {
    const m = /^\s*email\s*=\s*(\S+@\S+)\s*$/im.exec(gitFile(f));
    if (m) return m[1]!.toLowerCase();
  }
  return null;
}
export function gitRemote(workspace: string | null): string | null {
  if (!workspace) return null;
  const m = /\[remote "origin"\][^[]*?url\s*=\s*(\S+)/i.exec(gitFile(join(workspace, '.git', 'config')));
  if (!m) return null;
  // git@github.com:acme/repo.git, https://github.com/acme/repo.git -> github.com/acme/repo
  return m[1]!.replace(/^[a-z+]+:\/\/(?:[^@/]+@)?/i, '').replace(/^[^@]+@/, '').replace(':', '/').replace(/\.git$/, '').toLowerCase();
}
const glob = (v: string, p: string) => new RegExp(`^${p.toLowerCase().replace(/[.+^${}()|[\]\\]/g, '\\$&').replace(/\*/g, '.*').replace(/\?/g, '.')}$`).test(v);

export class AccountService {
  private h: AccountsHost;
  private bindings = new Map<string, SessionBinding>();
  private persisted = new Set<string>();
  private flagged = new Set<string>();
  constructor(h: AccountsHost) { this.h = h; }

  private resolveUser(candidates: (string | null)[], osUser: string): string {
    for (const c of candidates) { if (!c) continue; const u = this.h.identity.find(c)[0]; if (u) return u.idp_id; }
    // OS user name equal to the local part of exactly one directory email
    const same = this.h.identity.users().filter((u) => u.active && u.email.split('@')[0] === osUser.toLowerCase());
    const ids = [...new Set(same.map((u) => u.email))];
    return ids.length === 1 ? same[0]!.idp_id : `os:${osUser}`;
  }

  /** Binds the event's session to a person and account (engine-assigned: any user_id sent by the source is replaced). */
  annotate(e: AgentEvent): void {
    const sid = e.session_id ?? `agent:${e.agent_id}`;
    let b = this.bindings.get(sid);
    if (!b) {
      const cfg = this.h.cfg().accounts;
      const os = this.h.osUser?.() ?? (() => { try { return userInfo().username; } catch { return 'unknown'; } })();
      const account = readAgentAccount(e.agent_type, this.h.home);
      const git = gitEmail(e.workspace, this.h.home);
      const remote = gitRemote(e.workspace);
      const domains = cfg.company_domains.map((d) => d.toLowerCase());
      const type: AccountType = !account ? 'unknown' : domains.length === 0 ? 'unknown' : domains.some((d) => domainOf(account) === d || domainOf(account).endsWith(`.${d}`)) ? 'company' : 'personal';
      b = {
        user_id: this.resolveUser([account && type === 'company' ? account : null, git, account], os), account_type: type, agent_account: account ? accountRef(account) : null, git_email: git,
        company_repo: !!remote && cfg.company_repo_patterns.some((p) => glob(remote, p)), os_user: os,
      };
      if (this.bindings.size > 5000) this.bindings.clear();
      this.bindings.set(sid, b);
    }
    e.user_id = b.user_id;
    if (!this.persisted.has(sid)) {
      const bound = b;
      // the session row is written later in the same synchronous batch; persist right after it, retry on the next event if it is not there yet
      queueMicrotask(() => {
        try {
          const r = this.h.db().prepare('UPDATE sessions SET user_id = ?, agent_account = ?, account_type = ? WHERE session_id = ?').run(bound.user_id, bound.agent_account, bound.account_type, sid);
          if (Number(r.changes)) this.persisted.add(sid);
        } catch { /* store closing */ }
      });
    }
  }

  binding(sessionId: string | null): SessionBinding | null { return sessionId ? this.bindings.get(sessionId) ?? null : null; }

  /** Rows for the UI: session, person, account domain (never the hash), type. */
  sessions(limit = 200) {
    return (this.h.db().prepare('SELECT session_id, agent_type, user_id, agent_account, account_type, started_at, last_activity FROM sessions WHERE user_id IS NOT NULL ORDER BY last_activity DESC LIMIT ?').all(limit) as any[])
      .map((r) => ({ ...r, agent_account: r.agent_account ? String(r.agent_account).split(':')[0] : null }));
  }

  private personalInCompany(e: AgentEvent): SessionBinding | null {
    const b = this.binding(e.session_id ?? `agent:${e.agent_id}`);
    return b && b.account_type === 'personal' && b.company_repo ? b : null;
  }

  /** Gate hints: block mode makes the action CRITICAL (denied when the gate enforces); flag mode is MEDIUM. */
  gateHits(e: AgentEvent): GateHit[] {
    const b = this.personalInCompany(e);
    if (!b) return [];
    const block = this.h.cfg().accounts.personal_account_action === 'block';
    return [{ rule_id: 'account.personal_in_company_repo', name: 'Personal agent account in a company repository', severity: block ? 'CRITICAL' : 'MEDIUM', reason: `The agent is signed in with a personal account (${b.agent_account?.split(':')[0] ?? 'unknown domain'}) while working in a company repository.` }];
  }

  readonly extension: DetectorExtension = (e, push) => {
    const sid = e.session_id ?? `agent:${e.agent_id}`;
    const b = this.personalInCompany(e);
    if (!b || this.flagged.has(sid)) return;
    this.flagged.add(sid);
    push({
      rule_id: 'account.personal_in_company_repo', rule_name: 'Personal agent account in a company repository', severity: 'MEDIUM', dimension: 'policy', classification: 'policy_violation',
      reason: `A ${e.agent_type} session is signed in with a personal account (domain ${b.agent_account?.split(':')[0] ?? 'unknown'}) and works in a company repository.`,
      recommended_action: 'Ask the user to sign in with the company account; company data should not go through personal accounts.', attack: ['T1078.003'], evidence: [`account type: personal`, `workspace: ${e.workspace ?? '-'}`],
    });
  };

  /** Policy scope entries `group:<name>` and `account:<type>` (users scope). */
  readonly scopeResolver = (pattern: string, r: ActionRequest): boolean => {
    if (pattern.startsWith('group:')) {
      const want = pattern.slice(6).toLowerCase();
      return this.h.identity.groupsOf(r.user_id).some((g) => g.toLowerCase() === want || glob(g.toLowerCase(), want));
    }
    if (pattern.startsWith('account:')) {
      const b = this.binding(r.session_id);
      return (b?.account_type ?? 'unknown') === pattern.slice(8);
    }
    return false;
  };
}
