import { createHash, randomUUID } from 'node:crypto';
import type { Store } from '../storage/db.ts';
import type { AuditInput, EventInput, Severity } from '../core/schema.ts';
import type { Config, ChangeContext } from '../core/config.ts';
import type { Gate } from '../gate/gate.ts';
import { vaultConfigSchema, type VaultConfig, type VaultConnector, type TestResult } from '../contracts/connectors.ts';
import { SECRET_PATTERNS } from '../core/redact.ts';

/** Raised to the HTTP layer with a status; messages never contain a secret value. */
export class BrokerError extends Error {
  readonly status: number;
  readonly code: string;
  constructor(status: number, code: string, message: string) { super(message); this.status = status; this.code = code; }
}

export interface SecretRef {
  ref_id: string; vault_id: string; path: string; kind: 'static' | 'dynamic'; scope_agents: string[]; scope_users: string[];
  purpose: string; max_ttl_s: number; status: 'ok' | 'broken'; last_used_at: number | null; use_count: number;
  tenant_id: string | null; created_at: number; updated_at: number; created_by: string;
}
export interface IssuedToken {
  token_id: string; ref_id: string; session_id: string; agent_type: string; issued_at: number; expires_at: number; revoked_at: number | null;
  revoke_cause: string | null; fingerprint: string; lease_id: string | null; revocable: boolean; dynamic: boolean; delivery: 'env' | 'mcp' | 'sdk';
}
export interface VaultRow { vault_id: string; type: string; display_name: string; auth_method: string; config: VaultConfig; status: 'ok' | 'error' | 'unknown'; last_ok_at: number | null; last_error: string | null; wider_than_needed: boolean }

export interface BrokerDeps {
  store: Store;
  cfg: () => Config;
  gate: Gate;
  deviceId: string;
  audit: (a: AuditInput) => void;
  emit: (e: EventInput & { adapter_id?: string; event_id?: string }) => void;
  alert: (ruleId: string, title: string, reason: string, severity: Severity, sessionId: string | null, agentType: string) => void;
  /** builds the (resilient) connector for a stored vault config */
  connector: (vaultId: string, c: VaultConfig) => VaultConnector;
  /** item 5 -> 7, 8: the delivered value is registered for redaction and egress correlation (memory only) */
  onIssued: (t: IssuedToken, value: string, keyTypes: string[], eventId: string) => void;
  onRevoked: (t: IssuedToken) => void;
}

export const fingerprintOf = (v: Buffer | string) => createHash('sha256').update(v).digest('hex').slice(0, 8);
const keyTypesOf = (v: string) => SECRET_PATTERNS.filter((p) => { p.re.lastIndex = 0; return p.re.test(v); }).map((p) => p.label);
const json = (v: unknown) => JSON.stringify(v);
const ID = /^[a-z0-9][a-z0-9._-]{0,63}$/;
const globMatch = (pattern: string, v: string) => pattern === '*' || pattern === v || (pattern.endsWith('*') && v.startsWith(pattern.slice(0, -1)));

/**
 * Secrets broker (item 5). Agents get credentials only through here: references are stored, never values; each
 * request passes the gate as `secret_request`; dynamic credentials are minted and revoked, static ones are delivered
 * on a TTL lease that stops further delivery ("lease only, not revocable"). Leases end at TTL, session end or kill.
 * Values exist only in memory for delivery; the Buffer from the vault is zeroed after the response is built.
 */
export class Broker {
  private d: BrokerDeps;
  private timers = new Map<string, NodeJS.Timeout>();
  private connectors = new Map<string, VaultConnector>();
  /** approval_id -> TTL chosen in the request prompt ("This session only" or a duration) */
  private ttlChoice = new Map<string, number>();
  private healthFailing = new Set<string>();
  stopped = false;

  constructor(d: BrokerDeps) { this.d = d; }

  private get db() { return this.d.store.db; }

  // ---------- vaults (item 6) ----------
  vaults(): VaultRow[] {
    return (this.db.prepare('SELECT * FROM vaults ORDER BY display_name').all() as any[]).map((r) => ({ ...r, config: JSON.parse(r.config_json), wider_than_needed: !!r.wider_than_needed, config_json: undefined }));
  }

  saveVault(vaultId: string, config: unknown, ctx: ChangeContext) {
    if (!ID.test(vaultId)) throw new BrokerError(422, 'invalid_vault_id', 'vault id: lowercase letters, digits, . _ -');
    const c = vaultConfigSchema.safeParse(config);
    if (!c.success) throw new BrokerError(422, 'invalid_vault_config', c.error.issues.slice(0, 3).map((i) => `${i.path.join('.')}: ${i.message}`).join('; '));
    const now = Date.now();
    const prev = this.db.prepare('SELECT vault_id FROM vaults WHERE vault_id = ?').get(vaultId);
    this.d.audit({ actor: ctx.actor, action: prev ? 'broker.vault_changed' : 'broker.vault_added', category: 'policy', target: vaultId, subject: c.data.type, after: c.data, reason: ctx.reason ?? null });
    const auth = 'auth_method' in c.data ? c.data.auth_method : 'mode' in c.data ? c.data.mode : 'os';
    this.db.prepare(`INSERT INTO vaults (vault_id,type,display_name,auth_method,config_json,status,created_at,updated_at,created_by) VALUES (?,?,?,?,?,'unknown',?,?,?)
      ON CONFLICT(vault_id) DO UPDATE SET type=excluded.type, display_name=excluded.display_name, auth_method=excluded.auth_method, config_json=excluded.config_json, status='unknown', updated_at=excluded.updated_at`)
      .run(vaultId, c.data.type, c.data.display_name, auth, json(c.data), now, now, ctx.actor.id);
    this.connectors.delete(vaultId);
    return this.vaults().find((v) => v.vault_id === vaultId)!;
  }

  removeVault(vaultId: string, ctx: ChangeContext) {
    const used = this.db.prepare('SELECT COUNT(*) n FROM secret_refs WHERE vault_id = ?').get(vaultId) as { n: number };
    if (used.n) throw new BrokerError(409, 'vault_in_use', `${used.n} secret reference(s) still use this vault`);
    this.d.audit({ actor: ctx.actor, action: 'broker.vault_removed', category: 'policy', target: vaultId, reason: ctx.reason ?? null });
    this.db.prepare('DELETE FROM vaults WHERE vault_id = ?').run(vaultId);
    this.connectors.delete(vaultId);
  }

  private connector(vaultId: string): VaultConnector {
    let c = this.connectors.get(vaultId);
    if (c) return c;
    const row = this.db.prepare('SELECT config_json FROM vaults WHERE vault_id = ?').get(vaultId) as { config_json: string } | undefined;
    if (!row) throw new BrokerError(404, 'vault_not_found', `vault ${vaultId} is not configured`);
    c = this.d.connector(vaultId, JSON.parse(row.config_json));
    this.connectors.set(vaultId, c);
    return c;
  }

  /** Test connection (setup wizard). Never throws: a failure is ok=false with a fix hint. */
  async testVault(vaultId: string): Promise<TestResult> {
    let r: TestResult;
    try { r = await this.connector(vaultId).test(); } catch (e) { r = { ok: false, detail: hint((e as Error).message) }; }
    if (this.stopped) return r;
    this.db.prepare('UPDATE vaults SET status = ?, last_ok_at = CASE WHEN ? THEN ? ELSE last_ok_at END, last_error = ?, wider_than_needed = ? WHERE vault_id = ?')
      .run(r.ok ? 'ok' : 'error', r.ok ? 1 : 0, Date.now(), r.ok ? null : r.detail.slice(0, 500), r.wider_than_needed ? 1 : 0, vaultId);
    return r;
  }

  /** Every 5 minutes: failures raise an integration alert once per outage. */
  async healthCheck() {
    for (const v of this.vaults()) {
      if (this.stopped) return;
      const r = await this.testVault(v.vault_id);
      if (!r.ok && !this.healthFailing.has(v.vault_id)) {
        this.healthFailing.add(v.vault_id);
        this.d.alert('broker.vault_unhealthy', 'Vault connection failing', `${v.display_name} (${v.type}): ${r.detail}`, 'MEDIUM', null, 'cortextrace');
      } else if (r.ok) this.healthFailing.delete(v.vault_id);
    }
  }

  // ---------- references ----------
  refs(): SecretRef[] {
    return (this.db.prepare('SELECT * FROM secret_refs ORDER BY ref_id').all() as any[]).map((r) => ({ ...r, scope_agents: JSON.parse(r.scope_agents), scope_users: JSON.parse(r.scope_users) }));
  }
  ref(id: string): SecretRef | null { return this.refs().find((r) => r.ref_id === id) ?? null; }

  saveRef(r: { ref_id: string; vault_id: string; path: string; kind: 'static' | 'dynamic'; scope_agents: string[]; scope_users: string[]; purpose: string; max_ttl_s: number }, ctx: ChangeContext) {
    if (!ID.test(r.ref_id)) throw new BrokerError(422, 'invalid_ref_id', 'reference id: lowercase letters, digits, . _ -');
    if (!this.db.prepare('SELECT 1 FROM vaults WHERE vault_id = ?').get(r.vault_id)) throw new BrokerError(404, 'vault_not_found', `vault ${r.vault_id} is not configured`);
    const max = this.d.cfg().broker.max_ttl_s;
    if (!Number.isInteger(r.max_ttl_s) || r.max_ttl_s < 1 || r.max_ttl_s > max) throw new BrokerError(422, 'invalid_ttl', `max TTL must be 1..${max} s (broker.max_ttl_s)`);
    if (!r.scope_agents.length) throw new BrokerError(422, 'scope_required', 'name at least one allowed agent (or * for any)');
    const prev = this.ref(r.ref_id);
    const widens = !!prev && (r.scope_agents.some((a) => !prev.scope_agents.includes(a)) || r.max_ttl_s > prev.max_ttl_s);
    this.d.audit({ actor: ctx.actor, action: prev ? 'broker.ref_changed' : 'broker.ref_added', category: widens ? 'protection' : 'policy', target: r.ref_id, subject: r.vault_id, before: prev, after: r, reason: ctx.reason ?? null });
    const now = Date.now();
    this.db.prepare(`INSERT INTO secret_refs (ref_id,vault_id,path,kind,scope_agents,scope_users,purpose,max_ttl_s,status,use_count,created_at,updated_at,created_by) VALUES (?,?,?,?,?,?,?,?,'ok',0,?,?,?)
      ON CONFLICT(ref_id) DO UPDATE SET vault_id=excluded.vault_id, path=excluded.path, kind=excluded.kind, scope_agents=excluded.scope_agents, scope_users=excluded.scope_users, purpose=excluded.purpose, max_ttl_s=excluded.max_ttl_s, status='ok', updated_at=excluded.updated_at`)
      .run(r.ref_id, r.vault_id, r.path, r.kind, json(r.scope_agents), json(r.scope_users), r.purpose, r.max_ttl_s, now, now, ctx.actor.id);
    return this.ref(r.ref_id)!;
  }

  removeRef(id: string, ctx: ChangeContext) {
    this.d.audit({ actor: ctx.actor, action: 'broker.ref_removed', category: 'policy', target: id, reason: ctx.reason ?? null });
    this.db.prepare('DELETE FROM secret_refs WHERE ref_id = ?').run(id);
  }

  /** Request prompt: the developer picked a lifetime before allowing. Applied when the held request resumes. */
  chooseTtl(approvalId: string, ttlS: number) { this.ttlChoice.set(approvalId, ttlS); }

  // ---------- requests ----------
  /**
   * The caller has already been verified by the engine (session credential AND caller pid in the session's process tree).
   * Gate first, then the vault; a vault that fails or is slow fails this request only, with a clear reason, and is never
   * replaced by a cached value.
   */
  async request(q: { session_id: string; agent_type: string; user: string | null; ref_id: string; purpose: string; ttl_s?: number | null; delivery: 'env' | 'mcp' | 'sdk'; signal?: AbortSignal }) {
    const cfg = this.d.cfg();
    const ref = this.ref(q.ref_id);
    const requestId = randomUUID();
    if (!ref) throw new BrokerError(404, 'ref_not_found', `no secret reference ${q.ref_id}`);
    if (!ref.scope_agents.some((p) => globMatch(p, q.agent_type))) throw new BrokerError(403, 'out_of_scope', `${q.agent_type} is not allowed to use ${q.ref_id}`);
    if (ref.scope_users.length && !(q.user && ref.scope_users.some((p) => globMatch(p, q.user!)))) throw new BrokerError(403, 'out_of_scope', `this user is not allowed to use ${q.ref_id}`);
    if (ref.kind === 'static' && !cfg.broker.allow_static_secrets) throw new BrokerError(403, 'static_disabled', 'static secrets are disabled (broker.allow_static_secrets=false); use a dynamic reference');
    const asked = Math.max(1, Math.min(q.ttl_s ?? cfg.broker.default_ttl_s, ref.max_ttl_s, cfg.broker.max_ttl_s));

    const g = await this.d.gate.decide({
      kind: 'secret_request', target: `ref:${ref.ref_id}`, arguments: { ref_id: ref.ref_id, purpose: q.purpose.slice(0, 500), ttl_s: asked, vault_id: ref.vault_id },
      agent_type: q.agent_type, session_id: q.session_id, device_id: this.d.deviceId,
    }, { signal: q.signal });
    this.d.emit({ event_type: 'secret_requested', source: 'engine', agent_type: q.agent_type, adapter_id: q.agent_type, session_id: q.session_id, decision: g.decision === 'allow' ? 'allow' : 'deny', severity: g.decision === 'allow' ? 'INFO' : 'MEDIUM',
      payload: { request_id: requestId, ref_id: ref.ref_id, purpose: q.purpose.slice(0, 500), ttl_s: asked, decision_id: g.decision_id } });
    if (g.decision !== 'allow') throw new BrokerError(403, 'denied', `secret request denied: ${g.reason}`);
    if (this.stopped) throw new BrokerError(503, 'shutting_down', 'Cortextrace is shutting down');
    const chosen = g.approval_id ? this.ttlChoice.get(g.approval_id) : undefined;
    if (g.approval_id) this.ttlChoice.delete(g.approval_id);
    const ttl = chosen ? Math.max(1, Math.min(chosen, asked)) : asked;

    let sv;
    try {
      const c = this.connector(ref.vault_id);
      if (ref.kind === 'dynamic') {
        if (!c.mintDynamic) throw new Error(`${c.type} cannot mint dynamic credentials`);
        sv = await c.mintDynamic(ref.path, ttl);
      } else sv = await c.read(ref.path);
    } catch (e) {
      const m = (e as Error).message;
      if (!this.stopped && /HTTP 404/.test(m)) this.db.prepare(`UPDATE secret_refs SET status = 'broken' WHERE ref_id = ?`).run(ref.ref_id);
      throw new BrokerError(e instanceof BrokerError ? e.status : 502, 'vault_unavailable', `vault unavailable, request denied (no cached values are used): ${hint(m)}`);
    }
    if (this.stopped) { sv.value.fill(0); throw new BrokerError(503, 'shutting_down', 'Cortextrace is shutting down'); }
    try {
      const value = sv.value.toString('utf8'); // the documented exception: a JS string for the child environment
      const now = Date.now();
      const t: IssuedToken = {
        token_id: randomUUID(), ref_id: ref.ref_id, session_id: q.session_id, agent_type: q.agent_type, issued_at: now, expires_at: now + ttl * 1000, revoked_at: null,
        revoke_cause: null, fingerprint: fingerprintOf(sv.value), lease_id: sv.lease_id, revocable: sv.revocable, dynamic: ref.kind === 'dynamic', delivery: q.delivery,
      };
      this.db.prepare(`INSERT INTO issued_tokens (token_id,ref_id,session_id,agent_type,issued_at,expires_at,revoked_at,revoke_cause,fingerprint,lease_id,revocable,dynamic,delivery,vault_id,created_at,updated_at,created_by)
        VALUES (?,?,?,?,?,?,NULL,NULL,?,?,?,?,?,?,?,?,?)`).run(t.token_id, t.ref_id, t.session_id, t.agent_type, t.issued_at, t.expires_at, t.fingerprint, t.lease_id, t.revocable ? 1 : 0, t.dynamic ? 1 : 0, t.delivery, ref.vault_id, now, now, 'broker');
      this.db.prepare('UPDATE secret_refs SET last_used_at = ?, use_count = use_count + 1 WHERE ref_id = ?').run(now, ref.ref_id);
      const eventId = randomUUID();
      this.d.emit({ event_id: eventId, event_type: 'secret_issued', source: 'engine', agent_type: q.agent_type, adapter_id: q.agent_type, session_id: q.session_id, severity: 'LOW',
        payload: { token_id: t.token_id, ref_id: t.ref_id, vault_id: ref.vault_id, fingerprint: t.fingerprint, ttl_s: ttl, expires_at: t.expires_at, revocable: t.revocable, dynamic: t.dynamic, delivery: t.delivery } });
      this.d.onIssued(t, value, keyTypesOf(value), eventId);
      this.schedule(t);
      return { token_id: t.token_id, value, expires_at: t.expires_at, ttl_s: ttl, revocable: t.revocable, lease_only: !t.revocable };
    } finally {
      sv.value.fill(0);
    }
  }

  private schedule(t: IssuedToken) {
    const tm = setTimeout(() => void this.revoke(t.token_id, 'ttl').catch(() => {}), Math.max(0, t.expires_at - Date.now()));
    tm.unref();
    this.timers.set(t.token_id, tm);
  }

  token(id: string): IssuedToken | null {
    const r = this.db.prepare('SELECT * FROM issued_tokens WHERE token_id = ?').get(id) as any;
    return r ? { ...r, revocable: !!r.revocable, dynamic: !!r.dynamic } : null;
  }

  tokens(q: { active?: boolean; ref_id?: string; session_id?: string; limit?: number } = {}): IssuedToken[] {
    const w: string[] = [], p: (string | number)[] = [];
    if (q.active) w.push('revoked_at IS NULL');
    if (q.ref_id) { w.push('ref_id = ?'); p.push(q.ref_id); }
    if (q.session_id) { w.push('session_id = ?'); p.push(q.session_id); }
    return (this.db.prepare(`SELECT * FROM issued_tokens ${w.length ? `WHERE ${w.join(' AND ')}` : ''} ORDER BY issued_at DESC LIMIT ?`).all(...p, Math.min(q.limit ?? 200, 1000)) as any[])
      .map((r) => ({ ...r, revocable: !!r.revocable, dynamic: !!r.dynamic }));
  }

  /** Ends a lease. Dynamic credentials are revoked at the vault; static ones stop being delivered (lease only). */
  async revoke(tokenId: string, cause: 'ttl' | 'session_end' | 'kill' | 'manual' | 'vault_error', ctx?: ChangeContext) {
    if (this.stopped && cause === 'ttl') return null;
    const t = this.token(tokenId);
    if (!t || t.revoked_at) return t;
    clearTimeout(this.timers.get(tokenId));
    this.timers.delete(tokenId);
    if (ctx) this.d.audit({ actor: ctx.actor, action: 'broker.token_revoked', category: 'protection', target: tokenId, subject: t.ref_id, reason: ctx.reason ?? null, after: { cause, fingerprint: t.fingerprint } });
    const now = Date.now();
    this.db.prepare('UPDATE issued_tokens SET revoked_at = ?, revoke_cause = ?, updated_at = ? WHERE token_id = ? AND revoked_at IS NULL').run(now, cause, now, tokenId);
    this.d.onRevoked(t);
    let leaseRevoked = false;
    if (t.revocable && t.lease_id) {
      try {
        const vault = (this.db.prepare('SELECT vault_id FROM issued_tokens WHERE token_id = ?').get(tokenId) as { vault_id: string }).vault_id;
        await this.connector(vault).revoke(t.lease_id);
        leaseRevoked = true;
      } catch (e) {
        if (!this.stopped) this.d.alert('broker.revoke_failed', 'A dynamic credential could not be revoked', `lease for ${t.ref_id} (${t.fingerprint}): ${hint((e as Error).message)}; it expires at the vault's own TTL`, 'HIGH', t.session_id, t.agent_type);
      }
    }
    if (!this.stopped || cause !== 'ttl') {
      this.d.emit({ event_type: 'secret_revoked', source: 'engine', agent_type: t.agent_type, adapter_id: t.agent_type, session_id: t.session_id, severity: 'INFO',
        payload: { token_id: t.token_id, ref_id: t.ref_id, fingerprint: t.fingerprint, cause, lease_revoked: leaseRevoked } });
    }
    return { ...t, revoked_at: now, revoke_cause: cause };
  }

  async sessionEnded(sessionId: string, cause: 'session_end' | 'kill') {
    await Promise.all(this.tokens({ active: true, session_id: sessionId, limit: 1000 }).map((t) => this.revoke(t.token_id, cause)));
  }

  /** Startup: leases left by a crash are ended (sessions never survive an engine restart). */
  async sweep() {
    await Promise.all(this.tokens({ active: true, limit: 1000 }).map((t) => this.revoke(t.token_id, t.expires_at <= Date.now() ? 'ttl' : 'session_end')));
  }

  /** Engine stop: every active lease ends now (bounded by the caller), timers are cleared. */
  async shutdown() {
    const active = this.tokens({ active: true, limit: 1000 });
    await Promise.all(active.map((t) => this.revoke(t.token_id, 'session_end').catch(() => null)));
    this.stopped = true;
    for (const t of this.timers.values()) clearTimeout(t);
    this.timers.clear();
  }

  /** Usage timeline per secret: sessions that used it and the network destinations that followed (within the window). */
  usage(refId: string) {
    const windowMs = this.d.cfg().egress.correlation_window_s * 1000;
    return this.tokens({ ref_id: refId, limit: 100 }).map((t) => ({
      ...t,
      destinations: (this.db.prepare(`SELECT ts, json_extract(payload, '$.host') host, json_extract(payload, '$.remote_port') port FROM events
        WHERE session_id = ? AND event_type IN ('network_connection_metadata','egress_blocked') AND ts BETWEEN ? AND ? ORDER BY ts LIMIT 10`).all(t.session_id, t.issued_at, t.issued_at + windowMs) as { ts: number; host: string; port: number }[]),
    }));
  }
}

/** Fix hints for common vault errors (setup wizard and request denials). */
export function hint(m: string): string {
  if (/HTTP 403/.test(m) && !/check/.test(m)) return `${m} (permission denied: check the connector policy)`;
  if (/HTTP 404/.test(m) && !/check/.test(m)) return `${m} (not found: check the mount path and secret name)`;
  if (/HTTP 401/.test(m) && !/expired/.test(m)) return `${m} (token expired or invalid)`;
  return m;
}
