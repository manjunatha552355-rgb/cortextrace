import { randomUUID } from 'node:crypto';
import type { Store } from '../storage/db.ts';
import type { AuditInput, EventInput, Severity } from '../core/schema.ts';
import type { Config, ChangeContext } from '../core/config.ts';
import type { Gate } from '../gate/gate.ts';
import type { OsProbe } from '../collectors/os.ts';
import type { VaultConnector } from '../contracts/connectors.ts';
import { Broker, BrokerError, type IssuedToken } from './broker.ts';
import { CredentialStore } from './credentials.ts';
import { createConnector, resilient, type FactoryDeps } from './connectors/factory.ts';
import { scanRawKeys } from './rawkeys.ts';
import { LocalCa, type Sealer } from '../egress/ca.ts';
import { Correlator, ENV_DUMP, PACKAGE_PUBLISH, type Correlation, type SecretSource } from '../detection/correlation.ts';
import { SessionRedactor, summarizeHits, DETECTOR_IDS, type OutboundHit, type OutboundSettings } from '../egress/outbound.ts';
import { SECRET_PATTERNS } from '../core/redact.ts';
import type { ProxySession } from '../egress/proxy.ts';

export interface HubDeps {
  store: Store;
  cfg: () => Config;
  gate: Gate;
  deviceId: string;
  dataDir: string;
  home: string;
  audit: (a: AuditInput) => void;
  enqueue: (e: EventInput & { adapter_id?: string; event_id?: string }) => void;
  alert: (ruleId: string, title: string, reason: string, severity: Severity, sessionId: string | null, agentType: string) => void;
  detect: (d: DetectionInput) => void;
  probe: () => OsProbe | null;
  /** child pid -> owning tracked root key (process tracker), for process-tree correlation */
  treeOf: (pid: number | null | undefined) => string | null;
  sealer: Sealer | null;
  sealWarning: string | null;
  writeSecret: (file: string, content: string) => void;
  isStopped: () => boolean;
  isKilled: (sessionId: string) => boolean;
  /** tests and private endpoints */
  connectorFactory?: (vaultId: string, c: Parameters<typeof createConnector>[0]) => VaultConnector;
  factoryDeps?: Partial<FactoryDeps>;
  /** raised for the toast "2 secrets were removed from your prompt" */
  onRedaction: (r: { session_id: string; agent_type: string; host: string; count: number; types: string[]; direction: 'request' | 'response' }) => void;
}

export interface DetectionInput {
  rule_id: string; rule_name: string; severity: Severity; reason: string; evidence: string[]; recommended_action: string;
  session_id: string | null; agent_type: string; event_id?: string; related_event_ids?: string[];
  classification?: 'suspicious_indicator' | 'policy_violation'; detection_type?: string; details?: Record<string, unknown>;
}

const SECRET_TYPES = new Set(SECRET_PATTERNS.map((p) => p.label));
/** correlations below this score are not raised at all; at or above it HIGH, at or above egress.block_threshold CRITICAL + block */
export const ALERT_MIN = 60;
const DAY = 86400_000;

/**
 * Owns everything WS-A adds to the engine (items 5 to 8): broker, vault credentials, per-session redactors, the local
 * interception CA, the correlator and raw-key discovery. The engine delegates to it; nothing here holds a secret value
 * beyond the in-memory delivery registrations (token id -> value, session redactor) which die with the lease/session.
 */
export class SecretsHub {
  readonly broker: Broker;
  readonly correlator: Correlator;
  readonly creds: CredentialStore;
  private ca: LocalCa | null = null;
  private d: HubDeps;
  private redactors = new Map<string, SessionRedactor>();
  /** token id -> delivered value, memory only, dropped when the lease ends */
  private delivered = new Map<string, string>();
  private lastEgress = new Map<string, string>();
  private alerted = new Map<string, number>();

  constructor(d: HubDeps) {
    this.d = d;
    this.creds = new CredentialStore(d.dataDir, d.sealer, d.writeSecret);
    this.correlator = new Correlator(d.cfg().egress.correlation_window_s, (d.store.db.prepare('SELECT DISTINCT host FROM egress_learned').all() as { host: string }[]).map((r) => r.host));
    this.loadExceptions();
    const fd: FactoryDeps = { credential: (ref) => this.creds.resolve(ref), home: d.home, ...d.factoryDeps };
    this.broker = new Broker({
      store: d.store, cfg: d.cfg, gate: d.gate, deviceId: d.deviceId,
      audit: d.audit, emit: d.enqueue,
      connector: (id, c) => d.connectorFactory?.(id, c) ?? resilient(createConnector(c, fd)),
      alert: d.alert,
      onIssued: (t, value, keyTypes, eventId) => this.onIssued(t, value, keyTypes, eventId),
      onRevoked: (t) => this.onRevoked(t),
    });
  }

  // ---------- broker callbacks: delivered values are registered for redaction and correlation ----------
  private onIssued(t: IssuedToken, value: string, keyTypes: string[], eventId: string) {
    this.delivered.set(t.token_id, value);
    for (const r of this.redactorsFor(t.session_id, t.agent_type)) r.addKnown(value);
    this.touch(t.session_id, t.agent_type, null, { source: 'broker_issue', what: `ref:${t.ref_id}`, event_id: eventId, key_types: keyTypes });
  }

  private onRevoked(t: IssuedToken) {
    const v = this.delivered.get(t.token_id);
    this.delivered.delete(t.token_id);
    if (v) for (const r of this.redactors.values()) r.removeKnown(v);
  }

  /** the redactor of a session; broker values also reach the redactors of the same agent's proxy sessions (hooks and proxy use different session ids) */
  private redactorsFor(sessionId: string, agentType: string) {
    const out = new Set<SessionRedactor>();
    const own = this.redactors.get(sessionId);
    if (own) out.add(own);
    for (const [sid, r] of this.redactors) if (sid.startsWith(`run:${agentType}:`)) out.add(r);
    return [...out];
  }

  // ---------- redaction (item 8) ----------
  settings = (): OutboundSettings => {
    const r = this.d.cfg().redaction;
    return { modes: r.detectors, custom: r.custom, reversible: r.reversible };
  };

  openSession(s: ProxySession) {
    const r = new SessionRedactor(this.settings);
    for (const [tid, v] of this.delivered) { const t = this.broker.token(tid); if (t && !t.revoked_at && t.agent_type === s.agent_type) r.addKnown(v); }
    this.redactors.set(s.session_id, r);
  }

  closeSession(sessionId: string, cause: 'session_end' | 'kill') {
    this.redactors.delete(sessionId);
    for (const k of [sessionId]) this.correlator.sessionEnded(k);
    return this.broker.sessionEnded(sessionId, cause);
  }

  /** proxy dependency: redaction for this session; every body that reaches the pipeline is plain HTTP or an intercepted LLM host */
  outbound = (s: ProxySession, _host: string) => {
    const c = this.d.cfg();
    if (!c.features.redaction || !c.redaction.enabled) return null;
    let redactor = this.redactors.get(s.session_id);
    if (!redactor) { redactor = new SessionRedactor(this.settings); this.redactors.set(s.session_id, redactor); }
    // ponytail: `auto` = pass until data classification (M3) can mark a target restricted; `block` is the strict choice
    return { redactor, reversible: c.redaction.reversible, oversize: c.redaction.oversize === 'block' ? 'block' as const : 'pass' as const };
  };

  onRedaction = (s: ProxySession, host: string, hits: OutboundHit[], direction: 'request' | 'response') => {
    for (const g of summarizeHits(hits)) {
      this.d.enqueue({
        event_type: 'redaction_applied', source: 'engine', agent_type: s.agent_type, adapter_id: s.agent_type, session_id: s.session_id,
        severity: g.mode === 'block' ? 'MEDIUM' : 'LOW', decision: g.mode === 'block' ? 'deny' : 'none',
        payload: { detector: g.detector, count: g.count, destination: host.slice(0, 255), mode: g.mode, direction, placeholder_ids: g.placeholder_ids },
      });
      if (SECRET_TYPES.has(g.detector) && g.mode !== 'block') this.touch(s.session_id, s.agent_type, null, { source: 'redaction_hit', what: g.detector, event_id: null, key_types: [g.detector] });
    }
    this.d.onRedaction({ session_id: s.session_id, agent_type: s.agent_type, host, count: hits.length, types: [...new Set(hits.map((h) => h.type))], direction });
  };

  /** settings test box: pure, a fresh session key each time, never recorded */
  test(text: string) {
    const r = new SessionRedactor(this.settings).redact(text.slice(0, 64 * 1024));
    return { text: r.text, blocked: r.blocked, hits: r.hits.map((h) => ({ type: h.type, mode: h.mode, placeholder: h.placeholder })) };
  }

  detectors() { return { ids: DETECTOR_IDS, modes: this.d.cfg().redaction.detectors, custom: this.d.cfg().redaction.custom }; }

  // ---------- local CA (opt-in interception) ----------
  async caInfo() { return this.ca?.info() ?? this.newCa().info(); }
  private newCa() { return (this.ca ??= new LocalCa(this.d.dataDir, { sealer: this.d.sealer, warning: this.d.sealWarning, writeSecret: this.d.writeSecret })); }

  /** Prepares the CA for `cortextrace run --intercept` and returns the per-child trust environment. */
  async prepareIntercept() {
    const c = this.d.cfg();
    if (!c.features.redaction || !c.redaction.enabled) throw new BrokerError(409, 'redaction_off', 'outbound redaction is turned off; interception would add nothing');
    const ca = this.newCa();
    const info = await ca.ensure(c.redaction.hosts);
    return { env: ca.childEnv(), info };
  }

  intercept = async (s: ProxySession, host: string) => {
    if (!s.intercept || !this.ca) return null;
    if (!this.d.cfg().redaction.hosts.includes(host.toLowerCase())) return null;
    const l = await this.ca.leaf(host);
    return { key: l.key, cert: l.cert };
  };

  removeCa(ctx: ChangeContext) {
    this.d.audit({ actor: ctx.actor, action: 'redaction.ca_removed', category: 'protection', target: 'local-ca', reason: ctx.reason ?? null });
    this.newCa().remove();
    this.ca = null;
  }

  // ---------- correlation (item 7) ----------
  private keys(sessionId: string, agentType: string, pid: number | null | undefined) {
    const tree = this.d.treeOf(pid);
    return [sessionId, `agent:${agentType}`, ...(tree ? [`tree:${tree}`] : [])];
  }

  /** records "secret touched" under the session, the agent type and the process tree, so splitting across processes does not help */
  touch(sessionId: string, agentType: string, pid: number | null | undefined, t: { source: SecretSource; what: string; event_id: string | null; key_types: string[]; ts?: number }) {
    const touch = { ts: t.ts ?? Date.now(), source: t.source, what: t.what, event_id: t.event_id, key_types: t.key_types };
    for (const k of this.keys(sessionId, agentType, pid)) this.correlator.noteSecret(k, touch);
  }

  isEnvDump(cmd: string) { return ENV_DUMP.test(cmd); }
  isPublish(cmd: string) { return PACKAGE_PUBLISH.test(cmd); }

  private learning() {
    const days = this.d.cfg().egress.correlation_learn_days;
    if (!days) return false;
    const row = this.d.store.db.prepare(`SELECT value FROM kv WHERE key = 'egress.correlation_learn_started'`).get() as { value: string } | undefined;
    let started = row ? Number(row.value) : 0;
    if (!started) {
      started = Date.now();
      this.d.store.db.prepare(`INSERT INTO kv (key, value) VALUES ('egress.correlation_learn_started', ?) ON CONFLICT(key) DO NOTHING`).run(String(started));
    }
    return Date.now() < started + days * DAY;
  }

  /** Scores one egress fact. Raises HIGH or CRITICAL; returns whether a synchronous block applies (proxy coverage only). */
  egress(f: { session_id: string; agent_type: string; pid?: number | null; host: string; port: number; bytes: number | null; method: string | null; via: 'proxy' | 'network' | 'git_push' | 'package_publish' | 'mcp' | 'dns'; event_id?: string | null }, canBlock: boolean) {
    const cfg = this.d.cfg();
    if (this.d.isStopped()) return { block: false, reason: '' };
    this.correlator.setWindow(cfg.egress.correlation_window_s);
    const egressId = f.event_id ?? this.lastEgress.get(`${f.session_id}|${f.host}`) ?? null;
    const c = this.correlator.score(this.keys(f.session_id, f.agent_type, f.pid), { ts: Date.now(), host: f.host, port: f.port, bytes_out: f.bytes, via: f.via, method: f.method, event_id: egressId });
    if (!c || c.expected || c.score < ALERT_MIN) return { block: false, reason: '' };
    const learning = this.learning();
    const block = canBlock && c.score >= cfg.egress.block_threshold && !learning;
    const key = `${f.session_id}|${f.host}`;
    const last = this.alerted.get(key) ?? 0;
    if (block || Date.now() - last > 60_000) {
      this.alerted.set(key, Date.now());
      if (this.alerted.size > 5000) this.alerted.clear();
      this.raise(c, f, block, learning && canBlock && c.score >= cfg.egress.block_threshold);
    }
    return { block, reason: block ? `credential exposure followed by an outbound transfer to ${f.host} (score ${c.score}); the session is isolated from this destination` : '' };
  }

  noteEgressEvent(sessionId: string, host: string, eventId: string) {
    this.lastEgress.set(`${sessionId}|${host}`, eventId);
    if (this.lastEgress.size > 5000) this.lastEgress.clear();
  }

  private raise(c: Correlation, f: { session_id: string; agent_type: string; host: string; bytes: number | null }, blocked: boolean, wouldBlock: boolean) {
    const sev: Severity = blocked ? 'CRITICAL' : 'HIGH';
    this.d.detect({
      rule_id: 'exfil.correlation', rule_name: 'Credential exposure then outbound transfer', severity: sev, session_id: f.session_id, agent_type: f.agent_type,
      reason: `${c.reasons[0]}. Score ${c.score}${blocked ? ': the request was blocked' : wouldBlock ? ': learning period, would have been blocked' : ''}.`,
      evidence: c.reasons, event_id: c.egress.event_id ?? undefined, related_event_ids: [c.secret.event_id, c.egress.event_id].filter((x): x is string => !!x),
      recommended_action: 'Identify the destination, rotate the touched credential, and use Block destination, Kill session or Mark as expected.',
      detection_type: 'exfil_correlation',
      details: {
        secret_event_id: c.secret.event_id ?? randomUUID(), egress_event_id: c.egress.event_id ?? randomUUID(), delta_s: c.delta_s, destination: f.host.slice(0, 255),
        reputation: c.reputation, bytes_out: f.bytes, score: c.score,
      },
    });
  }

  loadExceptions() {
    this.correlator.exceptions = (this.d.store.db.prepare('SELECT exception_id id, secret, host, expires_at FROM correlation_exceptions WHERE expires_at > ?').all(Date.now()) as { id: string; secret: string; host: string; expires_at: number }[]);
  }

  /** "Mark as expected": a scoped exception for one secret (or key type) and destination, expiring in 30 days. Audited. */
  markExpected(q: { secret: string; host: string; agent_type?: string | null; detection_id?: string | null }, ctx: ChangeContext) {
    if (!/^[a-z0-9_:./~-]{1,200}$/i.test(q.secret) || !/^[a-z0-9.-]{1,253}$/i.test(q.host)) throw new BrokerError(422, 'invalid_exception', 'secret and host must be a name and a hostname');
    const id = randomUUID();
    const now = Date.now();
    const expires = now + 30 * DAY;
    this.d.audit({ actor: ctx.actor, action: 'detection.marked_expected', category: 'policy', target: q.host.toLowerCase(), subject: q.secret, after: { expires_at: expires, detection_id: q.detection_id ?? null }, reason: ctx.reason ?? null });
    this.d.store.db.prepare('INSERT INTO correlation_exceptions (exception_id,secret,host,agent_type,detection_id,expires_at,created_at,updated_at,created_by) VALUES (?,?,?,?,?,?,?,?,?)')
      .run(id, q.secret, q.host.toLowerCase(), q.agent_type ?? null, q.detection_id ?? null, expires, now, now, ctx.actor.id);
    this.loadExceptions();
    return { exception_id: id, expires_at: expires };
  }

  // ---------- caller verification (item 5 security) ----------
  /**
   * The broker serves a request only when (1) the per-session proxy credential is valid, (2) the caller pid sits in the
   * session's process tree, and (3) the TCP peer port belongs to that pid. Any doubt is a refusal (fail closed).
   */
  async verifyCaller(session: ProxySession | null, callerPid: number, peerPort: number | undefined): Promise<ProxySession> {
    if (!session) throw new BrokerError(401, 'bad_session_credential', 'missing or invalid session credential');
    if (this.d.isKilled(session.session_id)) throw new BrokerError(403, 'session_killed', 'this session was killed');
    if (session.root_pid == null) throw new BrokerError(403, 'no_process_tree', 'this session has no registered process tree; start it with "cortextrace run"');
    if (peerPort == null) throw new BrokerError(403, 'caller_unidentified', 'the caller cannot be identified on this interface; use the TCP API');
    const probe = this.d.probe();
    if (!probe) throw new BrokerError(503, 'probe_unavailable', 'process inspection is unavailable, so the broker refuses requests (fail closed)');
    const procs = await probe.processes();
    const kids = new Map<number, number[]>();
    for (const p of procs) kids.set(p.ppid, [...(kids.get(p.ppid) ?? []), p.pid]);
    const tree = new Set<number>([session.root_pid]);
    for (const q = [session.root_pid]; q.length;) for (const k of kids.get(q.pop()!) ?? []) if (!tree.has(k)) { tree.add(k); q.push(k); }
    if (!tree.has(callerPid)) throw new BrokerError(403, 'pid_not_in_session', 'the caller process does not belong to this session');
    const conns = await probe.connections(new Set([callerPid]));
    if (!conns.some((c) => c.pid === callerPid && c.local.endsWith(`:${peerPort}`))) throw new BrokerError(403, 'pid_spoofed', 'the connection does not belong to the claimed caller pid');
    return session;
  }

  // ---------- connector credentials (item 6): names are listed, values are write-only ----------
  setCredential(name: string, value: string, ctx: ChangeContext) {
    if (!value || value.length > 16384) throw new BrokerError(422, 'invalid_credential', 'credential value must be 1 to 16384 characters');
    this.d.audit({ actor: ctx.actor, action: 'broker.credential_set', category: 'protection', target: `keychain:${name}`, subject: this.creds.storage, reason: ctx.reason ?? null });
    const b = Buffer.from(value, 'utf8');
    try { this.creds.set(name, b); } catch (e) { throw new BrokerError(422, 'invalid_credential', (e as Error).message); } finally { b.fill(0); }
  }

  removeCredential(name: string, ctx: ChangeContext) {
    this.d.audit({ actor: ctx.actor, action: 'broker.credential_removed', category: 'protection', target: `keychain:${name}`, reason: ctx.reason ?? null });
    this.creds.remove(name);
  }

  /** everything the Secrets screen shows: references, vaults, live tokens, findings. Never a value. */
  status() {
    const b = this.broker;
    return {
      enabled: this.d.cfg().features.broker, vaults: b.vaults(), refs: b.refs(), tokens: b.tokens({ active: true }), recent_tokens: b.tokens({ limit: 50 }),
      findings: this.rawKeys(), credentials: { names: this.creds.names(), storage: this.creds.storage },
      limits: { default_ttl_s: this.d.cfg().broker.default_ttl_s, max_ttl_s: this.d.cfg().broker.max_ttl_s, allow_static: this.d.cfg().broker.allow_static_secrets },
    };
  }

  /** recent exfiltration correlations (detection cards) */
  exposures(limit = 50) {
    return (this.d.store.db.prepare(`SELECT event_id, ts, session_id, agent_type, severity, payload FROM events WHERE event_type = 'security_detection' AND json_extract(payload, '$.detection_type') = 'exfil_correlation' ORDER BY ts DESC LIMIT ?`).all(limit) as any[])
      .map((r) => ({ ...r, payload: JSON.parse(r.payload) }));
  }

  // ---------- raw-key discovery ----------
  scanRawKeys() {
    if (!this.d.cfg().broker.scan_raw_keys) return [];
    const found = scanRawKeys(this.d.home);
    const now = Date.now();
    const ins = this.d.store.db.prepare(`INSERT INTO raw_key_findings (finding_id,location,name,key_type,fingerprint,status,first_seen,last_seen,created_at,updated_at,created_by) VALUES (?,?,?,?,?,'open',?,?,?,?,'broker')
      ON CONFLICT(location,name,fingerprint) DO UPDATE SET last_seen = excluded.last_seen, updated_at = excluded.updated_at`);
    for (const k of found) {
      const existed = this.d.store.db.prepare('SELECT 1 FROM raw_key_findings WHERE location = ? AND name = ? AND fingerprint = ?').get(k.location, k.name, k.fingerprint);
      ins.run(randomUUID(), k.location, k.name, k.key_type, k.fingerprint, now, now, now, now);
      if (!existed) {
        this.d.detect({
          rule_id: 'broker.raw_key', rule_name: 'Long-lived key outside the broker', severity: 'MEDIUM', session_id: null, agent_type: 'cortextrace',
          reason: `A ${k.key_type} (${k.fingerprint}) is stored in ${k.location} as ${k.name}. Agents should get short-lived credentials through the broker instead.`,
          evidence: [`${k.location}: ${k.name} (${k.key_type}, fingerprint ${k.fingerprint})`], recommended_action: 'Open Secrets > Raw keys and run Migrate, then rotate the key.',
        });
      }
    }
    return this.rawKeys();
  }

  rawKeys() { return this.d.store.db.prepare(`SELECT finding_id, location, name, key_type, fingerprint, status, ref_id, first_seen, last_seen FROM raw_key_findings ORDER BY status, last_seen DESC LIMIT 500`).all(); }

  resolveRawKey(findingId: string, refId: string | null, ctx: ChangeContext) {
    const r = this.d.store.db.prepare('SELECT status FROM raw_key_findings WHERE finding_id = ?').get(findingId);
    if (!r) throw new BrokerError(404, 'finding_not_found', 'no such finding');
    this.d.audit({ actor: ctx.actor, action: 'broker.raw_key_migrated', category: 'policy', target: findingId, subject: refId, reason: ctx.reason ?? null });
    this.d.store.db.prepare(`UPDATE raw_key_findings SET status = 'migrated', ref_id = ?, updated_at = ? WHERE finding_id = ?`).run(refId, Date.now(), findingId);
  }

  async shutdown() { await this.broker.shutdown(); this.redactors.clear(); this.delivered.clear(); }
}
